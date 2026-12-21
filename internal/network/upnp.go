package network

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DiscoverUPnPMappings queries the LAN via SSDP M-SEARCH for UPnP InternetGatewayDevice
// and enumerates any WAN port mappings. Fails gracefully when no UPnP gateway responds.
func DiscoverUPnPMappings(ctx context.Context, timeout time.Duration) ([]UPnPMapping, string) {
	locations, err := ssdpDiscover(timeout)
	if err != nil {
		return nil, fmt.Sprintf("UPnP SSDP probe skipped/failed: %v", err)
	}
	if len(locations) == 0 {
		return nil, ""
	}

	client := &http.Client{Timeout: 3 * time.Second}
	var mappings []UPnPMapping
	for _, loc := range locations {
		controlURL, serviceType, gatewayHost, err := fetchUPnPControlURL(ctx, client, loc)
		if err != nil || controlURL == "" {
			continue
		}
		found := enumeratePortMappings(ctx, client, controlURL, serviceType, gatewayHost)
		mappings = append(mappings, found...)
	}
	return mappings, ""
}

func ssdpDiscover(timeout time.Duration) ([]string, error) {
	addr, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	targets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	}
	for _, st := range targets {
		req := fmt.Sprintf("M-SEARCH * HTTP/1.1\nHOST: 239.255.255.250:1900\nMAN: \"ssdp:discover\"\nMX: 1\nST: %s\n\n", st)
		_, _ = conn.WriteToUDP([]byte(req), addr)
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	seen := make(map[string]bool)
	var locations []string
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		scanner := bufio.NewScanner(bytes.NewReader(buf[:n]))
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(strings.ToLower(line), "location:") {
				loc := strings.TrimSpace(line[len("location:"):])
				if loc != "" && !seen[loc] {
					seen[loc] = true
					locations = append(locations, loc)
				}
			}
		}
	}
	return locations, nil
}

func fetchUPnPControlURL(ctx context.Context, client *http.Client, location string) (string, string, string, error) {
	u, err := url.Parse(location)
	if err != nil {
		return "", "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return "", "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", "", "", err
	}

	// Parse XML loosely for any WANIPConnection or WANPPPConnection service.
	dec := xml.NewDecoder(bytes.NewReader(data))
	var inService bool
	var curType, curCtrl string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if name == "service" {
				inService = true
				curType, curCtrl = "", ""
			} else if inService && name == "servicetype" {
				var v string
				_ = dec.DecodeElement(&v, &t)
				curType = strings.TrimSpace(v)
			} else if inService && name == "controlurl" {
				var v string
				_ = dec.DecodeElement(&v, &t)
				curCtrl = strings.TrimSpace(v)
			}
		case xml.EndElement:
			if strings.ToLower(t.Name.Local) == "service" {
				if strings.Contains(curType, "WANIPConnection") || strings.Contains(curType, "WANPPPConnection") {
					rel, err := url.Parse(curCtrl)
					if err == nil {
						return u.ResolveReference(rel).String(), curType, u.Hostname(), nil
					}
				}
				inService = false
			}
		}
	}
	return "", "", u.Hostname(), nil
}

func enumeratePortMappings(ctx context.Context, client *http.Client, controlURL, serviceType, gateway string) []UPnPMapping {
	var mappings []UPnPMapping
	for idx := 0; idx < 64; idx++ {
		if ctx.Err() != nil {
			break
		}
		body := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetGenericPortMappingEntry xmlns:u="%s">
      <NewPortMappingIndex>%d</NewPortMappingIndex>
    </u:GetGenericPortMappingEntry>
  </s:Body>
</s:Envelope>`, serviceType, idx)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL, strings.NewReader(body))
		if err != nil {
			break
		}
		req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
		req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#GetGenericPortMappingEntry"`, serviceType))
		resp, err := client.Do(req)
		if err != nil {
			break
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			break
		}
		m, ok := parsePortMappingSOAP(respBytes, gateway)
		if !ok {
			break
		}
		if m.Enabled {
			mappings = append(mappings, m)
		}
	}
	return mappings
}

func parsePortMappingSOAP(data []byte, gateway string) (UPnPMapping, bool) {
	m := UPnPMapping{Gateway: gateway, Enabled: true}
	dec := xml.NewDecoder(bytes.NewReader(data))
	foundPort := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok {
			var v string
			switch se.Name.Local {
			case "NewExternalPort":
				_ = dec.DecodeElement(&v, &se)
				m.ExternalPort, _ = strconv.Atoi(strings.TrimSpace(v))
				foundPort = m.ExternalPort > 0
			case "NewProtocol":
				_ = dec.DecodeElement(&v, &se)
				m.Protocol = strings.TrimSpace(v)
			case "NewInternalPort":
				_ = dec.DecodeElement(&v, &se)
				m.InternalPort, _ = strconv.Atoi(strings.TrimSpace(v))
			case "NewInternalClient":
				_ = dec.DecodeElement(&v, &se)
				m.InternalClient = strings.TrimSpace(v)
			case "NewPortMappingDescription":
				_ = dec.DecodeElement(&v, &se)
				m.Description = strings.TrimSpace(v)
			case "NewEnabled":
				_ = dec.DecodeElement(&v, &se)
				m.Enabled = strings.TrimSpace(v) != "0"
			}
		}
	}
	return m, foundPort
}
