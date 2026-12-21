package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netvigil/internal/score"
)

// Summary counts active findings by severity plus allowlisted findings.
type Summary struct {
	Total       int `json:"total"`
	Active      int `json:"active"`
	Allowlisted int `json:"allowlisted"`
	Critical    int `json:"critical"`
	High        int `json:"high"`
	Medium      int `json:"medium"`
	Low         int `json:"low"`
	Info        int `json:"info"`
	MaxRisk     int `json:"max_risk"`
}

// Report is the unified report model rendered to Terminal, JSON, and HTML.
type Report struct {
	ToolVersion string          `json:"tool_version"`
	Mode        string          `json:"mode"`
	Target      string          `json:"target"`
	Hostname    string          `json:"hostname"`
	GeneratedAt time.Time       `json:"generated_at"`
	Summary     Summary         `json:"summary"`
	Findings    []score.Finding `json:"findings"`
	Warnings    []string        `json:"warnings,omitempty"`
	Stats       map[string]int  `json:"stats,omitempty"`
}

// Build constructs a Report and computes its Summary counts.
func Build(version, mode, target, hostname string, findings []score.Finding, warnings []string, stats map[string]int) Report {
	score.SortFindings(findings)
	sum := Summary{Total: len(findings)}
	for _, f := range findings {
		if f.Allowlisted {
			sum.Allowlisted++
			continue
		}
		sum.Active++
		if f.Score > sum.MaxRisk {
			sum.MaxRisk = f.Score
		}
		switch f.Severity {
		case score.SeverityCritical:
			sum.Critical++
		case score.SeverityHigh:
			sum.High++
		case score.SeverityMedium:
			sum.Medium++
		case score.SeverityLow:
			sum.Low++
		default:
			sum.Info++
		}
	}
	return Report{
		ToolVersion: version,
		Mode:        mode,
		Target:      target,
		Hostname:    hostname,
		GeneratedAt: time.Now().UTC(),
		Summary:     sum,
		Findings:    findings,
		Warnings:    warnings,
		Stats:       stats,
	}
}

// WriteTerminal writes a concise, severity-grouped terminal report with provenance highlights.
func WriteTerminal(w io.Writer, r Report) {
	fmt.Fprintf(w, "=== netvigil %s (v%s) ===\n", r.Mode, r.ToolVersion)
	fmt.Fprintf(w, "Target: %s | Host: %s | Time (UTC): %s\n", r.Target, r.Hostname, r.GeneratedAt.Format(time.RFC3339))
	if len(r.Stats) > 0 {
		parts := make([]string, 0, len(r.Stats))
		for k, v := range r.Stats {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		fmt.Fprintf(w, "Stats:  %s\n", strings.Join(parts, "  "))
	}
	fmt.Fprintf(w, "Summary: CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d  INFO=%d  (allowlisted=%d, max_risk=%d)\n",
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Allowlisted, r.Summary.MaxRisk)

	if len(r.Warnings) > 0 {
		fmt.Fprintln(w, "\nWarnings:")
		for _, warn := range r.Warnings {
			fmt.Fprintf(w, "  ! %s\n", warn)
		}
	}

	if r.Summary.Active == 0 {
		fmt.Fprintln(w, "\nNo active security findings.")
		if r.Summary.Allowlisted > 0 {
			fmt.Fprintf(w, "(%d finding(s) suppressed by allowlist)\n", r.Summary.Allowlisted)
		}
		return
	}

	order := []score.Severity{
		score.SeverityCritical,
		score.SeverityHigh,
		score.SeverityMedium,
		score.SeverityLow,
		score.SeverityInfo,
	}
	for _, sev := range order {
		var group []score.Finding
		for _, f := range r.Findings {
			if !f.Allowlisted && f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n--- %s (%d) ---\n", sev, len(group))
		for _, f := range group {
			fmt.Fprintf(w, "[%s | score %d | %s] %s\n", f.Severity, f.Score, f.Category, f.Title)
			fmt.Fprintf(w, "    %s\n", f.Summary)
			if f.Provenance != nil {
				if f.Provenance.User != "" || f.Provenance.BindScope != "" || f.Provenance.Service != "" {
					fmt.Fprintf(w, "    who: user=%s  service=%s  scope=%s\n",
						nonDash(f.Provenance.User), nonDash(f.Provenance.Service), nonDash(f.Provenance.BindScope))
				}
				if len(f.Provenance.Ancestry) > 0 {
					fmt.Fprintf(w, "    lineage: %s\n", score.FormatAncestry(f.Provenance.Ancestry))
				}
				if f.Provenance.MOTW != nil {
					fmt.Fprintf(w, "    origin(MOTW): zone=%s host=%s referrer=%s\n",
						f.Provenance.MOTW.ZoneName, nonDash(f.Provenance.MOTW.HostURL), nonDash(f.Provenance.MOTW.ReferrerURL))
				}
				if len(f.Provenance.PersistenceTriggers) > 0 {
					fmt.Fprintf(w, "    persistence: %s\n", strings.Join(f.Provenance.PersistenceTriggers, "; "))
				}
				if f.Provenance.MAC != "" || f.Provenance.OUIVendor != "" {
					fmt.Fprintf(w, "    device: mac=%s vendor=%s rdns=%s\n",
						nonDash(f.Provenance.MAC), nonDash(f.Provenance.OUIVendor), nonDash(f.Provenance.ReverseDNS))
				}
			}
			if f.Target.SHA256 != "" {
				fmt.Fprintf(w, "    sha256: %s\n", f.Target.SHA256)
			}
			for _, reason := range f.Reasons {
				fmt.Fprintf(w, "    * %s\n", reason)
			}
		}
	}

	if r.Summary.Allowlisted > 0 {
		fmt.Fprintf(w, "\nAllowlisted (suppressed): %d finding(s)\n", r.Summary.Allowlisted)
	}
}

func nonDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// WriteJSON writes the Report as formatted JSON to path.
func WriteJSON(path string, r Report) error {
	if err := ensureParent(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// RenderHTML returns the self-contained HTML report bytes (used by both --html and UI export).
func RenderHTML(r Report) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteHTML writes a self-contained single-file HTML report with provenance, filters, and review checkboxes.
func WriteHTML(path string, r Report) error {
	if err := ensureParent(path); err != nil {
		return err
	}
	data, err := RenderHTML(r)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func ensureParent(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		return os.MkdirAll(dir, 0o755)
	}
	return nil
}

var htmlReportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower":          strings.ToLower,
	"formatAncestry": score.FormatAncestry,
	"join":           strings.Join,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>netvigil {{.Mode}} Report — {{.Target}}</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --card2: #162033; --border: #334155; --text: #e2e8f0; --muted: #94a3b8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8; --info: #94a3b8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1260px; margin: 0 auto; padding: 24px; }
  header { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 1.5rem; }
  .meta { color: var(--muted); font-size: 0.88rem; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(125px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .card .num { font-size: 1.6rem; font-weight: 700; }
  .card .lbl { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
  .c-critical .num { color: var(--crit); }
  .c-high .num { color: var(--high); }
  .c-medium .num { color: var(--med); }
  .c-low .num { color: var(--low); }
  .c-info .num { color: var(--info); }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 16px; }
  .btn { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 0.84rem; }
  .btn.active { border-color: #60a5fa; background: #1d4ed8; }
  .btn-sm { padding: 3px 8px; font-size: 0.76rem; }
  input[type="search"] { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 12px; min-width: 240px; }
  label.toggle { font-size: 0.84rem; color: var(--muted); display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .warn { background: #422006; border: 1px solid #a16207; border-radius: 8px; padding: 12px 16px; margin-bottom: 16px; font-size: 0.9rem; }
  .finding { background: var(--card); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 12px; overflow: hidden; }
  .finding.allowlisted, .finding.reviewed { opacity: 0.55; }
  .f-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 16px; cursor: pointer; flex-wrap: wrap; }
  .f-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .f-body { padding: 0 16px 16px; border-top: 1px solid var(--border); display: none; }
  .finding.open .f-body { display: block; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; }
  .b-critical { background: var(--crit); color: #fff; }
  .b-high { background: var(--high); color: #0b1220; }
  .b-medium { background: var(--med); color: #0b1220; }
  .b-low { background: var(--low); color: #0b1220; }
  .b-info { background: var(--info); color: #0b1220; }
  .b-tag { background: #334155; color: #cbd5e1; font-weight: 600; }
  .b-lan { background: #7f1d1d; color: #fecaca; }
  .b-loop { background: #1e3a5f; color: #bae6fd; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; margin-top: 12px; }
  .box { background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-size: 0.86rem; }
  .box h4 { margin: 0 0 8px; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #93c5fd; }
  .kv { margin: 4px 0; }
  .kv span { color: var(--muted); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.79rem; word-break: break-all; color: #cbd5e1; }
  .cmd-row { display: flex; align-items: center; gap: 8px; background: #0b1220; border: 1px solid var(--border); border-radius: 6px; padding: 6px 8px; margin-top: 6px; }
  .cmd-row code { flex: 1; font-size: 0.78rem; color: #a5f3fc; word-break: break-all; }
  .reasons { margin: 8px 0 0; padding-left: 18px; color: var(--muted); font-size: 0.84rem; }
  a.ext { color: #60a5fa; text-decoration: none; font-size: 0.82rem; margin-right: 10px; }
  a.ext:hover { text-decoration: underline; }
  .empty { padding: 32px; text-align: center; color: var(--muted); background: var(--card); border: 1px solid var(--border); border-radius: 10px; }
</style>
</head>
<body data-target="{{.Target}}">
<div class="wrap">
  <header>
    <h1>netvigil Security Report — {{.Mode}}</h1>
    <div class="meta">Target: <strong>{{.Target}}</strong> · Host: {{.Hostname}} · {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}} · v{{.ToolVersion}}</div>
  </header>

  <div class="cards">
    <div class="card"><div class="num">{{.Summary.MaxRisk}}</div><div class="lbl">Max Risk</div></div>
    <div class="card c-critical"><div class="num">{{.Summary.Critical}}</div><div class="lbl">Critical</div></div>
    <div class="card c-high"><div class="num">{{.Summary.High}}</div><div class="lbl">High</div></div>
    <div class="card c-medium"><div class="num">{{.Summary.Medium}}</div><div class="lbl">Medium</div></div>
    <div class="card c-low"><div class="num">{{.Summary.Low}}</div><div class="lbl">Low</div></div>
    <div class="card c-info"><div class="num">{{.Summary.Info}}</div><div class="lbl">Info</div></div>
    <div class="card"><div class="num">{{.Summary.Allowlisted}}</div><div class="lbl">Allowlisted</div></div>
  </div>

  {{if .Warnings}}
  <div class="warn">
    <strong>Warnings:</strong>
    <ul>{{range .Warnings}}<li>{{.}}</li>{{end}}</ul>
  </div>
  {{end}}

  <div class="controls">
    <button class="btn active" data-sev="ALL">All</button>
    <button class="btn" data-sev="CRITICAL">Critical</button>
    <button class="btn" data-sev="HIGH">High</button>
    <button class="btn" data-sev="MEDIUM">Medium</button>
    <button class="btn" data-sev="LOW">Low</button>
    <button class="btn" data-sev="INFO">Info</button>
    <input type="search" id="searchBox" placeholder="Search title, user, path, MOTW URL, IP, MAC, vendor...">
    <label class="toggle"><input type="checkbox" id="showAllow"> Show allowlisted ({{.Summary.Allowlisted}})</label>
    <label class="toggle"><input type="checkbox" id="hideReviewed"> Hide reviewed</label>
  </div>

  {{if .Findings}}
  <div id="findingsList">
    {{range .Findings}}
    <div class="finding open{{if .Allowlisted}} allowlisted{{end}}" data-id="{{.ID}}" data-sev="{{.Severity}}" data-allow="{{if .Allowlisted}}1{{else}}0{{end}}">
      <div class="f-head" onclick="this.parentElement.classList.toggle('open')">
        <div class="f-left">
          <span class="badge b-{{lower (printf "%s" .Severity)}}">{{.Severity}} · {{.Score}}</span>
          <span class="badge b-tag">{{.Category}}</span>
          {{if and .Provenance (eq .Provenance.BindScope "lan-exposed")}}<span class="badge b-lan">LAN-EXPOSED</span>{{end}}
          {{if and .Provenance (eq .Provenance.BindScope "loopback")}}<span class="badge b-loop">LOOPBACK</span>{{end}}
          {{if .Allowlisted}}<span class="badge b-tag">ALLOWLISTED</span>{{end}}
          <strong>{{.Title}}</strong>
        </div>
        <label class="toggle" onclick="event.stopPropagation()">
          <input type="checkbox" class="review-cb" data-id="{{.ID}}"> Reviewed
        </label>
      </div>
      <div class="f-body">
        <div class="meta" style="margin-top:8px">{{.Summary}}</div>
        <ul class="reasons">{{range .Reasons}}<li>{{.}}</li>{{end}}</ul>

        <div class="grid2">
          <div class="box">
            <h4>Who Opened It</h4>
            {{if .Target.PID}}<div class="kv"><span>Process:</span> {{.Target.ProcessName}} (PID {{.Target.PID}})</div>{{end}}
            {{if and .Provenance .Provenance.User}}<div class="kv"><span>User:</span> {{.Provenance.User}}</div>{{end}}
            {{if and .Provenance .Provenance.Service}}<div class="kv"><span>Service:</span> {{.Provenance.Service}}</div>{{end}}
            {{if and .Provenance .Provenance.BindScope}}<div class="kv"><span>Bind Scope:</span> {{.Provenance.BindScope}}</div>{{end}}
            {{if and .Provenance .Provenance.StartTime}}<div class="kv"><span>Started:</span> {{.Provenance.StartTime}} {{if .Provenance.Uptime}}(uptime {{.Provenance.Uptime}}){{end}}</div>{{end}}
            {{if and .Provenance .Provenance.CWD}}<div class="kv mono"><span>CWD:</span> {{.Provenance.CWD}}</div>{{end}}
            {{if and .Provenance .Provenance.Ancestry}}<div class="kv mono"><span>Ancestry:</span> {{formatAncestry .Provenance.Ancestry}}</div>{{end}}
            {{if and .Provenance .Provenance.LaunchContext}}<div class="kv"><span>Launch Context:</span> {{.Provenance.LaunchContext}}</div>{{end}}
            {{if and .Provenance .Provenance.RemotePeers}}<div class="kv mono"><span>Remote Peers:</span> {{join .Provenance.RemotePeers ", "}}</div>{{end}}
            {{if .Target.Path}}<div class="kv mono"><span>Path:</span> {{.Target.Path}}</div>{{end}}
            {{if .Target.CmdLine}}<div class="kv mono"><span>CmdLine:</span> {{.Target.CmdLine}}</div>{{end}}
          </div>

          <div class="box">
            <h4>Where It Came From (Origin &amp; Trust)</h4>
            {{if and .Provenance .Provenance.OriginLocation}}<div class="kv"><span>Origin Location:</span> {{.Provenance.OriginLocation}}</div>{{end}}
            {{if and .Provenance .Provenance.MOTW}}
              <div class="kv"><span>Mark of the Web:</span> Zone {{.Provenance.MOTW.ZoneID}} ({{.Provenance.MOTW.ZoneName}})</div>
              {{if .Provenance.MOTW.HostURL}}<div class="kv mono"><span>Download URL:</span> {{.Provenance.MOTW.HostURL}}</div>{{end}}
              {{if .Provenance.MOTW.ReferrerURL}}<div class="kv mono"><span>Referrer URL:</span> {{.Provenance.MOTW.ReferrerURL}}</div>{{end}}
            {{end}}
            {{if and .Provenance .Provenance.PersistenceTriggers}}<div class="kv mono"><span>Persistence Trigger:</span> {{join .Provenance.PersistenceTriggers "; "}}</div>{{end}}
            {{if and .Provenance .Provenance.PackageOrSigner}}<div class="kv"><span>Signer / Package:</span> {{.Provenance.PackageOrSigner}}</div>{{end}}
            {{if and .Provenance .Provenance.IntelFeed}}<div class="kv"><span>Threat Intel:</span> {{.Provenance.IntelFeed}} ({{.Provenance.IntelIndicator}})</div>{{end}}
            {{if and .Provenance .Provenance.MAC}}<div class="kv mono"><span>MAC / Vendor:</span> {{.Provenance.MAC}} {{if .Provenance.OUIVendor}}({{.Provenance.OUIVendor}}){{end}}</div>{{end}}
            {{if and .Provenance .Provenance.ReverseDNS}}<div class="kv mono"><span>Reverse DNS:</span> {{.Provenance.ReverseDNS}}</div>{{end}}
            {{if and .Provenance .Provenance.Banner}}<div class="kv mono"><span>Banner:</span> {{.Provenance.Banner}}</div>{{end}}
            {{if .Target.SHA256}}<div class="kv mono"><span>SHA-256:</span> {{.Target.SHA256}}</div>{{end}}
            <div style="margin-top:8px">
              {{if .Target.SHA256}}<a class="ext" target="_blank" rel="noopener" href="https://www.virustotal.com/gui/file/{{.Target.SHA256}}">VirusTotal Hash ↗</a>{{end}}
              {{if .Target.IP}}<a class="ext" target="_blank" rel="noopener" href="https://www.virustotal.com/gui/ip-address/{{.Target.IP}}">VirusTotal IP ↗</a><a class="ext" target="_blank" rel="noopener" href="https://www.abuseipdb.com/check/{{.Target.IP}}">AbuseIPDB ↗</a>{{end}}
            </div>
          </div>
        </div>

        {{if and .Provenance .Provenance.RemediationCmds}}
        <div class="box" style="margin-top:12px">
          <h4>Investigation &amp; Remediation Commands</h4>
          {{range .Provenance.RemediationCmds}}
          <div class="cmd-row">
            <code>{{.}}</code>
            <button class="btn btn-sm" onclick="copyCmd(this)">Copy</button>
          </div>
          {{end}}
        </div>
        {{end}}
      </div>
    </div>
    {{end}}
  </div>
  {{else}}
  <div class="empty">No security findings recorded for this scan.</div>
  {{end}}
</div>
<script>
const STORAGE_KEY = 'netvigil_reviewed_' + (document.body.dataset.target || 'default');
function loadReviewed() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}'); } catch { return {}; }
}
function saveReviewed(obj) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(obj)); } catch {}
}
function copyCmd(btn) {
  const code = btn.previousElementSibling.textContent;
  navigator.clipboard.writeText(code).then(() => { btn.textContent = 'Copied!'; setTimeout(() => btn.textContent = 'Copy', 1200); });
}
(function(){
  let activeSev = 'ALL';
  const reviewed = loadReviewed();
  const buttons = document.querySelectorAll('.btn[data-sev]');
  const searchBox = document.getElementById('searchBox');
  const showAllow = document.getElementById('showAllow');
  const hideRev = document.getElementById('hideReviewed');
  const cards = document.querySelectorAll('.finding');

  document.querySelectorAll('.review-cb').forEach(cb => {
    const id = cb.dataset.id;
    if (reviewed[id]) {
      cb.checked = true;
      cb.closest('.finding').classList.add('reviewed');
    }
    cb.addEventListener('change', () => {
      if (cb.checked) reviewed[id] = true; else delete reviewed[id];
      saveReviewed(reviewed);
      cb.closest('.finding').classList.toggle('reviewed', cb.checked);
      applyFilters();
    });
  });

  function applyFilters() {
    const q = (searchBox ? searchBox.value : '').toLowerCase().trim();
    const incAllow = showAllow ? showAllow.checked : false;
    const noRev = hideRev ? hideRev.checked : false;
    cards.forEach(c => {
      const sev = c.dataset.sev;
      const isAllow = c.dataset.allow === '1';
      const isRev = c.classList.contains('reviewed');
      const ok = (activeSev === 'ALL' || sev === activeSev)
        && (!isAllow || incAllow)
        && (!isRev || !noRev)
        && (!q || c.textContent.toLowerCase().includes(q));
      c.style.display = ok ? '' : 'none';
    });
  }
  buttons.forEach(b => b.addEventListener('click', () => {
    buttons.forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    activeSev = b.dataset.sev;
    applyFilters();
  }));
  if (searchBox) searchBox.addEventListener('input', applyFilters);
  if (showAllow) showAllow.addEventListener('change', applyFilters);
  if (hideRev) hideRev.addEventListener('change', applyFilters);
  applyFilters();
})();
</script>
</body>
</html>
`))
