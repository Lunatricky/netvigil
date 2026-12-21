package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netguard/internal/score"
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

// WriteTerminal writes a concise, severity-grouped terminal report.
func WriteTerminal(w io.Writer, r Report) {
	fmt.Fprintf(w, "=== netguard %s (%s) ===\n", r.Mode, r.ToolVersion)
	fmt.Fprintf(w, "Target: %s | Host: %s | Time (UTC): %s\n", r.Target, r.Hostname, r.GeneratedAt.Format(time.RFC3339))
	if len(r.Stats) > 0 {
		parts := make([]string, 0, len(r.Stats))
		for k, v := range r.Stats {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		fmt.Fprintf(w, "Stats:  %s\n", strings.Join(parts, "  "))
	}
	fmt.Fprintf(w, "Summary: CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d  INFO=%d  (allowlisted=%d)\n",
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Allowlisted)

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

// WriteHTML writes a self-contained single-file HTML report with severity badges and interactive filters.
func WriteHTML(path string, r Report) error {
	if err := ensureParent(path); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return htmlReportTmpl.Execute(f, r)
}

func ensureParent(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		return os.MkdirAll(dir, 0o755)
	}
	return nil
}

var htmlReportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower": strings.ToLower,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>netguard {{.Mode}} Report — {{.Target}}</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8; --info: #94a3b8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1200px; margin: 0 auto; padding: 24px; }
  header { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 1.5rem; }
  .meta { color: var(--muted); font-size: 0.9rem; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .card .num { font-size: 1.6rem; font-weight: 700; }
  .card .lbl { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
  .c-critical .num { color: var(--crit); }
  .c-high .num { color: var(--high); }
  .c-medium .num { color: var(--med); }
  .c-low .num { color: var(--low); }
  .c-info .num { color: var(--info); }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 16px; }
  .btn { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 0.85rem; }
  .btn.active { border-color: #60a5fa; background: #1d4ed8; }
  input[type="search"] { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 12px; min-width: 240px; }
  label.toggle { font-size: 0.85rem; color: var(--muted); display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .warn { background: #422006; border: 1px solid #a16207; border-radius: 8px; padding: 12px 16px; margin-bottom: 16px; font-size: 0.9rem; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 10px; overflow: hidden; border: 1px solid var(--border); }
  th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 0.9rem; }
  th { background: #0b1220; color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
  tr.allowlisted { opacity: 0.55; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; color: #0b1220; }
  .b-critical { background: var(--crit); color: #fff; }
  .b-high { background: var(--high); color: #0b1220; }
  .b-medium { background: var(--med); color: #0b1220; }
  .b-low { background: var(--low); color: #0b1220; }
  .b-info { background: var(--info); color: #0b1220; }
  .b-allow { background: #334155; color: #cbd5e1; margin-left: 6px; }
  .reasons { margin: 6px 0 0; padding-left: 18px; color: var(--muted); font-size: 0.84rem; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; word-break: break-all; color: #cbd5e1; }
  .empty { padding: 32px; text-align: center; color: var(--muted); background: var(--card); border: 1px solid var(--border); border-radius: 10px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>netguard Security Report — {{.Mode}}</h1>
    <div class="meta">Target: <strong>{{.Target}}</strong> · Host: {{.Hostname}} · {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}} · v{{.ToolVersion}}</div>
  </header>

  <div class="cards">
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
    <input type="search" id="searchBox" placeholder="Filter by title, path, IP, port, SHA-256...">
    <label class="toggle"><input type="checkbox" id="showAllow"> Show allowlisted ({{.Summary.Allowlisted}})</label>
  </div>

  {{if .Findings}}
  <table id="findingsTable">
    <thead>
      <tr>
        <th style="width:120px">Severity</th>
        <th style="width:110px">Category</th>
        <th>Finding &amp; Scoring Reasons</th>
        <th style="width:260px">Target</th>
      </tr>
    </thead>
    <tbody>
      {{range .Findings}}
      <tr class="finding-row{{if .Allowlisted}} allowlisted{{end}}" data-sev="{{.Severity}}" data-allow="{{if .Allowlisted}}1{{else}}0{{end}}">
        <td>
          <span class="badge b-{{lower (printf "%s" .Severity)}}">{{.Severity}}</span>
          {{if .Allowlisted}}<span class="badge b-allow">ALLOWED</span>{{end}}
          <div class="meta" style="margin-top:4px">Score: {{.Score}}/100</div>
        </td>
        <td>{{.Category}}</td>
        <td>
          <strong>{{.Title}}</strong>
          <div>{{.Summary}}</div>
          {{if .Allowlisted}}<div class="meta">Allowlist ID: {{.AllowlistID}} {{if .AllowlistNote}}({{.AllowlistNote}}){{end}}</div>{{end}}
          <ul class="reasons">
            {{range .Reasons}}<li>{{.}}</li>{{end}}
          </ul>
        </td>
        <td class="mono">
          {{if .Target.IP}}IP: {{.Target.IP}}{{if .Target.Port}}:{{.Target.Port}}{{end}}<br>{{end}}
          {{if .Target.PID}}PID: {{.Target.PID}} ({{.Target.ProcessName}})<br>{{end}}
          {{if .Target.Path}}Path: {{.Target.Path}}<br>{{end}}
          {{if .Target.SHA256}}SHA256: {{.Target.SHA256}}<br>{{end}}
          {{if .Target.Signer}}Signer: {{.Target.Signer}}<br>{{end}}
        </td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <div class="empty">No security findings recorded for this scan.</div>
  {{end}}
</div>
<script>
(function(){
  let activeSev = 'ALL';
  const buttons = document.querySelectorAll('.btn[data-sev]');
  const searchBox = document.getElementById('searchBox');
  const showAllow = document.getElementById('showAllow');
  const rows = document.querySelectorAll('tr.finding-row');

  function applyFilters() {
    const q = (searchBox ? searchBox.value : '').toLowerCase().trim();
    const incAllow = showAllow ? showAllow.checked : false;
    rows.forEach(r => {
      const sev = r.dataset.sev;
      const isAllow = r.dataset.allow === '1';
      const sevOk = (activeSev === 'ALL' || sev === activeSev);
      const allowOk = (!isAllow || incAllow);
      const textOk = (!q || r.textContent.toLowerCase().includes(q));
      r.style.display = (sevOk && allowOk && textOk) ? '' : 'none';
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
  applyFilters();
})();
</script>
</body>
</html>
`))
