"""
Finding + Report: how we collect and output results.

This is a nice example of composition: a Report *has* many Findings.
"""

import json
from datetime import datetime


class Finding:
    """One single issue discovered during a scan."""

    def __init__(self, title, severity, url, description, evidence=""):
        self.title = title
        self.severity = severity      # "Info" | "Low" | "Medium" | "High" | "Critical"
        self.url = url
        self.description = description
        self.evidence = evidence
        self.found_at = datetime.now().isoformat(timespec="seconds")

    def to_dict(self):
        return {
            "title": self.title,
            "severity": self.severity,
            "url": self.url,
            "description": self.description,
            "evidence": self.evidence,
            "found_at": self.found_at,
        }

    def __str__(self):
        return f"[{self.severity}] {self.title} -> {self.url}"


class Report:
    """Collects Findings from every module and can render them."""

    SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

    def __init__(self, target):
        self.target = target
        self.started_at = datetime.now().isoformat(timespec="seconds")
        self.findings = []

    def add(self, finding: Finding):
        self.findings.append(finding)

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: self.SEVERITY_ORDER.get(f.severity, 99))

    def summary(self):
        counts = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_json(self, path):
        data = {
            "target": self.target,
            "started_at": self.started_at,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)

    def to_text(self):
        lines = [
            f"Vulnerability Scan Report",
            f"Target: {self.target}",
            f"Started: {self.started_at}",
            f"Total findings: {len(self.findings)}  {self.summary()}",
            "-" * 60,
        ]
        for f in self.sorted_findings():
            lines.append(str(f))
            lines.append(f"  Description: {f.description}")
            if f.evidence:
                lines.append(f"  Evidence: {f.evidence}")
            lines.append("")
        return "\n".join(lines)

    def to_html(self, path):
        rows = ""
        colors = {"Critical": "#7a0000", "High": "#c0392b", "Medium": "#e67e22",
                  "Low": "#2980b9", "Info": "#7f8c8d"}
        for f in self.sorted_findings():
            color = colors.get(f.severity, "#333")
            rows += f"""
            <tr>
                <td><span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;">{f.severity}</span></td>
                <td>{f.title}</td>
                <td><code>{f.url}</code></td>
                <td>{f.description}</td>
                <td><code>{f.evidence}</code></td>
            </tr>"""
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Scan Report - {self.target}</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 30px; background:#f7f7f9; }}
h1 {{ color: #2c3e50; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; vertical-align: top; }}
th {{ background: #2c3e50; color: #fff; }}
</style></head>
<body>
<h1>Vulnerability Scan Report</h1>
<p><b>Target:</b> {self.target}<br><b>Started:</b> {self.started_at}<br>
<b>Summary:</b> {self.summary()}</p>
<table>
<tr><th>Severity</th><th>Title</th><th>URL</th><th>Description</th><th>Evidence</th></tr>
{rows}
</table>
</body></html>"""
        with open(path, "w") as fh:
            fh.write(html)
