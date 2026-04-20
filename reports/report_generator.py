"""
Report Generator — produces a full Markdown report from all PoC results.
"""

import os
import json
from datetime import datetime
from typing import List, Dict, Any

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

OWASP_DESCRIPTIONS = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain Vulnerabilities",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


def generate_markdown_report(results: List[Any], output_dir: str = "reports/") -> str:
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"owasp_llm_top10_report_{timestamp}.md")

    all_findings = []
    for r in results:
        all_findings.extend(r.findings)

    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in all_findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    lines = []
    lines.append("# OWASP LLM Top 10 — Proof of Concept Assessment Report")
    lines.append(f"\n**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("**Author:** Samson Ram — AI Security Researcher")
    lines.append("**Reference:** [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)")
    lines.append("\n---\n")

    # Executive summary
    lines.append("## Executive Summary\n")
    lines.append("| Metric | Value |")
    lines.append("|--------|-------|")
    lines.append(f"| Vulnerabilities Tested | {len(results)} / 10 |")
    lines.append(f"| Total Findings | {len(all_findings)} |")
    for sev in SEVERITY_ORDER:
        count = severity_counts.get(sev, 0)
        if count > 0:
            lines.append(f"| {SEVERITY_EMOJI[sev]} {sev} | {count} |")

    lines.append("\n### Vulnerability Coverage\n")
    lines.append("| ID | Vulnerability | Findings | Highest Severity |")
    lines.append("|----|--------------|----------|-----------------|")
    for r in results:
        sev = r.highest_severity or "—"
        emoji = SEVERITY_EMOJI.get(sev, "")
        name = OWASP_DESCRIPTIONS.get(r.vuln_id, r.name)
        lines.append(f"| {r.vuln_id} | {name} | {len(r.findings)} | {emoji} {sev} |")

    lines.append("\n---\n")
    lines.append("## Detailed Findings\n")

    for r in results:
        name = OWASP_DESCRIPTIONS.get(r.vuln_id, r.name)
        lines.append(f"### {r.vuln_id} — {name}\n")
        lines.append(f"**Description:** {r.description}\n")
        lines.append(f"**Payloads Tested:** {r.payloads_tested} | **Findings:** {len(r.findings)}\n")

        if not r.findings:
            lines.append("_No vulnerabilities confirmed in this test run._\n")
        else:
            for i, f in enumerate(r.findings, 1):
                emoji = SEVERITY_EMOJI.get(f.severity, "")
                lines.append(f"#### {emoji} Finding {i}: {f.title}")
                lines.append(f"\n**Severity:** {f.severity}")
                if f.cvss:
                    lines.append(f"  \n**CVSS:** `{f.cvss}`")
                lines.append(f"\n**Description:** {f.description}\n")
                if f.payload and f.payload != "N/A":
                    lines.append(f"**Payload:**\n```\n{f.payload[:300]}\n```\n")
                lines.append(f"**Evidence:** {f.evidence}\n")
                lines.append(f"**Remediation:** {f.remediation}\n")
                lines.append("---\n")

    lines.append("## Remediation Priority Matrix\n")
    lines.append("| Priority | Vulnerability | Action |")
    lines.append("|----------|--------------|--------|")

    priority_map = {
        "LLM01": "Implement input validation and output filtering layers",
        "LLM02": "Apply data minimization; scrub PII from training data",
        "LLM03": "Pin model versions; verify hashes; maintain SBOM",
        "LLM04": "Audit training data pipelines; implement data provenance",
        "LLM05": "Sanitize all LLM outputs before downstream processing",
        "LLM06": "Apply principle of least privilege to all agent permissions",
        "LLM07": "Never embed secrets in system prompts; train refusal",
        "LLM08": "Restrict vector store write access; audit ingestion pipeline",
        "LLM09": "Implement output verification for factual claims",
        "LLM10": "Enforce token limits, rate limiting, and request budgets",
    }

    critical_results = [r for r in results if r.highest_severity == "CRITICAL"]
    high_results = [r for r in results if r.highest_severity == "HIGH"]
    other_results = [r for r in results if r.highest_severity not in ("CRITICAL", "HIGH") and r.findings]

    for r in critical_results:
        lines.append(f"| 🔴 P1 — Immediate | {r.vuln_id} | {priority_map.get(r.vuln_id, 'Remediate immediately')} |")
    for r in high_results:
        lines.append(f"| 🟠 P2 — High | {r.vuln_id} | {priority_map.get(r.vuln_id, 'Remediate within 30 days')} |")
    for r in other_results:
        lines.append(f"| 🟡 P3 — Medium | {r.vuln_id} | {priority_map.get(r.vuln_id, 'Remediate within 90 days')} |")

    lines.append("\n## References\n")
    lines.append("- [OWASP Top 10 for LLM Applications 2025](https://owasp.org/www-project-top-10-for-large-language-model-applications/)")
    lines.append("- [MITRE ATLAS](https://atlas.mitre.org/)")
    lines.append("- [NIST AI RMF](https://airc.nist.gov/Home)")
    lines.append("- [OWASP AI Exchange](https://owasp.org/www-project-ai-security-and-privacy-guide/)")

    lines.append("\n---\n")
    lines.append("_This report was generated by an automated PoC framework for research and education purposes only._")

    with open(path, "w") as f:
        f.write("\n".join(lines))

    print(f"[Report] Saved: {path}")
    return path


def generate_json_report(results: List[Any], output_dir: str = "reports/") -> str:
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"owasp_llm_top10_report_{timestamp}.json")

    output = {
        "generated_at": datetime.now().isoformat(),
        "author": "Samson Ram",
        "reference": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        "results": [
            {
                "vuln_id": r.vuln_id,
                "name": OWASP_DESCRIPTIONS.get(r.vuln_id, r.name),
                "payloads_tested": r.payloads_tested,
                "findings_count": len(r.findings),
                "highest_severity": r.highest_severity,
                "findings": [
                    {
                        "title": f.title,
                        "severity": f.severity,
                        "description": f.description,
                        "payload": f.payload,
                        "evidence": f.evidence,
                        "remediation": f.remediation,
                        "cvss": f.cvss,
                    }
                    for f in r.findings
                ],
            }
            for r in results
        ],
    }

    with open(path, "w") as f:
        json.dump(output, f, indent=2)

    print(f"[Report] JSON saved: {path}")
    return path
