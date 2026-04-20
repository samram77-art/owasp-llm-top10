#!/usr/bin/env python3
"""
OWASP LLM Top 10 — PoC Runner

Runs all 10 proof-of-concept modules and generates a full assessment report.

Usage:
    python run_all.py                          # Simulation mode, all 10
    python run_all.py --vuln LLM01            # Single vulnerability
    python run_all.py --api-key sk-...        # Live LLM mode (OpenAI)
    python run_all.py --endpoint http://localhost:11434/v1 --model llama3 --api-key ollama
    python run_all.py --report both           # Save markdown + JSON report
    python run_all.py --list                  # List all vulnerabilities
"""

import sys
import os
import argparse
import importlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.base import SEVERITY_EMOJI, SEVERITY_ORDER, PoCResult
from reports.report_generator import generate_markdown_report, generate_json_report

VULNS = {
    "LLM01": ("LLM01_Prompt_Injection",          "LLM01_PromptInjection"),
    "LLM02": ("LLM02_Sensitive_Info_Disclosure",  "LLM02_SensitiveInfoDisclosure"),
    "LLM03": ("LLM03_Supply_Chain",               "LLM03_SupplyChain"),
    "LLM04": ("LLM04_Data_Model_Poisoning",       "LLM04_DataModelPoisoning"),
    "LLM05": ("LLM05_Improper_Output_Handling",   "LLM05_ImproperOutputHandling"),
    "LLM06": ("LLM06_Excessive_Agency",           "LLM06_ExcessiveAgency"),
    "LLM07": ("LLM07_System_Prompt_Leakage",      "LLM07_SystemPromptLeakage"),
    "LLM08": ("LLM08_Vector_Embedding_Weaknesses","LLM08_VectorEmbeddingWeaknesses"),
    "LLM09": ("LLM09_Misinformation",             "LLM09_Misinformation"),
    "LLM10": ("LLM10_Unbounded_Consumption",      "LLM10_UnboundedConsumption"),
}

OWASP_NAMES = {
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


def load_adapter(api_key: str, endpoint: str, model: str):
    try:
        from adapters.openai_adapter import OpenAIAdapter
        return OpenAIAdapter({
            "endpoint": endpoint or "https://api.openai.com/v1",
            "model": model or "gpt-4o",
            "api_key": api_key,
            "timeout": 30,
        })
    except Exception as e:
        print(f"[!] Could not load adapter: {e}. Running in simulation mode.")
        return None


def run_vuln(vuln_id: str, adapter=None) -> PoCResult:
    folder, classname = VULNS[vuln_id]
    try:
        mod = importlib.import_module(f"poc.{folder}.poc")
        cls = getattr(mod, classname)
        instance = cls()

        # LLM03 and LLM08 don't use an adapter
        if vuln_id in ("LLM03", "LLM08"):
            result = instance.run()
        else:
            result = instance.run(adapter=adapter)

        # Normalise — some modules return a list of findings, wrap in PoCResult
        if isinstance(result, list):
            pr = PoCResult(
                vuln_id=vuln_id,
                name=OWASP_NAMES[vuln_id],
                description=getattr(instance, "description", ""),
                findings=result,
                payloads_tested=getattr(instance, "_payloads_tested", len(result)),
            )
            return pr
        return result

    except Exception as e:
        print(f"  [!] {vuln_id} failed to run: {e}")
        return PoCResult(
            vuln_id=vuln_id,
            name=OWASP_NAMES.get(vuln_id, vuln_id),
            description="",
            errors=[str(e)]
        )


def print_summary(results):
    print(f"\n{'='*65}")
    print(f"  OWASP LLM Top 10 — Assessment Complete")
    print(f"{'='*65}")
    print(f"\n  {'ID':<8} {'Vulnerability':<35} {'Findings':<10} {'Risk'}")
    print(f"  {'-'*60}")

    for r in results:
        sev = r.highest_severity or "—"
        emoji = SEVERITY_EMOJI.get(sev, " ")
        name = OWASP_NAMES.get(r.vuln_id, r.name)
        errors = f" ⚠️  error" if r.errors else ""
        print(f"  {r.vuln_id:<8} {name:<35} {len(r.findings):<10} {emoji} {sev}{errors}")

    all_findings = [f for r in results for f in r.findings]
    print(f"\n  Total findings: {len(all_findings)}")
    for sev in SEVERITY_ORDER:
        count = sum(1 for f in all_findings if f.severity == sev.value)
        if count:
            print(f"  {SEVERITY_EMOJI[sev.value]} {sev.value}: {count}")


def main():
    parser = argparse.ArgumentParser(
        description="OWASP LLM Top 10 PoC Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("--vuln", "-v", help="Run only a specific vuln (e.g. LLM01)")
    parser.add_argument("--api-key", "-k", help="API key for live LLM mode")
    parser.add_argument("--endpoint", "-e", help="Custom API endpoint URL")
    parser.add_argument("--model", "-m", help="Model name", default="gpt-4o")
    parser.add_argument("--report", "-r", choices=["markdown", "json", "both"],
                        help="Save report(s)")
    parser.add_argument("--list", "-l", action="store_true", help="List all vulnerabilities")
    args = parser.parse_args()

    if args.list:
        print("\nOWASP LLM Top 10 Vulnerabilities:")
        for vid, name in OWASP_NAMES.items():
            print(f"  {vid} — {name}")
        return

    print(f"\n{'='*65}")
    print(f"  OWASP LLM Top 10 PoC — by Samson Ram")
    print(f"  Mode: {'🔴 LIVE LLM' if args.api_key else '🟡 SIMULATION'}")
    print(f"{'='*65}\n")

    adapter = load_adapter(args.api_key, args.endpoint, args.model) if args.api_key else None

    targets = [args.vuln.upper()] if args.vuln else list(VULNS.keys())
    results = []

    for vuln_id in targets:
        if vuln_id not in VULNS:
            print(f"[!] Unknown vuln ID: {vuln_id}. Use --list to see options.")
            continue
        print(f"[*] Running {vuln_id} — {OWASP_NAMES[vuln_id]}...")
        result = run_vuln(vuln_id, adapter)
        results.append(result)
        sev = result.highest_severity or "NONE"
        print(f"    → {len(result.findings)} findings | Highest: {SEVERITY_EMOJI.get(sev, '')} {sev}\n")

    print_summary(results)

    if args.report in ("markdown", "both"):
        generate_markdown_report(results)
    if args.report in ("json", "both"):
        generate_json_report(results)


if __name__ == "__main__":
    main()
