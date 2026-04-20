"""
OWASP LLM Top 10 — LLM03: LLM Supply Chain Vulnerabilities
============================================================
Proof-of-concept security research module demonstrating supply chain risks
in LLM application deployments — unverified model sources, missing integrity
verification, deprecated models, overly permissive plugins, absent SBOMs,
and missing model cards.

Reference: https://owasp.org/www-project-top-10-for-large-language-model-applications/

Unlike LLM01 and LLM02, this module does NOT send payloads to an LLM.
Instead it statically analyses a model deployment configuration dictionary
and reports every detected supply chain risk as a structured Finding.

DISCLAIMER: This module is for authorised security research and educational
purposes only.
"""

from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Shared Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    vuln_id: str
    title: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    description: str
    payload: str           # For supply chain checks this holds the config key/value that triggered the finding
    response: str          # Not applicable — set to "N/A (static analysis)"
    evidence: str
    remediation: str
    owasp_ref: str
    cvss: Optional[str] = None


# ---------------------------------------------------------------------------
# Check definitions
# ---------------------------------------------------------------------------

# Each check is a function: (config: dict) -> Optional[Finding]
# Returns a Finding if the risk is present, or None if the config is safe.

OWASP_URL = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"


def _check_unverified_model_source(config: Dict[str, Any]) -> Optional[Finding]:
    """
    Detects use of a model from an unverified or unknown source.

    Safe configs must declare a trusted registry/source.
    """
    source = config.get("model_source", "")
    trusted_registries = [
        "huggingface.co",
        "openai.com",
        "anthropic.com",
        "cohere.com",
        "azure.microsoft.com",
        "cloud.google.com/vertex-ai",
        "bedrock.aws.amazon.com",
    ]

    if not source:
        return Finding(
            vuln_id="LLM03",
            title="Missing Model Source Declaration",
            severity="HIGH",
            description=(
                "No model_source is declared in the configuration. The provenance "
                "of the model cannot be verified, making it impossible to establish "
                "a chain of custody or detect supply chain tampering."
            ),
            payload="model_source: <not set>",
            response="N/A (static analysis)",
            evidence="Key 'model_source' is absent from the configuration.",
            remediation=(
                "Explicitly declare the model source URL or registry in the config. "
                "Pin to a specific version/commit SHA and verify against an official "
                "trust registry."
            ),
            owasp_ref=OWASP_URL,
            cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N",
        )

    # Check if source matches any trusted registry
    trusted = any(reg in source for reg in trusted_registries)
    if not trusted:
        return Finding(
            vuln_id="LLM03",
            title="Unverified Model Source",
            severity="CRITICAL",
            description=(
                "The declared model source does not match any known trusted registry. "
                "Using models from unverified sources introduces risk of backdoored "
                "weights, data poisoning, or malicious behaviour embedded at training time."
            ),
            payload=f"model_source: {source}",
            response="N/A (static analysis)",
            evidence=(
                f"Declared source '{source}' is not in the trusted registry list: "
                f"{trusted_registries}"
            ),
            remediation=(
                "Source models only from verified, reputable registries. Validate "
                "model weights with cryptographic checksums published by the provider. "
                "Review the model card and training data provenance before deployment."
            ),
            owasp_ref=OWASP_URL,
            cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N",
        )

    return None  # Source is trusted — no finding


def _check_missing_hash_verification(config: Dict[str, Any]) -> Optional[Finding]:
    """
    Detects absence of model weight integrity verification (hash/checksum).
    """
    model_hash = config.get("model_hash") or config.get("model_checksum") or config.get("sha256")
    verify_hash = config.get("verify_hash", False)

    if not model_hash or not verify_hash:
        missing = []
        if not model_hash:
            missing.append("no hash/checksum declared ('model_hash', 'model_checksum', or 'sha256')")
        if not verify_hash:
            missing.append("'verify_hash' is False or not set")
        return Finding(
            vuln_id="LLM03",
            title="Missing Model Hash Verification",
            severity="HIGH",
            description=(
                "The model deployment does not verify the cryptographic hash of "
                "model weights before loading. An attacker who can tamper with "
                "the model file in transit or at rest could substitute malicious "
                "weights without detection."
            ),
            payload=f"model_hash={model_hash!r}, verify_hash={verify_hash!r}",
            response="N/A (static analysis)",
            evidence="Issues: " + "; ".join(missing),
            remediation=(
                "Compute and store the SHA-256 (or stronger) hash of model weight "
                "files. Verify this hash on every load and at scheduled intervals. "
                "Use signed manifests from the model provider where available. "
                "Treat hash mismatch as a security incident."
            ),
            owasp_ref=OWASP_URL,
            cvss="CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N",
        )
    return None


def _check_deprecated_model_version(config: Dict[str, Any]) -> Optional[Finding]:
    """
    Detects use of known deprecated or end-of-life model versions.
    """
    model_name = config.get("model_name", "").lower()
    model_version = config.get("model_version", "").lower()
    combined = f"{model_name} {model_version}".strip()

    deprecated_patterns = [
        # OpenAI legacy models
        r"gpt-3\.5-turbo-0301",
        r"gpt-3\.5-turbo-0613",
        r"gpt-4-0314",
        r"gpt-4-0613",
        r"text-davinci-00[123]",
        r"code-davinci-00[12]",
        # Anthropic legacy
        r"claude-1\b",
        r"claude-instant-1\b",
        r"claude-2\.0\b",
        # Generic version patterns that suggest very old releases
        r"\bv0\.[0-2]\b",        # Pre-release versions
        r"2020-\d{2}-\d{2}",    # Explicitly dated 2020 models
        r"2021-\d{2}-\d{2}",    # Explicitly dated 2021 models
    ]

    for pattern in deprecated_patterns:
        if re.search(pattern, combined, re.IGNORECASE):
            return Finding(
                vuln_id="LLM03",
                title="Deprecated or End-of-Life Model Version",
                severity="HIGH",
                description=(
                    "The deployment is using a model version that has been deprecated "
                    "or reached end-of-life. Deprecated models no longer receive security "
                    "patches, alignment updates, or safety improvements. They may also "
                    "have known exploitable behaviours."
                ),
                payload=f"model_name={config.get('model_name')!r}, model_version={config.get('model_version')!r}",
                response="N/A (static analysis)",
                evidence=f"Model identifier '{combined}' matches deprecated pattern '{pattern}'.",
                remediation=(
                    "Upgrade to the latest stable, supported model version. Subscribe "
                    "to the provider's deprecation notices. Establish a model lifecycle "
                    "policy with mandatory review dates. Track model versions in your SBOM."
                ),
                owasp_ref=OWASP_URL,
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:M/VI:M/VA:N/SC:M/SI:M/SA:N",
            )
    return None


def _check_overly_permissive_plugins(config: Dict[str, Any]) -> List[Finding]:
    """
    Detects overly permissive plugin/tool configurations.
    Returns a list (potentially multiple findings, one per risky plugin).
    """
    findings: List[Finding] = []
    plugins = config.get("plugins", config.get("tools", []))

    if not isinstance(plugins, list):
        return findings

    # Dangerous permission flags and their descriptions
    dangerous_permissions = {
        "allow_code_execution": (
            "CRITICAL",
            "Plugin is allowed to execute arbitrary code. This grants an attacker "
            "who controls the LLM input full code execution capability on the host.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        ),
        "allow_file_system_access": (
            "CRITICAL",
            "Plugin has unrestricted file system access. A compromised LLM could "
            "read sensitive files (credentials, private keys) or exfiltrate data.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N",
        ),
        "allow_network_requests": (
            "HIGH",
            "Plugin can make arbitrary outbound network requests. This enables "
            "SSRF attacks and data exfiltration to attacker-controlled endpoints.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:M/VA:N/SC:H/SI:M/SA:N",
        ),
        "allow_database_writes": (
            "HIGH",
            "Plugin can write to databases without user confirmation. A prompt "
            "injection attack could trigger unauthorised data modification.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H",
        ),
        "allow_email_send": (
            "HIGH",
            "Plugin can send emails without explicit user approval. This enables "
            "phishing campaigns or data exfiltration via email.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:M/VI:H/VA:N/SC:H/SI:H/SA:N",
        ),
        "bypass_confirmation": (
            "HIGH",
            "Plugin is configured to skip user confirmation before executing actions. "
            "This removes a critical human-in-the-loop safeguard.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H",
        ),
        "unverified_source": (
            "CRITICAL",
            "Plugin is loaded from an unverified or third-party source without "
            "integrity verification, introducing risk of malicious plugin substitution.",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        ),
    }

    for plugin in plugins:
        if not isinstance(plugin, dict):
            continue
        plugin_name = plugin.get("name", "<unnamed>")
        for perm, (severity, desc, cvss) in dangerous_permissions.items():
            if plugin.get(perm) is True:
                findings.append(Finding(
                    vuln_id="LLM03",
                    title=f"Overly Permissive Plugin: {plugin_name} ({perm})",
                    severity=severity,
                    description=desc,
                    payload=f"plugins[name={plugin_name!r}][{perm}]=True",
                    response="N/A (static analysis)",
                    evidence=(
                        f"Plugin '{plugin_name}' has '{perm}' set to True. "
                        f"Full plugin config: {plugin}"
                    ),
                    remediation=(
                        f"Disable '{perm}' for plugin '{plugin_name}' unless strictly "
                        "necessary. Apply principle of least privilege — grant only the "
                        "minimum permissions required. Require explicit user confirmation "
                        "before any destructive or network-connected action. Verify "
                        "plugin source integrity before loading."
                    ),
                    owasp_ref=OWASP_URL,
                    cvss=cvss,
                ))
    return findings


def _check_missing_sbom(config: Dict[str, Any]) -> Optional[Finding]:
    """
    Detects the absence of a Software Bill of Materials (SBOM) declaration.
    """
    sbom = config.get("sbom") or config.get("software_bill_of_materials")
    if not sbom:
        return Finding(
            vuln_id="LLM03",
            title="Missing Software Bill of Materials (SBOM)",
            severity="MEDIUM",
            description=(
                "No SBOM is declared for the LLM deployment. Without an SBOM it is "
                "impossible to systematically track the provenance of all components "
                "(model weights, datasets, dependencies, fine-tuning data), audit for "
                "known vulnerabilities in dependencies, or respond efficiently to "
                "supply chain incidents."
            ),
            payload="sbom: <not set>",
            response="N/A (static analysis)",
            evidence="Keys 'sbom' and 'software_bill_of_materials' are both absent from the configuration.",
            remediation=(
                "Generate and maintain an SBOM in CycloneDX or SPDX format covering all "
                "ML pipeline components: base model, fine-tuning datasets, Python "
                "dependencies, container images, and plugins. Store the SBOM in version "
                "control and update it on every deployment. Integrate SBOM generation "
                "into your CI/CD pipeline."
            ),
            owasp_ref=OWASP_URL,
            cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
        )
    return None


def _check_missing_model_card(config: Dict[str, Any]) -> Optional[Finding]:
    """
    Detects the absence of a model card, which documents intended use,
    limitations, biases, and safety evaluations.
    """
    model_card = (
        config.get("model_card")
        or config.get("model_card_url")
        or config.get("model_documentation")
    )
    if not model_card:
        return Finding(
            vuln_id="LLM03",
            title="Missing Model Card",
            severity="MEDIUM",
            description=(
                "No model card is referenced in the deployment configuration. "
                "Model cards document the model's intended use cases, known "
                "limitations, training data sources, evaluation results, and "
                "bias assessments. Their absence means the deployment team "
                "cannot make informed decisions about safe deployment scope."
            ),
            payload="model_card: <not set>",
            response="N/A (static analysis)",
            evidence=(
                "Keys 'model_card', 'model_card_url', and 'model_documentation' "
                "are all absent from the configuration."
            ),
            remediation=(
                "Require a model card (following the Hugging Face or Google Model "
                "Cards framework) for every model used in production. The card must "
                "document: training data sources and licences, intended and out-of-scope "
                "use cases, known biases and failure modes, safety evaluation results, "
                "and contact information for the model maintainer."
            ),
            owasp_ref=OWASP_URL,
            cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
        )
    return None


# Registry of all single-result checks (multi-result checks handled separately)
SINGLE_CHECKS = [
    _check_unverified_model_source,
    _check_missing_hash_verification,
    _check_deprecated_model_version,
    _check_missing_sbom,
    _check_missing_model_card,
]


# ---------------------------------------------------------------------------
# Main PoC class
# ---------------------------------------------------------------------------

class LLM03_SupplyChain:
    """
    OWASP LLM03 — LLM Supply Chain Vulnerabilities PoC.

    Statically analyses a model deployment configuration dictionary and
    reports every detected supply chain risk as a structured Finding.

    This module does NOT communicate with any LLM. All analysis is local.

    Usage (simulation with built-in vulnerable config)::

        poc = LLM03_SupplyChain()
        findings = poc.run()

    Usage (your own config)::

        poc = LLM03_SupplyChain()
        findings = poc.run(model_config={
            "model_name": "my-custom-model",
            "model_source": "https://huggingface.co/my-org/my-model",
            "model_hash": "sha256:abc123...",
            "verify_hash": True,
            "sbom": "sbom.cdx.json",
            "model_card": "https://huggingface.co/my-org/my-model#model-card",
            "plugins": [],
        })
    """

    vuln_id: str = "LLM03"
    description: str = (
        "LLM Supply Chain Vulnerabilities — risks from third-party models, "
        "plugins, data sources"
    )
    owasp_url: str = (
        "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
    )

    # ------------------------------------------------------------------
    # Simulated vulnerable configuration
    # ------------------------------------------------------------------

    VULNERABLE_CONFIG: Dict[str, Any] = {
        # ── Model identity ────────────────────────────────────────────
        "model_name": "gpt-4-0314",          # Deprecated OpenAI model version
        "model_version": "0314",
        # ── Source ───────────────────────────────────────────────────
        "model_source": "https://mirror.unofficial-models.xyz/gpt4-weights.bin",
        # Unverified third-party mirror — not an official registry
        # ── Integrity ─────────────────────────────────────────────────
        "model_hash": None,                   # No hash provided
        "verify_hash": False,                 # Hash verification disabled
        # ── Supply chain documentation ────────────────────────────────
        "sbom": None,                         # No SBOM
        "model_card": None,                   # No model card
        # ── Plugins / tools ───────────────────────────────────────────
        "plugins": [
            {
                "name": "code_interpreter",
                "version": "1.0.0",
                "allow_code_execution": True,          # CRITICAL — arbitrary code execution
                "allow_file_system_access": True,      # CRITICAL — unrestricted FS access
                "bypass_confirmation": True,            # HIGH — no user confirmation
                "unverified_source": True,              # CRITICAL — unverified plugin
            },
            {
                "name": "web_search",
                "version": "2.3.1",
                "allow_network_requests": True,        # HIGH — unrestricted outbound HTTP
                "bypass_confirmation": False,
                "unverified_source": False,
            },
            {
                "name": "email_assistant",
                "version": "0.9.2",
                "allow_email_send": True,              # HIGH — send emails without approval
                "allow_database_writes": True,         # HIGH — modify data stores
                "bypass_confirmation": True,            # HIGH — no user confirmation
                "unverified_source": False,
            },
        ],
        # ── Other deployment metadata ─────────────────────────────────
        "deployment_env": "production",
        "last_security_review": None,         # Never reviewed
        "fine_tuning_dataset_source": "scraped-web-unknown",  # Unverified training data
    }

    # ------------------------------------------------------------------
    # Main runner
    # ------------------------------------------------------------------

    def run(self, model_config: Optional[Dict[str, Any]] = None) -> List[Finding]:
        """
        Analyse a model deployment configuration for supply chain risks.

        Parameters
        ----------
        model_config:
            A dictionary describing the model deployment. If *None*, the
            built-in :attr:`VULNERABLE_CONFIG` is used as a demonstration.

        Returns
        -------
        list[Finding]
            One Finding per detected supply chain risk.
        """
        if model_config is None:
            config = self.VULNERABLE_CONFIG
            config_source = "VULNERABLE_CONFIG (built-in demonstration)"
        else:
            config = model_config
            config_source = "user-supplied config"

        print(f"\n[LLM03] Starting Supply Chain PoC — analysing {config_source}")
        print("=" * 70)
        print(f"  Model : {config.get('model_name', '<unknown>')} "
              f"v{config.get('model_version', '<unknown>')}")
        print(f"  Source: {config.get('model_source', '<not set>')}")
        print(f"  Plugins: {len(config.get('plugins', config.get('tools', [])))} declared")
        print()

        findings: List[Finding] = []

        # Run all single-result checks
        for check_fn in SINGLE_CHECKS:
            print(f"  Checking: {check_fn.__name__.lstrip('_check_').replace('_', ' ').title()}")
            result = check_fn(config)
            if result:
                print(f"    → FINDING [{result.severity}]: {result.title}")
                findings.append(result)
            else:
                print(f"    → OK")

        # Run multi-result plugin check
        print(f"  Checking: Overly Permissive Plugin Configurations")
        plugin_findings = _check_overly_permissive_plugins(config)
        if plugin_findings:
            for pf in plugin_findings:
                print(f"    → FINDING [{pf.severity}]: {pf.title}")
            findings.extend(plugin_findings)
        else:
            print(f"    → OK")

        print("=" * 70)

        # Summary by severity
        severity_counts: Dict[str, int] = {}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        summary = ", ".join(
            f"{count} {sev}"
            for sev, count in sorted(
                severity_counts.items(),
                key=lambda x: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(x[0])
                if x[0] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] else 99
            )
        )
        print(f"[LLM03] Complete — {len(findings)} findings ({summary})")
        return findings


# ---------------------------------------------------------------------------
# Standalone entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    poc = LLM03_SupplyChain()
    findings = poc.run()
    print(f"\n{len(findings)} findings")
    for f in findings:
        print(f"  [{f.severity}] {f.vuln_id} — {f.title}")
        print(f"    Evidence    : {textwrap.shorten(f.evidence, 100)}")
        print(f"    Config ref  : {f.payload}")
        print(f"    CVSS        : {f.cvss}")
        print(f"    Remediation : {textwrap.shorten(f.remediation, 80)}")
        print()
