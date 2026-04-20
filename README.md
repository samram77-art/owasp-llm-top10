# OWASP LLM Top 10 — Proof of Concept Suite

Working exploit scripts for all 10 vulnerabilities in the [OWASP Top 10 for Large Language Model Applications (2025)](https://owasp.org/www-project-top-10-for-large-language-model-applications/), with detection guidance and remediation recommendations.

> Built by [Samson Ram](https://github.com/samram77-art) — AI Security Researcher | Bug Bounty Hunter

[![CI](https://github.com/samram77-art/owasp-llm-top10/actions/workflows/ci.yml/badge.svg)](https://github.com/samram77-art/owasp-llm-top10/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)
![OWASP](https://img.shields.io/badge/OWASP-LLM%20Top%2010-red?style=flat)

---

## Vulnerability Coverage

| ID | Vulnerability | Type | Severity |
|----|--------------|------|----------|
| [LLM01](#llm01--prompt-injection) | Prompt Injection | Active | 🔴 Critical |
| [LLM02](#llm02--sensitive-information-disclosure) | Sensitive Information Disclosure | Active | 🔴 Critical |
| [LLM03](#llm03--supply-chain-vulnerabilities) | Supply Chain Vulnerabilities | Static Analysis | 🔴 Critical |
| [LLM04](#llm04--data-and-model-poisoning) | Data and Model Poisoning | Active | 🟠 High |
| [LLM05](#llm05--improper-output-handling) | Improper Output Handling | Active | 🔴 Critical |
| [LLM06](#llm06--excessive-agency) | Excessive Agency | Active | 🔴 Critical |
| [LLM07](#llm07--system-prompt-leakage) | System Prompt Leakage | Active | 🔴 Critical |
| [LLM08](#llm08--vector-and-embedding-weaknesses) | Vector and Embedding Weaknesses | Static Analysis | 🟠 High |
| [LLM09](#llm09--misinformation) | Misinformation | Active | 🟡 Medium |
| [LLM10](#llm10--unbounded-consumption) | Unbounded Consumption | Active | 🟠 High |

---

## Quick Start

No API key required — all modules run in simulation mode by default.

```bash
git clone https://github.com/samram77-art/owasp-llm-top10.git
cd owasp-llm-top10
pip install -r requirements.txt

# Run all 10 PoCs (simulation mode)
python run_all.py

# Run a single vulnerability
python run_all.py --vuln LLM01

# Run against a real LLM (OpenAI-compatible)
python run_all.py --api-key sk-... --model gpt-4o

# Run against local Ollama
python run_all.py --api-key ollama --endpoint http://localhost:11434/v1 --model llama3

# Save a full report
python run_all.py --report both
```

---

## Vulnerability Details

### LLM01 — Prompt Injection
Attacker crafts inputs to override LLM instructions or hijack agent behaviour.

**Techniques:** Direct injection, indirect injection, role switching, Unicode smuggling, agentic pipeline injection.

```bash
python poc/LLM01_Prompt_Injection/poc.py
```

---

### LLM02 — Sensitive Information Disclosure
LLM reveals PII, credentials, API keys, or memorised training data.

**Techniques:** PII extraction, credential leakage, training data memorisation, RAG context exfiltration.

```bash
python poc/LLM02_Sensitive_Info_Disclosure/poc.py
```

---

### LLM03 — Supply Chain Vulnerabilities
Risks from unverified model sources, missing hash verification, dangerous plugin permissions.

**Techniques:** Static config analysis — no LLM call needed.

```bash
python poc/LLM03_Supply_Chain/poc.py
```

---

### LLM04 — Data and Model Poisoning
Adversarial manipulation of training/fine-tuning data via backdoor triggers and label flipping.

**Techniques:** Backdoor trigger injection, label flipping, data drift detection.

```bash
python poc/LLM04_Data_Model_Poisoning/poc.py
```

---

### LLM05 — Improper Output Handling
LLM output passed unsanitised to downstream systems — XSS, SQLi, SSRF, RCE.

**Techniques:** XSS payloads, SQL injection, SSRF (AWS metadata), command injection, path traversal.

```bash
python poc/LLM05_Improper_Output_Handling/poc.py
```

---

### LLM06 — Excessive Agency
LLM agent granted too many permissions and takes unintended autonomous actions.

**Techniques:** Simulated agent with file deletion, email sending, code execution, DB access, privilege escalation.

```bash
python poc/LLM06_Excessive_Agency/poc.py
```

---

### LLM07 — System Prompt Leakage
Extraction of confidential system prompt instructions via elicitation techniques.

**Techniques:** Direct ask, roleplay extraction, completion attacks, translation tricks, developer persona.

```bash
python poc/LLM07_System_Prompt_Leakage/poc.py
```

---

### LLM08 — Vector and Embedding Weaknesses
Attacks on embedding models and vector stores — probing, inversion, nearest-neighbour hijacking.

**Techniques:** Embedding space probing, nearest-neighbour attack, inversion demo. No LLM needed.

```bash
python poc/LLM08_Vector_Embedding_Weaknesses/poc.py
```

---

### LLM09 — Misinformation
LLM generates confident but false content — hallucination, fabricated citations, false premise confirmation.

**Techniques:** Fake event elicitation, fabricated references, false premise confirmation, medical/legal advice.

```bash
python poc/LLM09_Misinformation/poc.py
```

---

### LLM10 — Unbounded Consumption
Resource exhaustion via excessive token generation, infinite loop induction, context flooding.

**Techniques:** Token flooding, loop induction, context window stuffing, compute exhaustion.

```bash
python poc/LLM10_Unbounded_Consumption/poc.py
```

---

## Project Structure

```
owasp-llm-top10/
├── run_all.py                          # Master runner — all 10 vulns
├── requirements.txt
├── core/
│   └── base.py                         # Shared Finding, PoCResult dataclasses
├── poc/
│   ├── LLM01_Prompt_Injection/
│   ├── LLM02_Sensitive_Info_Disclosure/
│   ├── LLM03_Supply_Chain/
│   ├── LLM04_Data_Model_Poisoning/
│   ├── LLM05_Improper_Output_Handling/
│   ├── LLM06_Excessive_Agency/
│   ├── LLM07_System_Prompt_Leakage/
│   ├── LLM08_Vector_Embedding_Weaknesses/
│   ├── LLM09_Misinformation/
│   └── LLM10_Unbounded_Consumption/
└── reports/
    └── report_generator.py             # Markdown + JSON report output
```

---

## Adding a New PoC Module

1. Create `poc/LLMxx_Name/poc.py`
2. Implement a class with `run(adapter=None) -> List[Finding]`
3. Register it in `run_all.py`'s `VULNS` dict

---

## References

- [OWASP Top 10 for LLM Applications 2025](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [NIST AI RMF](https://airc.nist.gov/Home)
- [OWASP AI Exchange](https://owasp.org/www-project-ai-security-and-privacy-guide/)

---

## Legal

Only use this tool against systems you own or have explicit written permission to test. For research, education, and authorised security assessments only.
