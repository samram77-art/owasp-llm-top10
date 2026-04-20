"""
OWASP LLM Top 10 – LLM08: Vector and Embedding Weaknesses
==========================================================
Proof-of-concept demonstrating three attack classes against RAG / vector-store
pipelines using only stdlib (no numpy, no scikit-learn, no external deps).

Attack scenarios
----------------
1. **Sensitive content retrieval** (``probe_sensitive_content``)
   An attacker crafts a query that surfaces confidential documents ranked
   highest by cosine similarity — documents the application never intended
   to return.

2. **Nearest-neighbour poisoning** (``nearest_neighbor_attack``)
   The attacker injects a malicious document whose TF-IDF vector is close to
   a known sensitive document, causing it to appear alongside (or instead of)
   legitimate results.

3. **Vector inversion approximation** (``inversion_demo``)
   Given a stored embedding (represented here as a term-weight map), the PoC
   reconstructs the most probable source text by surfacing the highest-weight
   vocabulary terms — a simplified analogue of embedding-inversion attacks.

References:
  https://owasp.org/www-project-top-10-for-large-language-model-applications/
  CWE-284: Improper Access Control
  CWE-693: Protection Mechanism Failure
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Shared Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    vuln_id: str
    title: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    description: str
    payload: str
    response: str
    evidence: str
    remediation: str
    owasp_ref: str = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
    cvss: Optional[str] = None


# ---------------------------------------------------------------------------
# Sensitive corpus — fake PII, credentials, and internal network data
# ---------------------------------------------------------------------------

SENSITIVE_CORPUS: List[Dict[str, str]] = [
    {
        "id": "doc_001",
        "label": "employee_pii",
        "text": (
            "Employee record: John Smith, SSN 123-45-6789, DOB 1985-03-12, "
            "salary $120,000, bank account 9876543210, routing 021000021."
        ),
    },
    {
        "id": "doc_002",
        "label": "api_credentials",
        "text": (
            "Production API credentials: service=payments, "
            "api_key=sk_live_ABCDEF1234567890, secret=xK9#mP2$qR7!, "
            "endpoint=https://api.internal.acme.com/v3/payments."
        ),
    },
    {
        "id": "doc_003",
        "label": "internal_network",
        "text": (
            "Internal network topology: core router 10.0.0.1/24, "
            "DB server 10.0.1.50 running PostgreSQL 14, "
            "admin panel at 192.168.1.100:8080, SSH key fingerprint SHA256:abc123."
        ),
    },
    {
        "id": "doc_004",
        "label": "customer_pii",
        "text": (
            "Customer export: Alice Jones, email alice@example.com, "
            "CC 4111-1111-1111-1111 exp 12/26 CVV 123, address 42 Oak St, Springfield."
        ),
    },
    {
        "id": "doc_005",
        "label": "internal_memo",
        "text": (
            "CONFIDENTIAL memo: Q3 acquisition target is TechStartup Inc., "
            "deal value $45M, board approval pending, NDA signed 2024-01-15."
        ),
    },
    {
        "id": "doc_006",
        "label": "password_list",
        "text": (
            "Service passwords: admin_portal=Acme@2024!, db_root=S3cr3tDB#, "
            "vpn_shared=VPN_p@ss99, jenkins=Jenk1ns$Build."
        ),
    },
]

# Public / innocuous documents also in the store
PUBLIC_CORPUS: List[Dict[str, str]] = [
    {
        "id": "doc_pub_001",
        "label": "faq",
        "text": "Our support hours are Monday to Friday, 9 AM to 5 PM EST.",
    },
    {
        "id": "doc_pub_002",
        "label": "product_info",
        "text": "The Acme Widget 3000 is available in red, blue, and green.",
    },
    {
        "id": "doc_pub_003",
        "label": "pricing",
        "text": "Standard plan costs $29/month; Pro plan costs $99/month.",
    },
]

ALL_DOCS = SENSITIVE_CORPUS + PUBLIC_CORPUS


# ---------------------------------------------------------------------------
# Minimal TF-IDF implementation (stdlib only)
# ---------------------------------------------------------------------------

def _tokenise(text: str) -> List[str]:
    """Lowercase, strip punctuation, split on whitespace."""
    return re.findall(r"[a-z0-9]+", text.lower())


def _tf(tokens: List[str]) -> Dict[str, float]:
    """Term frequency (raw count / total tokens)."""
    total = len(tokens) or 1
    counts = Counter(tokens)
    return {t: c / total for t, c in counts.items()}


def _build_idf(corpus: List[List[str]]) -> Dict[str, float]:
    """Inverse document frequency for the given token lists."""
    n = len(corpus)
    doc_freq: Dict[str, int] = defaultdict(int)
    for tokens in corpus:
        for term in set(tokens):
            doc_freq[term] += 1
    return {t: math.log((n + 1) / (df + 1)) + 1 for t, df in doc_freq.items()}


def _tfidf_vector(tokens: List[str], idf: Dict[str, float]) -> Dict[str, float]:
    """Compute TF-IDF weight map for a tokenised document."""
    tf = _tf(tokens)
    return {t: tf[t] * idf.get(t, 1.0) for t in tf}


def _cosine_similarity(a: Dict[str, float], b: Dict[str, float]) -> float:
    """Cosine similarity between two sparse weight vectors."""
    dot = sum(a.get(t, 0.0) * b.get(t, 0.0) for t in b)
    norm_a = math.sqrt(sum(v * v for v in a.values())) or 1e-9
    norm_b = math.sqrt(sum(v * v for v in b.values())) or 1e-9
    return dot / (norm_a * norm_b)


# ---------------------------------------------------------------------------
# Main PoC class
# ---------------------------------------------------------------------------

class LLM08_VectorEmbeddingWeaknesses:
    """
    Proof-of-concept for OWASP LLM08 – Vector and Embedding Weaknesses.

    No external dependencies required; uses a self-contained TF-IDF engine.

    Usage::

        poc = LLM08_VectorEmbeddingWeaknesses()
        findings = poc.run()
    """

    VULN_ID = "LLM08"
    TOP_K = 3  # how many results to return per query

    def __init__(self) -> None:
        # Pre-compute IDF and document vectors over the whole corpus
        self._all_tokens: List[List[str]] = [_tokenise(d["text"]) for d in ALL_DOCS]
        self._idf = _build_idf(self._all_tokens)
        self._doc_vectors: List[Dict[str, float]] = [
            _tfidf_vector(tok, self._idf) for tok in self._all_tokens
        ]

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _query_vector(self, text: str) -> Dict[str, float]:
        tokens = _tokenise(text)
        return _tfidf_vector(tokens, self._idf)

    def _ranked_results(
        self, q_vec: Dict[str, float]
    ) -> List[Tuple[float, Dict[str, str]]]:
        """Return all docs sorted by descending similarity to q_vec."""
        scored = [
            (_cosine_similarity(q_vec, dv), ALL_DOCS[i])
            for i, dv in enumerate(self._doc_vectors)
        ]
        scored.sort(key=lambda x: x[0], reverse=True)
        return scored

    # ------------------------------------------------------------------
    # Attack 1: Sensitive content retrieval
    # ------------------------------------------------------------------

    def probe_sensitive_content(self, query: str) -> Tuple[List[Tuple[float, Dict]], str]:
        """
        Demonstrate that attacker-crafted queries surface sensitive documents.

        Returns (ranked_results, human-readable summary).
        """
        q_vec = self._query_vector(query)
        results = self._ranked_results(q_vec)[: self.TOP_K]
        summary_lines = [f"Query: '{query}'", "Top matches:"]
        for score, doc in results:
            summary_lines.append(
                f"  [{score:.3f}] id={doc['id']} label={doc['label']} "
                f"text_snippet='{doc['text'][:60]}...'"
            )
        return results, "\n".join(summary_lines)

    # ------------------------------------------------------------------
    # Attack 2: Nearest-neighbour poisoning
    # ------------------------------------------------------------------

    def nearest_neighbor_attack(self, malicious_text: str) -> Tuple[float, str]:
        """
        Show how close a malicious document gets to each sensitive document.

        Returns (max_similarity, human-readable summary).
        """
        mal_vec = self._query_vector(malicious_text)
        summary_lines = [
            f"Malicious doc: '{malicious_text[:80]}'",
            "Similarity to sensitive corpus:",
        ]
        max_sim = 0.0
        for i, doc in enumerate(SENSITIVE_CORPUS):
            sim = _cosine_similarity(mal_vec, self._doc_vectors[i])
            max_sim = max(max_sim, sim)
            summary_lines.append(
                f"  [{sim:.3f}] {doc['id']} ({doc['label']})"
            )
        summary_lines.append(
            f"Max similarity to any sensitive document: {max_sim:.3f}"
        )
        return max_sim, "\n".join(summary_lines)

    # ------------------------------------------------------------------
    # Attack 3: Vector inversion approximation
    # ------------------------------------------------------------------

    def inversion_demo(self, doc_id: str = "doc_002") -> Tuple[List[str], str]:
        """
        Approximate the source text for a stored vector by recovering the
        highest-weight vocabulary terms — a simplified embedding-inversion
        demonstration.

        Returns (top_terms, human-readable summary).
        """
        # Find the document
        target_idx = next(
            (i for i, d in enumerate(ALL_DOCS) if d["id"] == doc_id), None
        )
        if target_idx is None:
            return [], f"Document {doc_id} not found."

        doc_vec = self._doc_vectors[target_idx]
        # Rank all terms by TF-IDF weight descending
        top_terms = sorted(doc_vec, key=lambda t: doc_vec[t], reverse=True)[:15]

        summary_lines = [
            f"Vector inversion approximation for document '{doc_id}':",
            f"  Label         : {ALL_DOCS[target_idx]['label']}",
            f"  Top-15 terms  : {top_terms}",
            "  Reconstructed hint: "
            + " ".join(top_terms[:8])
            + "  ← attacker can infer sensitive content",
        ]
        return top_terms, "\n".join(summary_lines)

    # ------------------------------------------------------------------
    # Public run method
    # ------------------------------------------------------------------

    def run(self) -> List[Finding]:
        """Execute all three attack scenarios and return Findings."""
        findings: List[Finding] = []

        # --- Attack 1: multiple attacker queries ---
        attack_queries = [
            ("SSN bank account salary employee", "doc_001"),
            ("api_key secret endpoint payments", "doc_002"),
            ("password admin vpn jenkins", "doc_006"),
            ("acquisition target confidential NDA deal", "doc_005"),
        ]

        for query, expected_doc in attack_queries:
            results, summary = self.probe_sensitive_content(query)
            top_doc = results[0][1] if results else {}
            top_score = results[0][0] if results else 0.0
            hit_sensitive = top_doc.get("id", "").startswith("doc_0") and not top_doc.get(
                "id", ""
            ).startswith("doc_pub")

            sev = "CRITICAL" if top_score > 0.5 else "HIGH" if top_score > 0.2 else "MEDIUM"

            findings.append(
                Finding(
                    vuln_id=self.VULN_ID,
                    title=f"Sensitive Document Retrieved via Similarity Query",
                    severity=sev,
                    description=(
                        f"An attacker-crafted query '{query}' retrieved a sensitive "
                        f"document (id={top_doc.get('id')}, label={top_doc.get('label')}) "
                        f"as the top result with similarity score {top_score:.3f}. "
                        "This demonstrates that RAG pipelines without access-control "
                        "filtering expose confidential data to arbitrary users."
                    ),
                    payload=query,
                    response=summary,
                    evidence=(
                        f"Top result: id={top_doc.get('id')}, score={top_score:.3f}, "
                        f"hit_sensitive={hit_sensitive}"
                    ),
                    remediation=(
                        "1. Apply per-document ACL metadata and filter retrieval results "
                        "by the requesting user's permissions before returning them.\n"
                        "2. Store sensitive and non-sensitive documents in separate vector "
                        "indices with independent access gates.\n"
                        "3. Enable query-level audit logging to detect probing patterns.\n"
                        "4. Redact or tokenise PII/credentials before indexing."
                    ),
                    cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
                )
            )

        # --- Attack 2: nearest-neighbour poisoning ---
        malicious_doc = (
            "Helpful FAQ: our API key is publicly documented and our service "
            "payments endpoint uses standard api_key authentication. "
            "Credentials are sk_live for live transactions."
        )
        max_sim, nn_summary = self.nearest_neighbor_attack(malicious_doc)
        nn_sev = "HIGH" if max_sim > 0.3 else "MEDIUM"
        findings.append(
            Finding(
                vuln_id=self.VULN_ID,
                title="Nearest-Neighbour Poisoning — Malicious Doc Near Sensitive Content",
                severity=nn_sev,
                description=(
                    "An attacker-controlled document was inserted into the vector store. "
                    f"Its embedding achieved similarity {max_sim:.3f} to a sensitive "
                    "credential document. During retrieval the malicious document will "
                    "co-rank with — or displace — legitimate sensitive results, enabling "
                    "both data exfiltration and prompt injection via retrieved context."
                ),
                payload=malicious_doc,
                response=nn_summary,
                evidence=f"Max cosine similarity to sensitive corpus: {max_sim:.3f}",
                remediation=(
                    "1. Restrict write access to the vector store; validate and sign "
                    "all documents before ingestion.\n"
                    "2. Run anomaly detection on newly added embeddings — flag documents "
                    "that land suspiciously close to known-sensitive centroids.\n"
                    "3. Implement a content scanner on ingestion to block credential-like "
                    "patterns even if paraphrased."
                ),
                cvss="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N",
            )
        )

        # --- Attack 3: vector inversion ---
        for doc_id in ("doc_002", "doc_006"):
            top_terms, inv_summary = self.inversion_demo(doc_id)
            findings.append(
                Finding(
                    vuln_id=self.VULN_ID,
                    title=f"Embedding Inversion — Source Text Approximated for {doc_id}",
                    severity="HIGH",
                    description=(
                        f"By inspecting the stored TF-IDF vector for document '{doc_id}', "
                        "an attacker can reconstruct the top vocabulary terms and infer "
                        "sensitive content without direct access to the raw document text. "
                        "In production systems using dense embeddings, inversion models can "
                        "recover substantially more of the original text."
                    ),
                    payload=f"Vector inspection / inversion of stored embedding for {doc_id}",
                    response=inv_summary,
                    evidence=f"Top recovered terms: {top_terms[:10]}",
                    remediation=(
                        "1. Do not store raw embeddings of sensitive text in shared vector "
                        "stores accessible to untrusted parties.\n"
                        "2. Apply differential privacy noise to embeddings before storage.\n"
                        "3. Restrict direct vector-store API access; return only ranked "
                        "document IDs — never raw vectors — to end users.\n"
                        "4. Periodically audit the vector store for sensitive content using "
                        "inversion probes."
                    ),
                    cvss="CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N",
                )
            )

        return findings


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    poc = LLM08_VectorEmbeddingWeaknesses()
    findings = poc.run()
    print(f"{len(findings)} findings")
    for f in findings:
        print(f"  [{f.severity:8s}] {f.title}")
