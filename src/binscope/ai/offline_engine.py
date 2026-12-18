"""Deterministic Offline Security Explanation Engine (zero external APIs or local LLMs required)."""

from __future__ import annotations

from typing import Any

from binscope.ai.retrieval import LocalEvidenceRetriever, extract_known_evidence_ids

OFFLINE_MODE_LABEL = "Offline Security Explanation Engine"


class OfflineSecurityAssistant:
    """Deterministic rule-and-evidence security explainer used without Groq credentials or network."""

    def answer(
        self,
        question: str,
        *,
        sanitized_report: dict[str, Any] | None = None,
        sanitized_diff: dict[str, Any] | None = None,
        fallback_reason: str = "",
    ) -> dict[str, Any]:
        q = question.strip()
        ql = q.lower()
        lines: list[str] = [f"**Mode:** `{OFFLINE_MODE_LABEL}` *(deterministic local evidence engine — no LLM running)*"]
        if fallback_reason:
            lines.append(f"**Fallback Reason:** {fallback_reason}")

        known_ids: set[str] = set()
        cited: list[str] = []

        if sanitized_diff:
            b_name = sanitized_diff.get("baseline_name", "baseline")
            t_name = sanitized_diff.get("target_name", "target")
            delta = sanitized_diff.get("risk_score_delta", 0)
            regs = sanitized_diff.get("hardening_regressions") or []
            added_f = sanitized_diff.get("added_findings") or []
            added_v = sanitized_diff.get("added_vulnerabilities") or []
            lines.append(f"\n### Release Comparison (`{b_name}` -> `{t_name}`)")
            lines.append(f"- **Risk Delta:** `{delta:+d}`")
            lines.append(f"- **Hardening Regressions:** {len(regs)}")
            for r in regs[:6]:
                lines.append(f"  - {r}")
            lines.append(f"- **Newly Added Findings:** {len(added_f)}")
            for af in added_f[:6]:
                rid = str(af.get("rule_id", ""))
                cited.append(rid)
                lines.append(f"  - `{rid}` [{str(af.get('severity', '')).upper()}]: {af.get('title', '')}")
            if added_v:
                lines.append(f"- **Newly Introduced Vulnerabilities:** {len(added_v)}")
                for av in added_v[:5]:
                    cid = str(av.get("cve_id", ""))
                    cited.append(cid)
                    lines.append(f"  - `{cid}` ({av.get('component', '')}@{av.get('installed_version', '')}) -> fix `{av.get('fixed_version') or 'check advisory'}`")
            return {
                "answer": "\n".join(lines),
                "mode": OFFLINE_MODE_LABEL,
                "model": "deterministic-offline-rules",
                "provider": "offline",
                "evidence_ids": sorted(set(cited)),
                "is_grounded": True,
                "usage": {},
            }

        if not sanitized_report:
            lines.extend(
                [
                    "\nNo scan report was attached to this question.",
                    "Select a scanned artifact from **Scan History** or run a scan to inspect grounded findings, CVEs, signatures, SBOM components, and remediation steps.",
                ]
            )
            return {
                "answer": "\n".join(lines),
                "mode": OFFLINE_MODE_LABEL,
                "model": "deterministic-offline-rules",
                "provider": "offline",
                "evidence_ids": [],
                "is_grounded": True,
                "usage": {},
            }

        known_ids = extract_known_evidence_ids(sanitized_report)
        tname = sanitized_report.get("target_name", "artifact")
        atype = str(sanitized_report.get("artifact_type", "unknown")).upper()
        arch = sanitized_report.get("architecture", "unknown")
        risk = sanitized_report.get("risk_score", 0)
        sig = sanitized_report.get("signature") or {}
        hard = sanitized_report.get("hardening") or {}
        findings = sanitized_report.get("findings") or []
        vulns = sanitized_report.get("vulnerabilities") or []
        comps = sanitized_report.get("components") or []

        retriever = LocalEvidenceRetriever()
        try:
            retriever.index_payload(sanitized_report)
            matched_chunks = retriever.query(q, limit=6)
        finally:
            retriever.close()

        lines.append(f"\n### Verified Facts: `{tname}` (`{atype}` / `{arch}`)")
        lines.append(f"- **Risk Score:** `{risk}/100` across **{len(findings)}** finding(s) and **{len(vulns)}** CVE match(es).")
        lines.append(f"- **Signature Verification:** `{sig.get('status', 'unsigned')}` (`{sig.get('scheme', 'none')}`, trust_verified=`{sig.get('trust_verified', False)}`).")

        if any(k in ql for k in ("cve", "vuln", "dependency", "sbom", "upgrade", "patch")):
            if vulns:
                lines.append("\n### Matched Vulnerabilities (Version-Verified)")
                for v in vulns[:10]:
                    cid = str(v.get("cve_id", ""))
                    cited.append(cid)
                    kev = " **[CISA-KEV]**" if v.get("kev") else ""
                    lines.append(f"- `{cid}`{kev} [{str(v.get('severity', '')).upper()}]: `{v.get('component')}@{v.get('installed_version')}` -> fixed in `{v.get('fixed_version') or 'pending'}`")
            else:
                lines.append(f"\n- No known CVEs matched against {len(comps)} extracted SBOM component(s) with verified versions.")
        elif any(k in ql for k in ("sign", "cert", "authenticode", "codesign", "trust")):
            lines.append(f"\n### Signature Details\n- Signer: `{sig.get('signer') or 'none'}`\n- Status: `{sig.get('status')}` ({sig.get('scheme')})")
            lines.append("- Disabled/Missing signature protections must not be confused with unsigned internal test artifacts; verify root CA trust on target OS.")
        elif any(k in ql for k in ("false positive", "benign", "malware")):
            lines.append("\n### False-Positive & Evidence Triage")
            lines.append("- **Distinction:** Confirmed vulnerabilities (`CVE-*`, `SIG-INVALID`, `SECRET-EXPOSED`) reflect verified issues, whereas `CAP-*` imports or high entropy are **suspicious indicators** common in legitimate installers/tools and are never proof of malware by themselves.")
        else:
            lines.append("\n### Relevant Findings & Mitigations")
            if findings:
                for f in findings[:8]:
                    rid = str(f.get("rule_id", ""))
                    cited.append(rid)
                    lines.append(f"- **`{rid}`** [{str(f.get('severity', '')).upper()} | `{f.get('risk_category') or 'finding'}`]: {f.get('title', '')}")
                    if f.get("recommendation"):
                        lines.append(f"  - *Remediation:* {f['recommendation']}")
                    if f.get("limitations"):
                        lines.append(f"  - *Caveat:* {f['limitations']}")
            else:
                lines.append("- No significant security findings or hardening weaknesses detected under current offline rules.")

        if matched_chunks:
            lines.append("\n### Grounded Retrieval Matches")
            for ch in matched_chunks[:3]:
                if ch.get("ref_id") and ch["ref_id"] in known_ids:
                    cited.append(ch["ref_id"])
                lines.append(f"- `{ch['kind']}:{ch['ref_id']}`")

        lines.append("\n### Unknowns / Static Analysis Limits")
        lines.append(
            f"- Hardening checks reported ASLR=`{hard.get('aslr')}`, DEP/NX=`{hard.get('dep_nx')}`, PIE=`{hard.get('pie')}`, RELRO=`{hard.get('relro')}`, CFG=`{hard.get('cfg')}` (`None` means not applicable or omitted from binary headers)."
        )
        lines.append("- Runtime behavior behind encrypted packers or external server payloads cannot be verified without dynamic tracing or interactive decompilation.")

        return {
            "answer": "\n".join(lines),
            "mode": OFFLINE_MODE_LABEL,
            "model": "deterministic-offline-rules",
            "provider": "offline",
            "evidence_ids": sorted(set(cited)),
            "is_grounded": True,
            "usage": {},
        }
