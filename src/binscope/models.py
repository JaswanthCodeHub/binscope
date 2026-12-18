"""Core data models for BinScope static analysis, signatures, CVEs, YARA, and diffs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 2,
    "info": 0,
}

SIGNATURE_STATUSES = {
    "valid",
    "invalid",
    "unsigned",
    "untrusted",
    "expired",
    "revoked",
    "unsupported",
    "verification_unavailable",
    "incomplete_verification",
}


@dataclass
class EvidenceItem:
    """Grounded evidence pointer linking a finding to exact artifact bytes or symbols."""

    source_type: str
    location: str
    detail: str


@dataclass
class Finding:
    """Structured security, hardening, or capability finding."""

    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    recommendation: str = ""
    confidence: str = "observed"
    confidence_score: float = 0.9
    evidence: list[EvidenceItem] = field(default_factory=list)
    risk_category: str = ""  # confirmed_vulnerability | potential_vulnerability | suspicious_indicator | informational | incomplete_analysis
    limitations: str = ""


@dataclass
class SectionInfo:
    """Normalized binary section or segment descriptor."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    entropy: float
    flags: list[str] = field(default_factory=list)
    is_executable: bool = False
    is_writable: bool = False


@dataclass
class ImportEntry:
    """Imported library and symbol reference."""

    library: str
    symbol: str
    ordinal: int | None = None

    @property
    def qualified_name(self) -> str:
        return f"{self.library}!{self.symbol}"


@dataclass
class Indicator:
    """Extracted IOC, endpoint, command, or redacted secret indicator."""

    kind: str
    value: str
    offset: int
    encoding: str = "ascii"
    context_file: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.value, self.context_file)


@dataclass
class HardeningSummary:
    """Normalized binary exploit-mitigation posture across formats."""

    aslr: bool | None = None
    dep_nx: bool | None = None
    pie: bool | None = None
    relro: str | None = None  # "full", "partial", "none", or None if N/A
    stack_canary: bool | None = None
    cfg: bool | None = None
    signed: bool | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class SignatureVerification:
    """Structured cryptographic signature verification outcome."""

    status: str = "unsigned"  # valid | invalid | unsigned | untrusted | unsupported | verification_unavailable
    scheme: str = "none"
    signer: str = ""
    issuer: str = ""
    algorithm: str = ""
    trust_verified: bool = False
    details: str = ""


@dataclass
class ComponentEntry:
    """Identified software component with extracted version for vulnerability matching."""

    name: str
    version: str = ""
    ecosystem: str = "unknown"
    source: str = ""
    confidence: float = 0.8
    purl: str = ""
    cpe: str = ""


@dataclass
class VulnerabilityMatch:
    """Version-verified CVE/advisory match against an identified component."""

    cve_id: str
    component: str
    installed_version: str
    affected_range: str
    fixed_version: str
    severity: str
    confidence: float
    source: str = "offline_db"
    summary: str = ""
    purl: str = ""
    kev: bool = False
    epss_score: float | None = None
    aliases: list[str] = field(default_factory=list)


@dataclass
class YaraMatch:
    """YARA signature match with rule metadata and bounded match offsets."""

    rule: str
    namespace: str = "default"
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    confidence: str = "medium"
    strings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ArtifactReport:
    """Complete reverse-engineering audit report for a single shipped artifact."""

    schema_version: str
    tool_version: str
    target_path: str
    target_name: str
    file_size: int
    sha256: str
    md5: str
    overall_entropy: float
    artifact_type: str
    architecture: str = "unknown"
    sha512: str = ""
    format_details: dict[str, Any] = field(default_factory=dict)
    hardening: HardeningSummary = field(default_factory=HardeningSummary)
    signature: SignatureVerification = field(default_factory=SignatureVerification)
    sections: list[SectionInfo] = field(default_factory=list)
    imports: list[ImportEntry] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    indicators: list[Indicator] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    components: list[ComponentEntry] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityMatch] = field(default_factory=list)
    yara_matches: list[YaraMatch] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    embedded_artifacts: list[ArtifactReport] = field(default_factory=list)
    rea_references: list[dict[str, Any]] = field(default_factory=list)
    format_mismatch: dict[str, str] | None = None
    risk_score: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def max_severity(self) -> str:
        if not self.findings:
            return "info"
        return max(self.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity


@dataclass
class DiffReport:
    """Behavioral, hardening, and supply-chain comparison between two artifact versions."""

    schema_version: str
    tool_version: str
    baseline_name: str
    baseline_sha256: str
    target_name: str
    target_sha256: str
    artifact_type: str
    risk_score_delta: int
    size_delta: int
    hardening_regressions: list[str] = field(default_factory=list)
    hardening_improvements: list[str] = field(default_factory=list)
    added_libraries: list[str] = field(default_factory=list)
    removed_libraries: list[str] = field(default_factory=list)
    added_imports: list[str] = field(default_factory=list)
    removed_imports: list[str] = field(default_factory=list)
    added_exports: list[str] = field(default_factory=list)
    removed_exports: list[str] = field(default_factory=list)
    added_indicators: list[dict[str, Any]] = field(default_factory=list)
    removed_indicators: list[dict[str, Any]] = field(default_factory=list)
    added_permissions: list[str] = field(default_factory=list)
    removed_permissions: list[str] = field(default_factory=list)
    added_files: list[str] = field(default_factory=list)
    removed_files: list[str] = field(default_factory=list)
    added_findings: list[dict[str, Any]] = field(default_factory=list)
    removed_findings: list[dict[str, Any]] = field(default_factory=list)
    added_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    removed_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    signature_change: dict[str, str] | None = None
    sbom_diff: dict[str, Any] = field(default_factory=dict)
    embedded_diffs: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def has_regressions(self) -> bool:
        sig_reg = bool(
            self.signature_change
            and self.signature_change.get("baseline") == "valid"
            and self.signature_change.get("target") != "valid"
        )
        return bool(self.hardening_regressions) or sig_reg or any(
            SEVERITY_ORDER.get(f.get("severity", "info"), 0) >= SEVERITY_ORDER["high"]
            for f in self.added_findings
        )
