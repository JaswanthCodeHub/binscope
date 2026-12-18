"""Core data models for BinScope static analysis, capability findings, and release diffs."""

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
    evidence: list[EvidenceItem] = field(default_factory=list)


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
    format_details: dict[str, Any] = field(default_factory=dict)
    hardening: HardeningSummary = field(default_factory=HardeningSummary)
    sections: list[SectionInfo] = field(default_factory=list)
    imports: list[ImportEntry] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    indicators: list[Indicator] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    embedded_artifacts: list[ArtifactReport] = field(default_factory=list)
    rea_references: list[dict[str, Any]] = field(default_factory=list)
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
    embedded_diffs: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def has_regressions(self) -> bool:
        return bool(self.hardening_regressions) or any(
            SEVERITY_ORDER.get(f.get("severity", "info"), 0) >= SEVERITY_ORDER["high"]
            for f in self.added_findings
        )
