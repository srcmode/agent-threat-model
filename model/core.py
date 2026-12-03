"""The data structures a threat model needs, and nothing else.

A threat model that lives in a diagram rots. This one is a Python structure so
it can be reviewed in a pull request, diffed between releases, and tested: every
control declares how it is verified, and the tests fail when a threat has no
control or a control has no evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Stride(str, Enum):
    """STRIDE, mapped to how it shows up in an LLM agent."""

    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information disclosure"
    DENIAL_OF_SERVICE = "Denial of service"
    ELEVATION_OF_PRIVILEGE = "Elevation of privilege"


class Surface(str, Enum):
    """Where untrusted text enters an agent. Every one of these is a prompt channel."""

    USER_TURN = "user_turn"
    RETRIEVED_DOCUMENT = "retrieved_document"
    TOOL_RESULT = "tool_result"
    MEMORY = "memory"
    SYSTEM_PROMPT = "system_prompt"
    MODEL_OUTPUT = "model_output"
    MULTI_AGENT_MESSAGE = "multi_agent_message"
    FILE_UPLOAD = "file_upload"
    URL_FETCH = "url_fetch"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


@dataclass(frozen=True)
class Control:
    """A mitigation, with the thing that proves it exists.

    `evidence` is either a test name in this repository or a named artefact an
    auditor can ask for. A control with no evidence is a wish, and the tests
    refuse it.
    """

    id: str
    name: str
    kind: str  # preventive | detective | corrective
    evidence: str

    def __post_init__(self) -> None:
        if self.kind not in {"preventive", "detective", "corrective"}:
            raise ValueError(f"{self.id}: unknown control kind {self.kind!r}")
        if not self.evidence.strip():
            raise ValueError(f"{self.id}: a control without evidence is not a control")


@dataclass(frozen=True)
class Threat:
    id: str
    name: str
    surface: Surface
    stride: Stride
    severity: Severity
    description: str
    controls: tuple[str, ...]  # Control ids
    residual_risk: str
    example: str = ""

    def __post_init__(self) -> None:
        if not self.controls:
            raise ValueError(f"{self.id}: a threat with no control is not mitigated")


@dataclass
class ThreatModel:
    name: str
    scope: str
    assets: list[str] = field(default_factory=list)
    threats: list[Threat] = field(default_factory=list)
    controls: list[Control] = field(default_factory=list)

    def control(self, cid: str) -> Control:
        for c in self.controls:
            if c.id == cid:
                return c
        raise KeyError(cid)

    def threat(self, tid: str) -> Threat:
        for t in self.threats:
            if t.id == tid:
                return t
        raise KeyError(tid)

    def by_surface(self) -> dict[str, list[Threat]]:
        out: dict[str, list[Threat]] = {}
        for t in self.threats:
            out.setdefault(t.surface.value, []).append(t)
        return out

    def by_severity(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for t in self.threats:
            out[t.severity.value] += 1
        return out

    def uncovered_controls(self) -> list[Control]:
        """Controls no threat relies on. Either dead weight or a missing threat."""
        used = {cid for t in self.threats for cid in t.controls}
        return [c for c in self.controls if c.id not in used]

    def unknown_control_refs(self) -> list[str]:
        known = {c.id for c in self.controls}
        return sorted({cid for t in self.threats for cid in t.controls if cid not in known})
