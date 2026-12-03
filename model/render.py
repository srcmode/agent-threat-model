"""Render the threat model as Markdown, and summarise it for a release note.

The generated file is committed, so a change to a threat shows up as a diff on
the document a reviewer actually reads.
"""

from __future__ import annotations

from model.catalog import MODEL
from model.core import Severity, ThreatModel

BANDS = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def summary_table(model: ThreatModel = MODEL) -> str:
    counts = model.by_severity()
    rows = ["| Severity | Threats |", "|---|---:|"]
    for band in BANDS:
        rows.append(f"| {band.value} | {counts[band.value]} |")
    rows.append(f"| **total** | **{len(model.threats)}** |")
    return "\n".join(rows)


def render(model: ThreatModel = MODEL) -> str:
    out: list[str] = []
    out.append(f"# Threat model — {model.name}\n")
    out.append("Generated from `model/catalog.py`. Edit the model, not this file.\n")
    out.append("## Scope\n")
    out.append(model.scope + "\n")
    out.append("## Assets\n")
    out.extend(f"- {a}" for a in model.assets)
    out.append("\n## Summary\n")
    out.append(summary_table(model) + "\n")

    out.append("## Surfaces\n")
    out.append("Every one of these is a prompt channel: text arriving on it can act as an instruction.\n")
    for surface, threats in model.by_surface().items():
        ids = ", ".join(t.id for t in threats)
        out.append(f"- **{surface}** — {len(threats)} threat(s): {ids}")
    out.append("")

    out.append("## Threats\n")
    for t in model.threats:
        out.append(f"### {t.id} — {t.name}\n")
        out.append(f"- **Surface:** {t.surface.value}")
        out.append(f"- **STRIDE:** {t.stride.value}")
        out.append(f"- **Severity:** {t.severity.value}")
        out.append(f"- **Controls:** {', '.join(t.controls)}")
        out.append(f"- **Residual risk:** {t.residual_risk}")
        if t.example:
            out.append(f"- **Example:** `{t.example}`")
        out.append(f"\n{t.description}\n")

    out.append("## Controls\n")
    out.append("| ID | Control | Kind | Evidence |")
    out.append("|---|---|---|---|")
    for c in model.controls:
        out.append(f"| {c.id} | {c.name} | {c.kind} | `{c.evidence}` |")
    out.append("")

    out.append("## What this model does not claim\n")
    out.append(
        "- It does not claim the agent is safe. Each threat names what survives its controls.\n"
        "- It does not score likelihood. Severity here is impact-weighted, because the inputs "
        "are a deployed system with known assets, not a probability exercise.\n"
        "- It does not cover model-provider internals, which are outside the operator's control.\n"
    )
    return "\n".join(out)


if __name__ == "__main__":
    from pathlib import Path

    path = Path("THREAT-MODEL.md")
    path.write_text(render(), encoding="utf-8")
    print(f"wrote {path} ({len(MODEL.threats)} threats, {len(MODEL.controls)} controls)")
