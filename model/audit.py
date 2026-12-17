"""Deterministic audit export for a threat model.

Run python minus m model.audit from the repository root to print the pack.
Add the check flag in continuous integration to fail when the model has
validation issues. The fingerprint covers the canonical pack content and
changes when threats or controls change. It proves the export matches the
model in the repository. It does not prove a control works in production.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from .catalog import MODEL
from .core import ThreatModel

SCHEMA_VERSION = 1


def _counts(values):
    counts = Counter(values)
    return {key: counts[key] for key in sorted(counts)}


def _duplicates(values):
    counts = Counter(values)
    return sorted(value for value, count in counts.items() if count > 1)


def _threat_record(threat):
    return {
        "id": threat.id,
        "name": threat.name,
        "surface": threat.surface,
        "stride": threat.stride,
        "severity": threat.severity,
        "description": threat.description,
        "example": threat.example,
        "controls": sorted(threat.controls),
        "residual_risk": threat.residual_risk,
    }


def _control_record(control):
    return {
        "id": control.id,
        "name": control.name,
        "kind": control.kind,
        "evidence": control.evidence,
    }


def validation_issues(model):
    issues = []
    if not model.scope.strip():
        issues.append({"code": "empty_scope", "detail": "The model scope is empty."})
    if not model.assets:
        issues.append({"code": "no_assets", "detail": "The model names no assets."})
    for threat_id in _duplicates(threat.id for threat in model.threats):
        issues.append({"code": "duplicate_threat_id", "detail": threat_id})
    for control_id in _duplicates(control.id for control in model.controls):
        issues.append({"code": "duplicate_control_id", "detail": control_id})
    for control_id in sorted(model.unknown_control_refs()):
        issues.append({"code": "unknown_control_reference", "detail": control_id})
    for control in sorted(model.uncovered_controls(), key=lambda item: item.id):
        issues.append({"code": "uncovered_control", "detail": control.id})
    for threat in sorted(model.threats, key=lambda item: item.id):
        if not threat.controls:
            issues.append({"code": "threat_without_controls", "detail": threat.id})
        if not threat.residual_risk.strip():
            issues.append({"code": "threat_without_residual_risk", "detail": threat.id})
        if not threat.example.strip():
            issues.append({"code": "threat_without_example", "detail": threat.id})
    for control in sorted(model.controls, key=lambda item: item.id):
        if not control.evidence.strip():
            issues.append({"code": "control_without_evidence", "detail": control.id})
    return sorted(issues, key=lambda issue: (issue["code"], issue["detail"]))


def build_audit(model=MODEL):
    threats = [_threat_record(threat) for threat in sorted(model.threats, key=lambda item: item.id)]
    controls = [_control_record(control) for control in sorted(model.controls, key=lambda item: item.id)]
    issues = validation_issues(model)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "status": "attention" if issues else "pass",
        "model": {
            "name": model.name,
            "scope": model.scope,
            "assets": list(model.assets),
        },
        "summary": {
            "threats": len(threats),
            "controls": len(controls),
            "by_surface": _counts(threat["surface"] for threat in threats),
            "by_severity": _counts(threat["severity"] for threat in threats),
            "by_stride": _counts(threat["stride"] for threat in threats),
            "by_control_kind": _counts(control["kind"] for control in controls),
        },
        "threats": threats,
        "controls": controls,
        "issues": issues,
        "limits": [
            "The pack records the model as written in the repository.",
            "Evidence text names what to check and does not prove the check ran.",
            "Residual risk stays a judgement for the system owner to review.",
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload["fingerprint"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return payload


def canonical_json(audit):
    return json.dumps(audit, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Export the threat model audit pack as JSON.")
    parser.add_argument("--check", action="store_true", help="Return a failing status when validation issues exist")
    parser.add_argument("--output", help="Write the audit pack to this path instead of standard output")
    args = parser.parse_args(argv)
    audit = build_audit()
    text = canonical_json(audit)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.check and audit["issues"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
