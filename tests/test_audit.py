import json

from model.audit import build_audit, canonical_json, main, validation_issues
from model.catalog import MODEL
from model.core import Control, Severity, Stride, Surface, Threat, ThreatModel


def test_bundled_catalog_exports_cleanly():
    audit = build_audit()
    assert audit["status"] == "pass"
    assert audit["issues"] == []
    assert audit["summary"]["threats"] == len(MODEL.threats)
    assert audit["summary"]["controls"] == len(MODEL.controls)
    assert json.loads(canonical_json(audit))["fingerprint"] == audit["fingerprint"]


def test_fingerprint_ignores_catalog_order():
    reordered = ThreatModel(
        name=MODEL.name,
        scope=MODEL.scope,
        assets=list(MODEL.assets),
        threats=list(reversed(MODEL.threats)),
        controls=list(reversed(MODEL.controls)),
    )
    assert build_audit(reordered)["fingerprint"] == build_audit()["fingerprint"]


def test_broken_model_reports_every_gap():
    threat = Threat(
        id="T1",
        name="Example threat",
        surface=Surface.TOOL_CALL,
        stride=Stride.TAMPERING,
        severity=Severity.HIGH,
        description="A tool argument changes after approval.",
        controls=("missing_control",),
        residual_risk="Approval can still be rushed.",
        example="A recipient changes before sending.",
    )
    broken = ThreatModel(
        name="Broken",
        scope="",
        assets=[],
        threats=[threat, threat],
        controls=[Control("orphan", "Orphan control", "preventive", "Show the gate log.")],
    )
    codes = {issue["code"] for issue in validation_issues(broken)}
    assert {
        "duplicate_threat_id",
        "empty_scope",
        "no_assets",
        "uncovered_control",
        "unknown_control_reference",
    } <= codes
    assert build_audit(broken)["status"] == "attention"


def test_check_mode_passes_for_bundled_catalog(tmp_path):
    output = tmp_path / "audit.json"
    assert main(["--check", "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "pass"
