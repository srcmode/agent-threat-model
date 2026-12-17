"""Edge case tests for the real threat model API."""

import pytest

from model.core import Control, Threat, ThreatModel


def make_threat(**changes):
    values = {
        "id": "T99",
        "title": "Example threat",
        "surface": "tool_call",
        "stride": "tampering",
        "severity": "high",
        "description": "A tool argument is changed before use.",
        "example": "A test shows the changed argument.",
        "controls": ("C99",),
        "residual_risk": "A determined attacker may still find another path.",
    }
    values.update(changes)
    return Threat(**values)


def make_control(**changes):
    values = {
        "id": "C99",
        "title": "Example control",
        "kind": "preventive",
        "description": "Reject changed arguments.",
        "evidence": "A regression test covers the rejection.",
    }
    values.update(changes)
    return Control(**values)


def test_empty_model_reports_no_coverage():
    model = ThreatModel(name="Empty", scope="Nothing", assets=(), threats=(), controls=())
    assert model.coverage() == {}
    assert model.uncovered_controls() == []
    assert model.unknown_control_refs() == []


def test_model_reports_unknown_and_uncovered_controls():
    model = ThreatModel(
        name="Example",
        scope="Tools",
        assets=("tool arguments",),
        threats=[make_threat()],
        controls=[make_control(id="C100")],
    )
    assert model.unknown_control_refs() == ["C99"]
    assert [control.id for control in model.uncovered_controls()] == ["C100"]
    assert model.coverage() == {"tool_call": 1}


@pytest.mark.parametrize("field", ["surface", "stride", "severity"])
def test_threat_rejects_unknown_taxonomy_values(field):
    with pytest.raises(ValueError):
        make_threat(**{field: "unknown"})


def test_control_rejects_unknown_kind():
    with pytest.raises(ValueError):
        make_control(kind="unknown")
