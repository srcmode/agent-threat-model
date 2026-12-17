"""Edge case tests for model validation and empty catalogs."""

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
        "controls": ("C99",),
        "evidence": "A test shows the changed argument.",
    }
    values.update(changes)
    return Threat(**values)


def test_empty_model_reports_zero_counts_and_no_gaps():
    model = ThreatModel(threats=(), controls=())

    model.validate()
    assert model.by_severity() == {
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }
    assert model.uncovered() == ()
    assert model.unknown_control_refs() == ()


def test_unknown_control_refs_are_sorted_and_deduplicated():
    threat = make_threat(controls=("C9", "C7", "C9", "C1"))
    model = ThreatModel(
        threats=(threat,),
        controls=(Control(id="C1", name="Known control"),),
    )

    assert model.unknown_control_refs() == ("C7", "C9")
    with pytest.raises(ValueError):
        model.validate()


def test_uncovered_preserves_catalog_order():
    first = make_threat(id="T91", controls=())
    covered = make_threat(id="T92", controls=("C1",))
    last = make_threat(id="T93", controls=())
    model = ThreatModel(
        threats=(first, covered, last),
        controls=(Control(id="C1", name="Known control"),),
    )

    assert model.uncovered() == (first, last)


@pytest.mark.parametrize(
    "field",
    ["id", "title", "surface", "description", "evidence"],
)
def test_threat_rejects_whitespace_only_text(field):
    with pytest.raises(ValueError):
        make_threat(**{field: "   "})


@pytest.mark.parametrize("field", ["id", "name"])
def test_control_rejects_whitespace_only_text(field):
    values = {"id": "C99", "name": "Example control"}
    values[field] = "   "

    with pytest.raises(ValueError):
        Control(**values)


def test_control_evidence_may_be_left_empty():
    control = Control(id="C99", name="Example control")

    assert control.evidence == ""
