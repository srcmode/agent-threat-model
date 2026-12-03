"""Tests: the model's own invariants, plus a check that the committed document matches.

A threat model is only useful if it cannot quietly degrade. These tests fail when
a threat loses its controls, a control loses its evidence, a reference dangles,
or the generated Markdown drifts from the model.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from model.catalog import MODEL
from model.core import Severity, Stride, Surface, Threat, ThreatModel
from model.render import render, summary_table


# --- structure ---------------------------------------------------------------
def test_every_surface_is_covered():
    covered = {t.surface for t in MODEL.threats}
    missing = [s.value for s in Surface if s not in covered]
    assert not missing, f"surfaces with no threat: {missing}"


def test_every_stride_category_is_covered():
    covered = {t.stride for t in MODEL.threats}
    missing = [s.value for s in Stride if s not in covered]
    assert not missing, f"STRIDE categories with no threat: {missing}"


def test_threat_ids_are_unique():
    ids = [t.id for t in MODEL.threats]
    assert len(ids) == len(set(ids))


def test_control_ids_are_unique():
    ids = [c.id for c in MODEL.controls]
    assert len(ids) == len(set(ids))


def test_no_dangling_control_references():
    assert MODEL.unknown_control_refs() == []


def test_no_control_is_unused():
    assert [c.id for c in MODEL.uncovered_controls()] == []


def test_every_threat_has_residual_risk_text():
    thin = [t.id for t in MODEL.threats if len(t.residual_risk) < 40]
    assert not thin, f"residual risk not described: {thin}"


# --- the dataclasses refuse bad input ---------------------------------------
def test_threat_without_a_control_is_refused():
    with pytest.raises(ValueError):
        Threat("X1", "unmitigated", Surface.USER_TURN, Stride.TAMPERING, Severity.HIGH,
               "no control at all", (), "everything")


def test_control_without_evidence_is_refused():
    from model.core import Control
    with pytest.raises(ValueError):
        Control("C99", "wishful thinking", "preventive", "   ")


def test_control_with_unknown_kind_is_refused():
    from model.core import Control
    with pytest.raises(ValueError):
        Control("C98", "odd", "magical", "test: nothing")


# --- the document ------------------------------------------------------------
def test_summary_counts_add_up():
    counts = MODEL.by_severity()
    assert sum(counts.values()) == len(MODEL.threats)


def test_rendered_document_contains_every_threat_and_control():
    doc = render()
    for t in MODEL.threats:
        assert f"### {t.id} — {t.name}" in doc
    for c in MODEL.controls:
        assert c.id in doc


def test_committed_document_matches_the_model():
    path = Path("THREAT-MODEL.md")
    assert path.exists(), "run python -m model.render"
    assert path.read_text(encoding="utf-8") == render(), (
        "THREAT-MODEL.md is out of date; run python -m model.render"
    )


def test_summary_table_lists_every_severity():
    table = summary_table()
    for band in Severity:
        assert band.value in table
