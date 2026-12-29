"""
Unit and integration tests for TECHFILE BUILDER.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from techfile_builder.models import EventCategory, TraceEvent
from techfile_builder.parser import TraceParser
from techfile_builder.mapper import AIActMapper
from techfile_builder.generator import TechnicalFileGenerator
from techfile_builder.report import ReportBuilder


SAMPLE_DIR = Path(__file__).resolve().parents[1] / "samples"
SAMPLE_FILE = SAMPLE_DIR / "sample_traces.jsonl"


@pytest.fixture
def sample_events():
    parser = TraceParser()
    return parser.parse_file(SAMPLE_FILE)


def test_parser_loads_jsonl(sample_events):
    assert len(sample_events) == 15
    assert all(isinstance(e, TraceEvent) for e in sample_events)
    assert sample_events[0].event_id == "evt-001"
    assert sample_events[0].category == EventCategory.INFERENCE


def test_parser_infers_categories(sample_events):
    cats = {e.category for e in sample_events}
    assert EventCategory.INFERENCE in cats
    assert EventCategory.HUMAN_OVERSIGHT in cats
    assert EventCategory.OVERRIDE in cats
    assert EventCategory.SECURITY in cats
    assert EventCategory.PERFORMANCE in cats


def test_parser_extracts_metrics(sample_events):
    with_metrics = [e for e in sample_events if e.metrics]
    assert len(with_metrics) >= 2
    assert "latency_ms" in sample_events[0].metrics or "confidence" in sample_events[0].raw


def test_mapper_assigns_articles(sample_events):
    mapper = AIActMapper()
    mappings = mapper.map_batch(sample_events)
    assert len(mappings) == len(sample_events)
    # At least one mapping should reference Article 14 (oversight)
    art14 = [m for m in mappings if any("14" in a.value for a in m.articles)]
    assert len(art14) >= 2


def test_mapper_override_boosts_art14(sample_events):
    mapper = AIActMapper()
    override_events = [e for e in sample_events if e.human_action == "override"]
    assert override_events
    m = mapper.map_event(override_events[0])
    assert any("14" in a.value for a in m.articles)


def test_generator_produces_full_file(sample_events):
    gen = TechnicalFileGenerator(
        system_name="Test System",
        system_version="0.1.0",
        provider="Test Provider",
        intended_purpose="Unit testing of technical file generation",
    )
    tf = gen.generate(sample_events)
    assert tf.file_id.startswith("TF-")
    assert len(tf.sections) == 9
    assert tf.evidence_packet is not None
    assert tf.evidence_packet.summary_stats["total_events"] == 15
    assert tf.evidence_packet.summary_stats["oversight_actions"] >= 3


def test_report_markdown(sample_events, tmp_path):
    gen = TechnicalFileGenerator("Test", "1.0", "Prov", "Purpose")
    tf = gen.generate(sample_events)
    rb = ReportBuilder(tf)
    md = rb.to_markdown()
    assert "CLOUD DYNASTY" in md
    assert "TECHFILE BUILDER" in md
    assert "Annex IV" in md
    path = rb.save_markdown(tmp_path / "test.md")
    assert path.exists()
    assert path.stat().st_size > 500


def test_report_json(sample_events, tmp_path):
    gen = TechnicalFileGenerator("Test", "1.0", "Prov", "Purpose")
    tf = gen.generate(sample_events)
    rb = ReportBuilder(tf)
    path = rb.save_json(tmp_path / "test.json")
    data = json.loads(path.read_text())
    assert data["system_name"] == "Test"
    assert len(data["sections"]) == 9


def test_report_docx(sample_events, tmp_path):
    gen = TechnicalFileGenerator("Test", "1.0", "Prov", "Purpose")
    tf = gen.generate(sample_events)
    rb = ReportBuilder(tf)
    path = rb.save_docx(tmp_path / "test.docx")
    assert path.exists()
    assert path.stat().st_size > 2000


def test_report_pdf(sample_events, tmp_path):
    gen = TechnicalFileGenerator("Test", "1.0", "Prov", "Purpose")
    tf = gen.generate(sample_events)
    rb = ReportBuilder(tf)
    path = rb.save_pdf(tmp_path / "test.pdf")
    assert path.exists()
    assert path.stat().st_size > 2000


def test_empty_input():
    parser = TraceParser()
    events = parser.parse_text("")
    assert events == []
    gen = TechnicalFileGenerator("Empty", "0.0", "Prov", "Purpose")
    tf = gen.generate(events)
    assert len(tf.sections) == 9
    assert tf.evidence_packet.summary_stats["total_events"] == 0
