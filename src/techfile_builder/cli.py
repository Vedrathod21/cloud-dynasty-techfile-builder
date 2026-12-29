"""
TECHFILE BUILDER CLI
Cloud Dynasty
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from .parser import TraceParser
from .generator import TechnicalFileGenerator
from .report import ReportBuilder

console = Console()


@click.command()
@click.option("--input", "-i", "input_path", required=True, type=click.Path(exists=True), help="Path to JSON / JSONL traces")
@click.option("--system-name", default="Demo High-Risk AI System", help="Name of the AI system")
@click.option("--system-version", default="1.0.0", help="System version")
@click.option("--provider", default="Cloud Dynasty Labs", help="Provider name")
@click.option("--purpose", default="Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.", help="Intended purpose")
@click.option("--output-dir", "-o", default="./output", type=click.Path(), help="Output directory")
@click.option("--formats", default="md,json,docx,pdf", help="Comma-separated formats: md,json,docx,pdf")
def main(input_path, system_name, system_version, provider, purpose, output_dir, formats):
    """TECHFILE BUILDER — Convert runtime traces into EU AI Act audit-ready evidence."""
    console.print(Panel.fit(
        "[bold gold1]CLOUD DYNASTY[/] · TECHFILE BUILDER\n"
        "[dim]Beyond Boundaries. Beyond Time.[/]\n"
        "Runtime Traces → Audit-Ready Technical File",
        border_style="gold1"
    ))

    parser = TraceParser()
    events = parser.parse_file(input_path)
    console.print(f"[green]✓[/] Parsed [bold]{len(events)}[/] events from {input_path}")

    gen = TechnicalFileGenerator(
        system_name=system_name,
        system_version=system_version,
        provider=provider,
        intended_purpose=purpose,
    )
    tf = gen.generate(events)
    console.print(f"[green]✓[/] Generated technical file [bold]{tf.file_id}[/]")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    rb = ReportBuilder(tf)

    fmt_set = {f.strip().lower() for f in formats.split(",")}
    if "md" in fmt_set:
        p = rb.save_markdown(out / f"{tf.file_id}_technical_file.md")
        console.print(f"[green]✓[/] Markdown → {p}")
    if "json" in fmt_set:
        p = rb.save_json(out / f"{tf.file_id}_technical_file.json")
        console.print(f"[green]✓[/] JSON → {p}")
    if "docx" in fmt_set:
        p = rb.save_docx(out / f"{tf.file_id}_technical_file.docx")
        console.print(f"[green]✓[/] DOCX → {p}")
    if "pdf" in fmt_set:
        p = rb.save_pdf(out / f"{tf.file_id}_technical_file.pdf")
        console.print(f"[green]✓[/] PDF → {p}")

    # Summary table
    table = Table(title="Evidence Packet Summary", show_header=True, header_style="bold gold1")
    table.add_column("Metric")
    table.add_column("Value")
    if tf.evidence_packet:
        stats = tf.evidence_packet.summary_stats
        table.add_row("Total events", str(stats.get("total_events", 0)))
        table.add_row("Evidence items", str(len(tf.evidence_packet.items)))
        table.add_row("Oversight actions", str(stats.get("oversight_actions", 0)))
        table.add_row("Risk flags", str(stats.get("risk_flags", 0)))
        table.add_row("Categories", json.dumps(stats.get("categories", {})))
    console.print(table)

    console.print("\n[bold]Sections completeness:[/]")
    for sec in tf.sections:
        bar = "█" * int(sec.completeness * 10) + "░" * (10 - int(sec.completeness * 10))
        console.print(f"  {sec.section_id} {bar} {sec.completeness*100:.0f}%  {sec.title[:60]}")

    console.print("\n[dim]CLOUD DYNASTY — Built on Vision. United by Purpose. Defined by Infinity.[/]")


if __name__ == "__main__":
    main()
