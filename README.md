# TECHFILE BUILDER

**CLOUD DYNASTY** · Beyond Boundaries. Beyond Time.

> Runtime Traces → Audit-Ready EU AI Act Technical Files

## What it does

Engineering teams already produce logs, telemetry and runtime traces.  
Compliance and legal reviewers need structured, reviewer-ready evidence packets aligned with the **EU AI Act** (Articles 9–15 and Annex IV).

**TECHFILE BUILDER** bridges that gap:

1. **Ingest** JSON / JSONL runtime traces  
2. **Normalize** events (inference, human oversight, overrides, security, performance, risk signals, lifecycle changes…)  
3. **Map** each event to the relevant AI Act articles and Annex IV sections  
4. **Generate** an evidence packet + nine-section technical file skeleton  
5. **Export** Markdown, JSON, DOCX and PDF with **Cloud Dynasty** branding

It does **not** replace a full conformity assessment or legal advice. It turns existing operational data into a transparent, auditable starting point so reviewers no longer need to dig through raw engineering tooling.

## Quick start

```bash
# Install
pip install -e ".[dev]"

# Run on sample traces
techfile-builder -i samples/sample_traces.jsonl -o output

# Or
python -m techfile_builder.cli -i samples/sample_traces.jsonl -o output
```

Outputs (in `output/`):

- `*_technical_file.md`
- `*_technical_file.json`
- `*_technical_file.docx`
- `*_technical_file.pdf`

## Supported input

JSON Lines or a JSON array of objects. Useful fields (all optional except that a message or structure is present):

| Field | Purpose |
|-------|---------|
| `event_id` | Stable identifier |
| `timestamp` | ISO-8601 or unix |
| `source` / `service` | Emitting component |
| `category` / `type` | Hint for classification |
| `severity` / `level` | debug…critical |
| `message` | Human-readable text |
| `model_version` | Model or system version |
| `user_id` / `operator_id` | Actor |
| `session_id` | Session correlation |
| `human_action` | approve / override / stop / … |
| `decision` | Model or human decision |
| `risk_flag` | Boolean risk signal |
| `latency_ms`, `accuracy`, `confidence`, … | Numeric metrics |
| `tags` | Free-form labels |

The parser also accepts free-form lines as fallback.

## Mapping logic (high level)

| Event category | Primary AI Act anchors |
|----------------|------------------------|
| Inference / Decision | Art. 12 (logging), Art. 15 (performance), Annex IV §3 |
| Human oversight / Override | Art. 14, Art. 12, Annex IV §3 |
| Security / Adversarial | Art. 15, Art. 9, Art. 12 |
| Performance metrics | Art. 15, Annex IV §4 |
| Risk signals | Art. 9, Art. 12, Art. 15 |
| Model update / lifecycle | Art. 11, Annex IV §6 |
| Errors / health | Art. 15, Art. 12 |

## Project layout

```
techfile_builder/
├── src/techfile_builder/
│   ├── models.py      # Pydantic models
│   ├── parser.py      # Trace ingestion
│   ├── mapper.py      # AI Act mapping
│   ├── generator.py   # Technical file + evidence packet
│   ├── report.py      # MD / JSON / DOCX / PDF
│   └── cli.py         # Click CLI
├── samples/
├── tests/
├── docs/
└── output/
```

## Tests

```bash
pytest -q
```

## Branding

All reports carry the **Cloud Dynasty** identity:

- Signature palette (Infinite Black, Dynasty Gold, Cloud Silver, Cosmic Blue…)
- Tagline: *Beyond Boundaries. Beyond Time.*
- Philosophy: *Built on Vision. United by Purpose. Defined by Infinity.*

## Limitations & next steps

- Sections that require provider narrative (full design specs, data sheets, signed declaration, formal risk-management system) are flagged as gaps.
- Completeness scores are heuristic estimates based on available runtime evidence.
- Retention, access control and cryptographic signing of evidence packets can be layered on top.
- Integration with existing observability stacks (OpenTelemetry, cloud logging) is a natural extension.

## License

Proprietary — Cloud Dynasty. For demonstration and internal compliance-support use.

---

**CLOUD DYNASTY**  
*An Empire of Infinite Possibilities.*
