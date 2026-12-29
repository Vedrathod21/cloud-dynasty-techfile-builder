"""
Trace / log parser for TECHFILE BUILDER.
Supports JSON Lines, structured JSON arrays, and simple key-value telemetry.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union
from dateutil import parser as date_parser

from .models import EventCategory, TraceEvent


class TraceParser:
    """Parse heterogeneous runtime traces into normalized TraceEvent objects."""

    CATEGORY_HINTS = {
        EventCategory.INFERENCE: ["inference", "predict", "generate", "llm", "model_call", "completion"],
        EventCategory.HUMAN_OVERSIGHT: ["oversight", "human", "reviewer", "operator", "supervisor"],
        EventCategory.DECISION: ["decision", "classify", "recommend", "score", "output"],
        EventCategory.OVERRIDE: ["override", "reject", "approve", "stop", "halt", "intervene"],
        EventCategory.ERROR: ["error", "exception", "fail", "crash", "timeout"],
        EventCategory.SECURITY: ["security", "auth", "access", "attack", "adversarial", "poison", "intrusion"],
        EventCategory.PERFORMANCE: ["latency", "throughput", "accuracy", "metric", "performance", "benchmark"],
        EventCategory.DATA_ACCESS: ["data", "dataset", "feature", "input", "query"],
        EventCategory.MODEL_UPDATE: ["update", "retrain", "deploy", "version", "rollback"],
        EventCategory.SYSTEM_HEALTH: ["health", "status", "uptime", "resource", "cpu", "memory"],
        EventCategory.RISK_SIGNAL: ["risk", "anomaly", "alert", "warning", "flag"],
        EventCategory.AUDIT: ["audit", "log", "trace", "record"],
    }

    def __init__(self, default_source: str = "unknown"):
        self.default_source = default_source
        self._event_counter = 0

    def parse_file(self, path: Union[str, Path]) -> List[TraceEvent]:
        path = Path(path)
        text = path.read_text(encoding="utf-8", errors="replace")
        return self.parse_text(text, source=path.name)

    def parse_text(self, text: str, source: str = "inline") -> List[TraceEvent]:
        text = text.strip()
        if not text:
            return []

        # Try JSON array
        if text.startswith("["):
            try:
                data = json.loads(text)
                if isinstance(data, list):
                    return [self._normalize(item, source) for item in data]
            except json.JSONDecodeError:
                pass

        # Try JSON Lines
        events: List[TraceEvent] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                events.append(self._normalize(obj, source))
            except json.JSONDecodeError:
                # Fallback: treat as free-form message
                events.append(self._from_raw_message(line, source))
        return events

    def parse_objects(self, objects: Iterable[Dict[str, Any]], source: str = "objects") -> List[TraceEvent]:
        return [self._normalize(obj, source) for obj in objects]

    def _normalize(self, obj: Dict[str, Any], source: str) -> TraceEvent:
        self._event_counter += 1
        event_id = str(obj.get("event_id") or obj.get("id") or f"evt-{self._event_counter:06d}")

        ts_raw = obj.get("timestamp") or obj.get("time") or obj.get("@timestamp") or obj.get("ts")
        timestamp = self._parse_ts(ts_raw)

        msg = str(obj.get("message") or obj.get("msg") or obj.get("text") or obj.get("description") or "")
        severity = str(obj.get("severity") or obj.get("level") or "info").lower()

        category = self._infer_category(obj, msg)
        source_name = str(obj.get("source") or obj.get("service") or obj.get("component") or source or self.default_source)

        metrics = {}
        for k, v in obj.items():
            if isinstance(v, (int, float)) and k.lower() in {
                "latency_ms", "latency", "accuracy", "confidence", "score",
                "error_rate", "throughput", "tokens", "duration_ms"
            }:
                metrics[k] = float(v)

        human_action = obj.get("human_action") or obj.get("action") or obj.get("operator_action")
        if human_action:
            human_action = str(human_action).lower()

        risk_flag = obj.get("risk_flag") or obj.get("is_risk") or None
        if risk_flag is not None:
            risk_flag = bool(risk_flag)

        return TraceEvent(
            event_id=event_id,
            timestamp=timestamp,
            source=source_name,
            category=category,
            severity=severity,
            message=msg or json.dumps(obj, default=str)[:500],
            raw=obj,
            user_id=obj.get("user_id") or obj.get("user") or obj.get("operator_id"),
            session_id=obj.get("session_id") or obj.get("session"),
            model_version=obj.get("model_version") or obj.get("model") or obj.get("version"),
            input_hash=obj.get("input_hash") or self._maybe_hash(obj.get("input")),
            output_hash=obj.get("output_hash") or self._maybe_hash(obj.get("output")),
            decision=obj.get("decision") or obj.get("result") or obj.get("prediction"),
            human_action=human_action,
            risk_flag=risk_flag,
            metrics=metrics,
            tags=list(obj.get("tags") or []),
        )

    def _from_raw_message(self, line: str, source: str) -> TraceEvent:
        self._event_counter += 1
        return TraceEvent(
            event_id=f"raw-{self._event_counter:06d}",
            timestamp=datetime.utcnow(),
            source=source,
            category=EventCategory.OTHER,
            severity="info",
            message=line[:1000],
            raw={"raw_line": line},
        )

    def _parse_ts(self, value: Any) -> datetime:
        if value is None:
            return datetime.utcnow()
        if isinstance(value, (int, float)):
            # assume unix seconds or ms
            if value > 1e12:
                value = value / 1000.0
            return datetime.utcfromtimestamp(value)
        try:
            return date_parser.parse(str(value))
        except Exception:
            return datetime.utcnow()

    def _infer_category(self, obj: Dict[str, Any], msg: str) -> EventCategory:
        explicit = obj.get("category") or obj.get("type") or obj.get("event_type")
        if explicit:
            explicit_l = str(explicit).lower()
            for cat in EventCategory:
                if cat.value in explicit_l or explicit_l in cat.value:
                    return cat

        text = (msg + " " + json.dumps(obj, default=str)).lower()
        scores = {cat: 0 for cat in EventCategory}
        for cat, hints in self.CATEGORY_HINTS.items():
            for h in hints:
                if h in text:
                    scores[cat] += 1
        best = max(scores, key=scores.get)
        if scores[best] > 0:
            return best
        return EventCategory.OTHER

    def _maybe_hash(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        try:
            s = json.dumps(value, sort_keys=True, default=str)
            return hashlib.sha256(s.encode()).hexdigest()[:16]
        except Exception:
            return None
