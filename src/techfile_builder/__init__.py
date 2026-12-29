"""
TECHFILE BUILDER
Cloud Dynasty × Aero Nexus
AI Act Technical File Generator — Runtime Traces → Audit-Ready Evidence

Converts engineering logs, telemetry and runtime traces into structured,
reviewer-ready EU AI Act technical documentation and evidence packets.
"""

__version__ = "1.0.0"
__brand__ = "CLOUD DYNASTY"
__tagline__ = "Beyond Boundaries. Beyond Time."

from .models import (
    TraceEvent,
    EvidencePacket,
    TechnicalFileSection,
    AIActMapping,
)
from .parser import TraceParser
from .mapper import AIActMapper
from .generator import TechnicalFileGenerator
from .report import ReportBuilder

__all__ = [
    "TraceEvent",
    "EvidencePacket",
    "TechnicalFileSection",
    "AIActMapping",
    "TraceParser",
    "AIActMapper",
    "TechnicalFileGenerator",
    "ReportBuilder",
    "__version__",
]
