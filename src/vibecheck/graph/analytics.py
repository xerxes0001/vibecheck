"""Deterministic graph analytics: cycles, degrees, orphans, flows, and tracing."""

from __future__ import annotations

from vibecheck.graph.cycles import detect_cycles
from vibecheck.graph.hotspots import compute_degrees, find_orphans
from vibecheck.graph.metrics import compute_analytics
from vibecheck.graph.reading_order import select_reading_order
from vibecheck.graph.trace import trace_flow

__all__ = [
    "compute_analytics",
    "compute_degrees",
    "detect_cycles",
    "find_orphans",
    "select_reading_order",
    "trace_flow",
]
