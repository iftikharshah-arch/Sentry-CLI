"""
Risk score DISPLAY helpers for the report -- RISK_SCORING.md sections 6, 8.

OWNERSHIP UPDATE: the Risk Engine now has a single, permanent,
authoritative home -- app/services/risk_scoring/calculator.py's
RiskEngineService. This module no longer maintains its own parallel
reimplementation of the scoring formula; everything here is a thin
re-export for this package's existing call sites
(data_assembler.py imports compute_top_findings and band_for_score
from here), kept so those call sites didn't need to change on top of
the calculator itself moving. New code should import directly from
app.services.risk_scoring.calculator instead of through here.
"""

from app.services.risk_scoring.calculator import (
    RiskBand,
    ScoredFinding,
    band_for_score,
    compute_top_findings,
)

__all__ = ["RiskBand", "ScoredFinding", "band_for_score", "compute_top_findings"]
