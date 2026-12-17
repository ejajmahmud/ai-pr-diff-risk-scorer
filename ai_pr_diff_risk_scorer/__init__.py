"""AI PR Diff Risk Scorer: evaluates AI pull request diffs for safety and test integrity."""
from .core import (
    DiffRiskError,
    DiffRiskPolicy,
    DiffRiskReport,
    RiskFinding,
    score_pr_diff,
)

__version__ = "0.1.0"
__all__ = [
    "DiffRiskError",
    "DiffRiskPolicy",
    "DiffRiskReport",
    "RiskFinding",
    "score_pr_diff",
]
