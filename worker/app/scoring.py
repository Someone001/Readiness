from collections.abc import Sequence
from app.models import Finding

SEVERITY_PENALTIES: dict[str, int] = {
    "critical": 30,
    "high": 15,
    "medium": 7,
    "low": 3,
    "pass": 0,
}


def compute_score(findings: Sequence[Finding]) -> int:
    score = 100
    for finding in findings:
        score -= SEVERITY_PENALTIES.get(finding.severity, 0)
    return max(0, score)
