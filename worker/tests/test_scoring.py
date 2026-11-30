from app.models import Finding
from app.scoring import compute_score


def _finding(severity: str) -> Finding:
    return Finding(
        check_id="test",
        severity=severity,  # type: ignore[arg-type]
        title="Title",
        detail="Detail",
        fix="Fix",
    )


def test_score_all_pass() -> None:
    findings = [_finding("pass"), _finding("pass")]
    assert compute_score(findings) == 100


def test_score_penalties() -> None:
    findings = [
        _finding("critical"),  # -30
        _finding("high"),      # -15
        _finding("medium"),    # -7
        _finding("low"),       # -3
        _finding("pass"),      # -0
    ]
    assert compute_score(findings) == 45


def test_score_minimum_zero() -> None:
    findings = [_finding("critical") for _ in range(5)]
    assert compute_score(findings) == 0
