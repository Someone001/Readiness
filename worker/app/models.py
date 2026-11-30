from dataclasses import dataclass
from typing import Literal
from uuid import UUID
from pydantic import BaseModel

Severity = Literal["critical", "high", "medium", "low", "pass"]


@dataclass
class Finding:
    check_id: str
    severity: Severity
    title: str
    detail: str
    fix: str

    def to_db_row(self, scan_id: str) -> dict:
        return {
            "scan_id": scan_id,
            "check_id": self.check_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
        }


class ScanRequest(BaseModel):
    domain_id: UUID
