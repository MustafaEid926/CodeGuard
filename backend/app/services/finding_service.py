from __future__ import annotations

from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability_schema import VulnerabilityStatusUpdateRequest


# ---------------------------------------------------------
# Service Exceptions
# ---------------------------------------------------------


class FindingServiceError(Exception):
    """Base exception for FindingService domain operations."""


class FindingNotFoundError(FindingServiceError):
    """Raised when a requested vulnerability finding or parent scan does not exist."""


class FindingValidationError(FindingServiceError):
    """Raised when finding query filters or status updates are invalid."""


# ---------------------------------------------------------
# Finding Service
# ---------------------------------------------------------


class FindingService:
    """
    Provides query, filtering, triage lifecycle updates, and severity
    summarization for persisted security findings (Blueprint Sections 6.2 & 8.2).
    """

    def get_finding(
        self,
        db: Session,
        finding_id: uuid.UUID,
    ) -> Vulnerability:
        """Retrieve a single Vulnerability finding by UUID or raise FindingNotFoundError."""
        finding = db.get(Vulnerability, finding_id)
        if finding is None:
            raise FindingNotFoundError(
                f"Vulnerability finding '{finding_id}' was not found."
            )
        return finding

    def list_findings(
        self,
        db: Session,
        *,
        scan_id: uuid.UUID | None = None,
        severity: str | None = None,
        status: str | None = None,
        include_false_positives: bool = True,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Vulnerability], int]:
        """
        Return paginated findings ordered by priority_rank, filtered by
        scan_id, assessed_severity, triage status, and false-positive flag.
        """
        if scan_id is not None and db.get(Scan, scan_id) is None:
            raise FindingNotFoundError(f"Scan '{scan_id}' was not found.")

        base_stmt = select(Vulnerability)
        count_stmt = select(func.count()).select_from(Vulnerability)

        if scan_id is not None:
            base_stmt = base_stmt.where(Vulnerability.scan_id == scan_id)
            count_stmt = count_stmt.where(Vulnerability.scan_id == scan_id)

        if severity is not None:
            normalized_sev = severity.strip().upper()
            base_stmt = base_stmt.where(
                Vulnerability.assessed_severity == normalized_sev
            )
            count_stmt = count_stmt.where(
                Vulnerability.assessed_severity == normalized_sev
            )

        if status is not None:
            normalized_status = status.strip().lower()
            base_stmt = base_stmt.where(Vulnerability.status == normalized_status)
            count_stmt = count_stmt.where(Vulnerability.status == normalized_status)

        if not include_false_positives:
            base_stmt = base_stmt.where(
                Vulnerability.is_likely_false_positive.is_(False)
            )
            count_stmt = count_stmt.where(
                Vulnerability.is_likely_false_positive.is_(False)
            )

        total = int(db.execute(count_stmt).scalar_one() or 0)
        items = list(
            db.execute(
                base_stmt.order_by(
                    Vulnerability.priority_rank.asc(),
                    Vulnerability.created_at.asc(),
                )
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return items, total

    def update_finding_status(
        self,
        db: Session,
        finding_id: uuid.UUID,
        *,
        request: VulnerabilityStatusUpdateRequest,
    ) -> Vulnerability:
        """Update the triage lifecycle status of a persisted finding."""
        finding = self.get_finding(db, finding_id)
        finding.status = request.status
        if request.status == "false_positive":
            finding.is_likely_false_positive = True
        elif request.status in {"open", "verified"}:
            finding.is_likely_false_positive = False

        db.flush()
        db.refresh(finding)
        return finding

    def summarize_scan_findings(
        self,
        db: Session,
        scan_id: uuid.UUID,
    ) -> dict[str, Any]:
        """Compute aggregate severity and triage counts for a scan."""
        if db.get(Scan, scan_id) is None:
            raise FindingNotFoundError(f"Scan '{scan_id}' was not found.")

        findings = list(
            db.execute(
                select(Vulnerability).where(Vulnerability.scan_id == scan_id)
            )
            .scalars()
            .all()
        )

        by_severity: dict[str, int] = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }
        false_positives = 0
        actionable = 0

        for item in findings:
            sev = item.assessed_severity.upper()
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if item.is_likely_false_positive:
                false_positives += 1
            else:
                actionable += 1

        return {
            "scan_id": str(scan_id),
            "total_findings": len(findings),
            "actionable_count": actionable,
            "false_positive_count": false_positives,
            "by_severity": by_severity,
        }