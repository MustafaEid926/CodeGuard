from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.report import Report
from app.models.scan import Scan
from app.models.test_result import TestResult
from app.schemas.report_schema import ReportDetailResponse, TestResultResponse


# ---------------------------------------------------------
# Service Exceptions
# ---------------------------------------------------------


class ReportServiceError(Exception):
    """Base exception for ReportService domain operations."""


class ReportNotFoundError(ReportServiceError):
    """Raised when a requested security report or parent scan does not exist."""


# ---------------------------------------------------------
# Report Service
# ---------------------------------------------------------


class ReportService:
    """
    Retrieves, assembles, and exports evidence-based security reports
    persisted at the conclusion of CodeGuard scan workflows
    (Blueprint Sections 6.2, 8.6, 13, and 18).
    """

    def get_report_by_id(
        self,
        db: Session,
        report_id: uuid.UUID,
    ) -> Report:
        """Retrieve a Report by its primary UUID or raise ReportNotFoundError."""
        report = db.get(Report, report_id)
        if report is None:
            raise ReportNotFoundError(f"Report '{report_id}' was not found.")
        return report

    def get_report_by_scan_id(
        self,
        db: Session,
        scan_id: uuid.UUID,
    ) -> Report:
        """Retrieve the Report associated with a specific Scan UUID."""
        if db.get(Scan, scan_id) is None:
            raise ReportNotFoundError(f"Scan '{scan_id}' was not found.")

        report = db.execute(
            select(Report).where(Report.scan_id == scan_id)
        ).scalar_one_or_none()
        if report is None:
            raise ReportNotFoundError(
                f"No report has been generated yet for scan '{scan_id}'."
            )
        return report

    def list_reports(
        self,
        db: Session,
        *,
        validation_status: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Report], int]:
        """Return paginated security reports ordered newest first."""
        base_stmt = select(Report)
        count_stmt = select(func.count()).select_from(Report)

        if validation_status is not None:
            base_stmt = base_stmt.where(
                Report.validation_status == validation_status.strip()
            )
            count_stmt = count_stmt.where(
                Report.validation_status == validation_status.strip()
            )

        total = int(db.execute(count_stmt).scalar_one() or 0)
        items = list(
            db.execute(
                base_stmt.order_by(Report.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return items, total

    def build_report_detail(
        self,
        db: Session,
        scan_id: uuid.UUID,
    ) -> ReportDetailResponse:
        """
        Assemble a complete ReportDetailResponse including chronological
        TestResult evidence rows for the target scan.
        """
        report = self.get_report_by_scan_id(db, scan_id)
        test_rows = list(
            db.execute(
                select(TestResult)
                .where(TestResult.scan_id == scan_id)
                .order_by(TestResult.created_at.asc())
            )
            .scalars()
            .all()
        )

        detail = ReportDetailResponse.model_validate(report)
        detail.test_results = [
            TestResultResponse.model_validate(row) for row in test_rows
        ]
        return detail

    def export_report_markdown(
        self,
        db: Session,
        scan_id: uuid.UUID,
    ) -> str:
        """
        Render a structured, auditable Markdown security report for download
        or pull-request review.
        """
        detail = self.build_report_detail(db, scan_id)
        vuln = detail.selected_vulnerability_snapshot or {}
        patch = detail.proposed_patch_snapshot or {}

        lines: list[str] = [
            "# CodeGuard Security Assessment & Remediation Report",
            "",
            f"- **Scan ID:** `{detail.scan_id}`",
            f"- **Validation Status:** `{detail.validation_status}`",
            f"- **Human Review Required:** `{detail.human_review_required}`",
            f"- **Original Repository Modified:** `{detail.original_repository_modified}`",
            f"- **Repair Attempts:** `{detail.attempts_made}` (Retries: `{detail.retry_count}/{detail.max_retries}`)",
            "",
            "## Selected Vulnerability",
        ]

        if vuln:
            lines.extend(
                [
                    f"- **Title:** {vuln.get('title', 'N/A')}",
                    f"- **Rule ID:** `{vuln.get('rule_id', 'N/A')}`",
                    f"- **CWE:** `{vuln.get('cwe_id', 'N/A')}`",
                    f"- **Location:** `{vuln.get('file_path', 'N/A')}` (line {vuln.get('start_line', '?')})",
                    f"- **Scanner Severity:** `{vuln.get('scanner_severity', 'N/A')}` | **AI Assessed Severity:** `{vuln.get('assessed_severity', 'N/A')}`",
                ]
            )
        else:
            lines.append("- No actionable vulnerability was selected for automated patching.")

        lines.extend(["", "## Proposed Patch (Awaiting Human Review)"])
        if patch and patch.get("unified_diff"):
            lines.extend(
                [
                    f"- **Target File:** `{patch.get('file_path', 'N/A')}`",
                    f"- **Summary:** {patch.get('explanation', '')}",
                    "",
                    "```diff",
                    str(patch.get("unified_diff", "")).rstrip(),
                    "```",
                ]
            )
        else:
            lines.append("- No unified diff patch was generated.")

        lines.extend(["", "## Sandbox Verification Evidence"])
        if detail.test_results:
            for tr in detail.test_results:
                lines.append(
                    f"- **{tr.suite_kind.upper()}** (`{tr.runner}`): `{tr.status}` "
                    f"(passed={tr.passed_count}, failed={tr.failed_count}, "
                    f"exit_code={tr.exit_code}, duration={tr.duration_seconds}s)"
                )
        else:
            lines.append("- No sandbox test suites were executed.")

        if detail.remaining_risks:
            lines.extend(["", "## Remaining Risks & Caveats"])
            for risk in detail.remaining_risks:
                lines.append(f"- {risk}")

        lines.extend(
            [
                "",
                "## Verification Scope Note",
                detail.verification_scope_note,
                "",
            ]
        )
        return "\n".join(lines)