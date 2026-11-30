from pathlib import Path
from typing import Any
import uuid

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.core.config import Settings
from app.db.session import create_db_engine, create_session_factory, session_scope
from app.models import Base, Project, User
from app.schemas.patch_schema import PatchReviewRequest
from app.schemas.repository_schema import RepositoryZipUploadMeta
from app.schemas.scan_schema import ScanCreateRequest
from app.schemas.vulnerability_schema import VulnerabilityStatusUpdateRequest
from app.services import (
    FindingService,
    PatchConflictError,
    PatchService,
    ReportService,
    RepositoryNotFoundError,
    RepositoryService,
    RepositoryValidationError,
    ScanConflictError,
    ScanService,
)


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:  # type: ignore[no-untyped-def]
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


class FakeRepositoryTool:
    """Deterministic stub mimicking RepositoryTool ZIP & Git ingestion."""

    def __init__(self, storage_root: Path) -> None:
        self._storage_root = storage_root
        self._storage_root.mkdir(parents=True, exist_ok=True)

    def ingest_zip_bytes(
        self,
        *,
        zip_bytes: bytes,
        filename: str,
        repo_name: str,
    ) -> dict[str, Any]:
        target = self._storage_root / f"{repo_name}_{uuid.uuid4().hex[:6]}"
        target.mkdir(parents=True, exist_ok=True)
        (target / "app.py").write_text(
            'query = f"SELECT * FROM users WHERE id = {user_id}"\n',
            encoding="utf-8",
        )
        return {
            "storage_path": str(target),
            "primary_language": "python",
            "total_files": 4,
            "has_tests": True,
            "test_frameworks": ["pytest"],
            "metadata_summary": {"languages": {"python": 4}},
        }


@pytest.fixture
def service_env(tmp_path: Path):
    storage_root = tmp_path / "repositories"
    settings = Settings(
        app_env="testing",
        repository_storage_path=storage_root,
        max_upload_size_mb=5,
    )
    engine = create_db_engine("sqlite:///:memory:", settings=settings)
    Base.metadata.create_all(bind=engine)
    factory = create_session_factory(engine)

    with session_scope(factory) as db:
        user = User(
            email="lead@codeguard.local",
            full_name="Security Lead",
            hashed_password="hashed_pw_value",
        )
        project = Project(owner=user, name="Billing Service")
        db.add_all([user, project])
        db.flush()
        project_id = project.id

    yield settings, factory, storage_root, project_id

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


# ---------------------------------------------------------
# End-to-End Service Workflow Tests
# ---------------------------------------------------------


def test_end_to_end_repository_scan_finding_patch_and_report_services(
    service_env,
) -> None:
    settings, factory, storage_root, project_id = service_env
    repo_service = RepositoryService(
        settings=settings,
        repository_tool=FakeRepositoryTool(storage_root),
    )

    # 1) Ingest repository via ZIP upload
    with session_scope(factory) as db:
        repo = repo_service.ingest_zip_upload(
            db,
            meta=RepositoryZipUploadMeta(project_id=project_id, name="billing-api"),
            zip_bytes=b"PK\x03\x04fake-zip-content",
            original_filename="billing-api.zip",
        )
        repo_id = repo.id
        repo_disk_path = Path(repo.storage_path)
        assert repo.primary_language == "python"
        assert repo_disk_path.exists()

    # 2) Create scan and reject concurrent duplicate scan on the same repository
    def fake_orchestrator_run(
        *,
        repository_path: Path,
        rulesets: list[str],
        max_retries: int,
    ) -> dict[str, Any]:
        return {
            "validation_status": "Verified",
            "retry_count": 0,
            "attempts_made": 1,
            "prioritized_vulnerabilities": [
                {
                    "vulnerability_id": "vuln-sqli-001",
                    "priority_rank": 1,
                    "analysis_source": "llm",
                    "rule_id": "python.security.formatted-sql",
                    "title": "SQL Injection via f-string",
                    "cwe_id": "CWE-89",
                    "owasp_categories": ["A03:2021 - Injection"],
                    "scanner_severity": "HIGH",
                    "scanner_confidence": "HIGH",
                    "file_path": "app.py",
                    "start_line": 1,
                    "end_line": 1,
                    "code_snippet": 'query = f"SELECT * FROM users WHERE id = {user_id}"',
                    "assessed_severity": "CRITICAL",
                    "assessed_confidence": "HIGH",
                    "is_likely_false_positive": False,
                    "technical_explanation": "Unsanitized user_id interpolated into SQL.",
                    "potential_impact": "Full database compromise.",
                    "affected_code_paths": ["app.py:get_user"],
                    "recommended_remediation": "Use parameterized SQL queries.",
                },
                {
                    "vulnerability_id": "vuln-fp-002",
                    "priority_rank": 2,
                    "analysis_source": "llm",
                    "rule_id": "python.best-practice.debug-flag",
                    "title": "Test fixture debug flag",
                    "scanner_severity": "LOW",
                    "scanner_confidence": "LOW",
                    "file_path": "tests/conftest.py",
                    "start_line": 5,
                    "end_line": 5,
                    "code_snippet": "DEBUG = True",
                    "assessed_severity": "INFO",
                    "assessed_confidence": "HIGH",
                    "is_likely_false_positive": True,
                    "false_positive_rationale": "Only used in isolated test fixture.",
                    "technical_explanation": "Test-only configuration.",
                    "potential_impact": "None in production.",
                    "recommended_remediation": "No action required.",
                },
            ],
            "selected_vulnerability": {
                "vulnerability_id": "vuln-sqli-001",
                "title": "SQL Injection via f-string",
                "rule_id": "python.security.formatted-sql",
                "cwe_id": "CWE-89",
                "file_path": "app.py",
                "start_line": 1,
                "scanner_severity": "HIGH",
                "assessed_severity": "CRITICAL",
            },
            "proposed_patch": {
                "file_path": "app.py",
                "unified_diff": "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-bad\n+good\n",
                "explanation": "Use parameterized query.",
                "expected_security_improvement": "Eliminates CWE-89 SQL injection.",
                "attempt_number": 1,
                "generation_status": "applied",
                "hunks_applied": 1,
                "lines_added": 1,
                "lines_removed": 1,
            },
            "test_evidence": {
                "baseline": {
                    "runner": "pytest",
                    "status": "passed",
                    "exit_code": 0,
                    "duration_seconds": 0.25,
                    "passed_count": 5,
                },
                "regression": {
                    "runner": "pytest",
                    "status": "passed",
                    "exit_code": 0,
                    "duration_seconds": 0.26,
                    "passed_count": 5,
                },
                "security": {
                    "runner": "pytest",
                    "status": "passed",
                    "exit_code": 0,
                    "duration_seconds": 0.19,
                    "passed_count": 2,
                },
            },
            "final_report": {
                "findings_summary": {"total": 2, "actionable_count": 1},
                "retrieved_sources": [{"document_id": "owasp-sqli-py"}],
                "remaining_risks": ["Verify additional endpoints manually."],
                "verification_scope_note": "Scoped to executed Semgrep rules and sandbox suites.",
            },
        }

    scan_service = ScanService(
        settings=settings,
        session_factory=factory,
        workflow_runner=fake_orchestrator_run,
    )

    with session_scope(factory) as db:
        scan = scan_service.create_scan(
            db,
            request=ScanCreateRequest(repository_id=repo_id),
        )
        scan_id = scan.id
        assert scan.status == "pending"

        with pytest.raises(ScanConflictError, match="already has an active scan"):
            scan_service.create_scan(
                db,
                request=ScanCreateRequest(repository_id=repo_id),
            )

    # 3) Run background workflow execution
    scan_service.execute_scan_background(scan_id)

    finding_service = FindingService()
    patch_service = PatchService()
    report_service = ReportService()

    with session_scope(factory) as db:
        completed_scan = scan_service.get_scan(db, scan_id)
        assert completed_scan.status == "completed"
        assert completed_scan.validation_status == "Verified"

        # 4) Verify FindingService filtering and summarization
        actionable_findings, actionable_total = finding_service.list_findings(
            db,
            scan_id=scan_id,
            include_false_positives=False,
        )
        assert actionable_total == 1
        assert actionable_findings[0].vulnerability_key == "vuln-sqli-001"
        assert actionable_findings[0].status == "verified"

        summary = finding_service.summarize_scan_findings(db, scan_id)
        assert summary["total_findings"] == 2
        assert summary["actionable_count"] == 1
        assert summary["false_positive_count"] == 1
        assert summary["by_severity"]["CRITICAL"] == 1

        # 5) Verify PatchService Human-in-the-Loop review workflow
        patches, patch_total = patch_service.list_patches(db, scan_id=scan_id)
        assert patch_total == 1
        patch_row = patches[0]
        assert patch_row.review_status == "pending_review"

        reviewed = patch_service.review_patch(
            db,
            patch_row.id,
            request=PatchReviewRequest(
                decision="approved",
                reviewed_by="security.lead@codeguard.local",
                review_notes="Diff reviewed and approved for PR creation.",
            ),
        )
        assert reviewed.review_status == "approved"
        assert reviewed.reviewed_by == "security.lead@codeguard.local"
        assert reviewed.reviewed_at is not None

        # Original repository file on disk must remain completely untouched
        assert (
            (repo_disk_path / "app.py").read_text(encoding="utf-8")
            == 'query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        )

        # Duplicate review without override raises PatchConflictError
        with pytest.raises(PatchConflictError, match="already been reviewed"):
            patch_service.review_patch(
                db,
                patch_row.id,
                request=PatchReviewRequest(
                    decision="rejected",
                    reviewed_by="other@codeguard.local",
                ),
            )

        # 6) Verify ReportService detail assembly & Markdown export
        report_detail = report_service.build_report_detail(db, scan_id)
        assert report_detail.validation_status == "Verified"
        assert report_detail.human_review_required is True
        assert report_detail.original_repository_modified is False
        assert len(report_detail.test_results) == 3

        md = report_service.export_report_markdown(db, scan_id)
        assert "# CodeGuard Security Assessment & Remediation Report" in md
        assert "SQL Injection via f-string" in md
        assert "```diff" in md

        # Status update on finding
        fp_findings, _ = finding_service.list_findings(
            db, scan_id=scan_id, status="false_positive"
        )
        updated_fp = finding_service.update_finding_status(
            db,
            fp_findings[0].id,
            request=VulnerabilityStatusUpdateRequest(status="ignored"),
        )
        assert updated_fp.status == "ignored"


def test_repository_validation_and_background_scan_failure_recording(
    service_env,
) -> None:
    settings, factory, storage_root, project_id = service_env
    repo_service = RepositoryService(
        settings=settings,
        repository_tool=FakeRepositoryTool(storage_root),
    )

    with session_scope(factory) as db:
        with pytest.raises(RepositoryNotFoundError):
            repo_service.ingest_zip_upload(
                db,
                meta=RepositoryZipUploadMeta(project_id=uuid.uuid4()),
                zip_bytes=b"PK\x03\x04data",
            )

        with pytest.raises(RepositoryValidationError, match="empty"):
            repo_service.ingest_zip_upload(
                db,
                meta=RepositoryZipUploadMeta(project_id=project_id),
                zip_bytes=b"",
            )

        repo = repo_service.ingest_zip_upload(
            db,
            meta=RepositoryZipUploadMeta(project_id=project_id, name="failing-repo"),
            zip_bytes=b"PK\x03\x04valid",
        )
        repo_id = repo.id

    def exploding_workflow(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("Semgrep binary crashed unexpectedly")

    scan_service = ScanService(
        settings=settings,
        session_factory=factory,
        workflow_runner=exploding_workflow,
    )

    with session_scope(factory) as db:
        scan = scan_service.create_scan(
            db,
            request=ScanCreateRequest(repository_id=repo_id),
        )
        scan_id = scan.id

    scan_service.execute_scan_background(scan_id)

    with session_scope(factory) as db:
        failed_scan = scan_service.get_scan(db, scan_id)
        assert failed_scan.status == "failed"
        assert "Semgrep binary crashed unexpectedly" in (failed_scan.error_message or "")

def test_repository_service_ingests_real_zip_via_real_repository_tool(
    service_env,
) -> None:
    import io
    import zipfile

    settings, factory, _, project_id = service_env
    repo_service = RepositoryService(settings=settings)

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("src/app.py", "def add(a, b):\n    return a + b\n")
        zf.writestr("tests/test_app.py", "def test_add():\n    assert True\n")

    with session_scope(factory) as db:
        repo = repo_service.ingest_zip_upload(
            db,
            meta=RepositoryZipUploadMeta(project_id=project_id, name="real-zip-demo"),
            zip_bytes=zip_buf.getvalue(),
            original_filename="real-zip-demo.zip",
        )
        assert repo.name == "real-zip-demo"
        assert repo.total_files >= 2
        assert Path(repo.storage_path).is_dir()

def test_scan_service_invokes_request_object_orchestrator_signature(
    service_env,
) -> None:
    from pydantic import BaseModel, ConfigDict

    settings, factory, storage_root, project_id = service_env
    repo_service = RepositoryService(
        settings=settings,
        repository_tool=FakeRepositoryTool(storage_root),
    )

    with session_scope(factory) as db:
        repo = repo_service.ingest_zip_upload(
            db,
            meta=RepositoryZipUploadMeta(project_id=project_id, name="req-obj-repo"),
            zip_bytes=b"PK\x03\x04valid",
        )
        repo_id = repo.id

    class DummyOrchestratorRequest(BaseModel):
        model_config = ConfigDict(extra="forbid")
        repository_path: Path
        rulesets: list[str]
        max_retries: int = 2

    received: list[DummyOrchestratorRequest] = []

    class DummyOrchestrator:
        def execute(self, request: DummyOrchestratorRequest) -> dict[str, Any]:
            received.append(request)
            return {
                "validation_status": "NoActionableFindings",
                "retry_count": 0,
                "attempts_made": 0,
                "prioritized_vulnerabilities": [],
                "final_report": {
                    "findings_summary": {"total": 0, "actionable_count": 0},
                    "verification_scope_note": "No actionable findings detected.",
                },
            }

    scan_service = ScanService(
        settings=settings,
        session_factory=factory,
        workflow_runner=DummyOrchestrator().execute,
    )

    with session_scope(factory) as db:
        scan = scan_service.create_scan(
            db,
            request=ScanCreateRequest(repository_id=repo_id, rulesets=["p/security-audit"]),
        )
        scan_id = scan.id

    scan_service.execute_scan_background(scan_id)

    assert len(received) == 1
    assert received[0].rulesets == ["p/security-audit"]
    with session_scope(factory) as db:
        done = scan_service.get_scan(db, scan_id)
        assert done.status == "completed"
        assert done.validation_status == "NoActionableFindings"