from collections.abc import Generator
from pathlib import Path
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.exceptions import register_exception_handlers
from app.controllers import api_router
from app.controllers.repository_controller import get_repository_service
from app.controllers.scan_controller import get_scan_service
from app.core.config import Settings
from app.db.session import (
    create_db_engine,
    create_session_factory,
    get_db,
    session_scope,
)
from app.models import Base, Project, User
from app.services import RepositoryService, ScanService


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:  # type: ignore[no-untyped-def]
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


class StubRepositoryTool:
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
        (target / "service.py").write_text("eval(user_input)\n", encoding="utf-8")
        return {
            "storage_path": str(target),
            "primary_language": "python",
            "total_files": 3,
            "has_tests": True,
            "test_frameworks": ["pytest"],
            "metadata_summary": {"languages": {"python": 3}},
        }


@pytest.fixture
def api_client_env(tmp_path: Path):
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
            email="api.tester@codeguard.local",
            full_name="API Tester",
            hashed_password="hashed_pw_value",
        )
        project = Project(owner=user, name="Orders API")
        db.add_all([user, project])
        db.flush()
        project_id = project.id

    def fake_workflow(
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
                    "vulnerability_id": "vuln-eval-001",
                    "priority_rank": 1,
                    "analysis_source": "llm",
                    "rule_id": "python.security.dangerous-eval",
                    "title": "Arbitrary Code Execution via eval()",
                    "cwe_id": "CWE-95",
                    "owasp_categories": ["A03:2021 - Injection"],
                    "scanner_severity": "HIGH",
                    "scanner_confidence": "HIGH",
                    "file_path": "service.py",
                    "start_line": 1,
                    "end_line": 1,
                    "code_snippet": "eval(user_input)",
                    "assessed_severity": "CRITICAL",
                    "assessed_confidence": "HIGH",
                    "is_likely_false_positive": False,
                    "technical_explanation": "Untrusted string passed directly to eval().",
                    "potential_impact": "Remote code execution.",
                    "recommended_remediation": "Use ast.literal_eval or structured JSON parsing.",
                }
            ],
            "selected_vulnerability": {
                "vulnerability_id": "vuln-eval-001",
                "title": "Arbitrary Code Execution via eval()",
                "rule_id": "python.security.dangerous-eval",
                "cwe_id": "CWE-95",
                "file_path": "service.py",
                "start_line": 1,
                "scanner_severity": "HIGH",
                "assessed_severity": "CRITICAL",
            },
            "proposed_patch": {
                "file_path": "service.py",
                "unified_diff": "--- a/service.py\n+++ b/service.py\n@@ -1,1 +1,2 @@\n-eval(user_input)\n+import ast\n+ast.literal_eval(user_input)\n",
                "explanation": "Replaced eval() with ast.literal_eval().",
                "expected_security_improvement": "Prevents arbitrary Python code execution.",
                "attempt_number": 1,
                "generation_status": "applied",
                "hunks_applied": 1,
                "lines_added": 2,
                "lines_removed": 1,
            },
            "test_evidence": {
                "baseline": {
                    "runner": "pytest",
                    "status": "passed",
                    "exit_code": 0,
                    "duration_seconds": 0.12,
                    "passed_count": 3,
                },
                "regression": {
                    "runner": "pytest",
                    "status": "passed",
                    "exit_code": 0,
                    "duration_seconds": 0.13,
                    "passed_count": 3,
                },
                "security": {
                    "runner": "pytest",
                    "status": "passed",
                    "exit_code": 0,
                    "duration_seconds": 0.11,
                    "passed_count": 1,
                },
            },
            "final_report": {
                "findings_summary": {"total": 1, "actionable_count": 1},
                "retrieved_sources": [{"document_id": "cwe-95-guide"}],
                "remaining_risks": [],
                "verification_scope_note": "Scoped to executed Semgrep rules and sandbox suites.",
            },
        }

    repo_service = RepositoryService(
        settings=settings,
        repository_tool=StubRepositoryTool(storage_root),
    )
    scan_service = ScanService(
        settings=settings,
        session_factory=factory,
        workflow_runner=fake_workflow,
    )

    test_app = FastAPI()
    register_exception_handlers(test_app)
    test_app.include_router(api_router, prefix="/api/v1")

    def override_get_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    test_app.dependency_overrides[get_db] = override_get_db
    test_app.dependency_overrides[get_repository_service] = lambda: repo_service
    test_app.dependency_overrides[get_scan_service] = lambda: scan_service

    with TestClient(test_app) as client:
        yield client, project_id

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_full_rest_api_lifecycle_across_all_five_controllers(api_client_env) -> None:
    client, project_id = api_client_env

    # 1) Reject non-ZIP upload with 400
    bad_upload = client.post(
        "/api/v1/repositories/upload",
        data={"project_id": str(project_id)},
        files={"file": ("payload.tar.gz", b"not-a-zip", "application/gzip")},
    )
    assert bad_upload.status_code == 400
    assert bad_upload.json()["error"]["code"] == "VALIDATION_ERROR"

    # 2) Block SSRF Git URL with 422
    ssrf_resp = client.post(
        "/api/v1/repositories/import-git",
        json={
            "project_id": str(project_id),
            "source_url": "https://127.0.0.1/internal/repo.git",
        },
    )
    assert ssrf_resp.status_code == 422
    assert ssrf_resp.json()["error"]["code"] == "REQUEST_VALIDATION_ERROR"

    # 3) Valid ZIP upload -> 201 Created
    upload_resp = client.post(
        "/api/v1/repositories/upload",
        data={"project_id": str(project_id), "name": "orders-service"},
        files={"file": ("orders-service.zip", b"PK\x03\x04valid-zip", "application/zip")},
    )
    assert upload_resp.status_code == 201
    repo_id = upload_resp.json()["id"]
    assert upload_resp.json()["primary_language"] == "python"

    # 4) Trigger scan -> 202 Accepted (TestClient executes BackgroundTasks automatically)
    scan_resp = client.post(
        "/api/v1/scans",
        json={"repository_id": repo_id},
    )
    assert scan_resp.status_code == 202
    scan_id = scan_resp.json()["id"]

    # 5) Fetch completed scan details
    scan_detail = client.get(f"/api/v1/scans/{scan_id}")
    assert scan_detail.status_code == 200
    assert scan_detail.json()["status"] == "completed"
    assert scan_detail.json()["validation_status"] == "Verified"
    assert scan_detail.json()["vulnerabilities_count"] == 1
    assert scan_detail.json()["patches_count"] == 1
    assert scan_detail.json()["has_report"] is True

    # 6) List & inspect findings, then update finding status
    findings_resp = client.get(f"/api/v1/findings?scan_id={scan_id}")
    assert findings_resp.status_code == 200
    assert findings_resp.json()["total"] == 1
    finding_id = findings_resp.json()["items"][0]["id"]

    finding_detail = client.get(f"/api/v1/findings/{finding_id}")
    assert finding_detail.status_code == 200
    assert finding_detail.json()["cwe_id"] == "CWE-95"

    # 7) Inspect patch & execute Human-in-the-Loop approval
    patches_resp = client.get(f"/api/v1/patches?scan_id={scan_id}")
    assert patches_resp.status_code == 200
    patch_id = patches_resp.json()["items"][0]["id"]

    review_resp = client.post(
        f"/api/v1/patches/{patch_id}/review",
        json={
            "decision": "approved",
            "reviewed_by": "security.architect@codeguard.local",
            "review_notes": "Approved for pull request.",
        },
    )
    assert review_resp.status_code == 200
    assert review_resp.json()["review_status"] == "approved"

    # Duplicate review must return 409 Conflict
    dup_review = client.post(
        f"/api/v1/patches/{patch_id}/review",
        json={
            "decision": "rejected",
            "reviewed_by": "another@codeguard.local",
        },
    )
    assert dup_review.status_code == 409
    assert dup_review.json()["error"]["code"] == "CONFLICT_ERROR"

    # 8) Fetch JSON report & export Markdown report
    report_resp = client.get(f"/api/v1/reports/scans/{scan_id}")
    assert report_resp.status_code == 200
    assert report_resp.json()["human_review_required"] is True
    assert report_resp.json()["original_repository_modified"] is False
    assert len(report_resp.json()["test_results"]) == 3

    md_resp = client.get(f"/api/v1/reports/scans/{scan_id}/export")
    assert md_resp.status_code == 200
    assert "text/markdown" in md_resp.headers["content-type"]
    assert "# CodeGuard Security Assessment & Remediation Report" in md_resp.text

    # 9) Non-existent resource returns 404 Not Found
    missing_resp = client.get(f"/api/v1/scans/{uuid.uuid4()}")
    assert missing_resp.status_code == 404
    assert missing_resp.json()["error"]["code"] == "RESOURCE_NOT_FOUND"