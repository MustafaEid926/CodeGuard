import uuid

from pydantic import ValidationError
import pytest

from app.core.config import Settings
from app.db.session import create_db_engine, create_session_factory, session_scope
from app.models import (
    Base,
    Patch,
    Project,
    Report,
    Repository,
    Scan,
    TestResult,
    User,
    Vulnerability,
)
from app.schemas import (
    PatchDetailResponse,
    PatchReviewRequest,
    ReportDetailResponse,
    RepositoryDetailResponse,
    RepositoryGitImportRequest,
    ScanCreateRequest,
    ScanDetailResponse,
    VulnerabilityDetailResponse,
    VulnerabilityStatusUpdateRequest,
)


# ---------------------------------------------------------
# Request Validation & SSRF / Injection Guard Tests
# ---------------------------------------------------------


def test_repository_git_import_request_accepts_https_and_blocks_ssrf_or_unsafe_urls() -> None:
    proj_id = uuid.uuid4()
    valid = RepositoryGitImportRequest(
        project_id=proj_id,
        name="sample-repo",
        source_url="https://github.com/octocat/Hello-World.git",
        branch="main",
    )
    assert valid.source_url == "https://github.com/octocat/Hello-World.git"
    assert valid.branch == "main"

    bad_urls = [
        "http://github.com/octocat/Hello-World.git",          # plain HTTP blocked
        "file:///etc/passwd",                                  # local file protocol blocked
        "ssh://git@github.com/octocat/Hello-World.git",        # SSH blocked
        "https://localhost/repo.git",                          # localhost SSRF blocked
        "https://127.0.0.1/repo.git",                          # loopback SSRF blocked
        "https://169.254.169.254/latest/meta-data/",           # cloud metadata SSRF blocked
        "https://10.0.0.5/internal/repo.git",                  # RFC1918 private IP blocked
        "https://token:secret@github.com/octocat/repo.git",    # embedded credentials blocked
    ]
    for url in bad_urls:
        with pytest.raises(ValidationError):
            RepositoryGitImportRequest(project_id=proj_id, source_url=url)

    with pytest.raises(ValidationError):
        RepositoryGitImportRequest(
            project_id=proj_id,
            source_url="https://github.com/octocat/Hello-World.git",
            branch="--upload-pack=evil",
        )


def test_scan_create_request_validates_rulesets_and_retry_bounds() -> None:
    repo_id = uuid.uuid4()
    req = ScanCreateRequest(
        repository_id=repo_id,
        rulesets=["p/security-audit", "p/owasp-top-ten", "p/security-audit"],
        max_retries=2,
    )
    assert req.rulesets == ["p/security-audit", "p/owasp-top-ten"]

    with pytest.raises(ValidationError):
        ScanCreateRequest(repository_id=repo_id, rulesets=["--config=evil"])

    with pytest.raises(ValidationError):
        ScanCreateRequest(repository_id=repo_id, max_retries=5)


def test_patch_review_and_vulnerability_status_requests() -> None:
    review = PatchReviewRequest(
        decision="approved",
        reviewed_by="  security.lead@codeguard.local  ",
        review_notes="  Verified parameterized SQL diff.  ",
    )
    assert review.decision == "approved"
    assert review.reviewed_by == "security.lead@codeguard.local"
    assert review.review_notes == "Verified parameterized SQL diff."

    with pytest.raises(ValidationError):
        PatchReviewRequest(decision="auto_merge", reviewed_by="admin")  # type: ignore[arg-type]

    status_req = VulnerabilityStatusUpdateRequest(status="false_positive")
    assert status_req.status == "false_positive"


# ---------------------------------------------------------
# ORM -> Pydantic Response Serialization Tests
# ---------------------------------------------------------


def test_orm_models_serialize_cleanly_into_response_schemas() -> None:
    engine = create_db_engine(
        "sqlite:///:memory:",
        settings=Settings(app_env="testing"),
    )
    try:
        Base.metadata.create_all(bind=engine)
        factory = create_session_factory(engine)

        with session_scope(factory) as db:
            user = User(
                email="dev@codeguard.local",
                full_name="Dev User",
                hashed_password="hashed_password_123",
            )
            project = Project(owner=user, name="Demo Project")
            repo = Repository(
                project=project,
                name="demo-api",
                source_type="zip_upload",
                storage_path="./data/repositories/demo-api",
                primary_language="python",
                total_files=10,
                has_tests=True,
                test_frameworks=["pytest"],
                metadata_summary={"languages": {"python": 10}},
            )
            scan = Scan(
                repository=repo,
                status="completed",
                validation_status="Verified",
                rulesets=["p/security-audit"],
                retry_count=0,
                max_retries=2,
                attempts_made=1,
            )
            vuln = Vulnerability(
                scan=scan,
                vulnerability_key="vuln-111122223333",
                priority_rank=1,
                analysis_source="llm",
                rule_id="python.security.sqli",
                title="SQL Injection",
                cwe_id="CWE-89",
                owasp_categories=["A03:2021 - Injection"],
                scanner_severity="HIGH",
                scanner_confidence="HIGH",
                file_path="app/users.py",
                start_line=20,
                end_line=22,
                code_snippet='cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
                assessed_severity="CRITICAL",
                assessed_confidence="HIGH",
                is_likely_false_positive=False,
                technical_explanation="Untrusted input interpolated into SQL query.",
                potential_impact="Full database read/write compromise.",
                affected_code_paths=["app/users.py:fetch_user"],
                recommended_remediation="Use parameterized query placeholders.",
                status="verified",
            )
            patch = Patch(
                scan=scan,
                vulnerability=vuln,
                file_path="app/users.py",
                unified_diff="--- a/app/users.py\n+++ b/app/users.py\n@@ -20,1 +20,1 @@\n-bad\n+good\n",
                explanation="Use bind parameter.",
                expected_security_improvement="Blocks SQL injection.",
                attempt_number=1,
                generation_status="applied",
                validation_status="Verified",
                hunks_applied=1,
                lines_added=1,
                lines_removed=1,
                source_references=[{"document_id": "owasp-sqli-py"}],
            )
            test_res = TestResult(
                scan=scan,
                patch=patch,
                suite_kind="security",
                runner="pytest",
                status="passed",
                exit_code=0,
                duration_seconds=0.18,
                passed_count=3,
            )
            report = Report(
                scan=scan,
                validation_status="Verified",
                human_review_required=True,
                original_repository_modified=False,
                retry_count=0,
                max_retries=2,
                attempts_made=1,
                findings_summary={"actionable_count": 1},
                verification_scope_note="Scoped to executed Semgrep rules and sandbox suites.",
            )
            db.add_all([user, project, repo, scan, vuln, patch, test_res, report])
            db.flush()

            repo_dto = RepositoryDetailResponse.model_validate(repo)
            assert repo_dto.name == "demo-api"
            assert not hasattr(repo_dto, "storage_path")

            scan_dto = ScanDetailResponse.model_validate(scan)
            assert scan_dto.validation_status == "Verified"

            vuln_dto = VulnerabilityDetailResponse.model_validate(vuln)
            assert vuln_dto.scanner_severity == "HIGH"
            assert vuln_dto.assessed_severity == "CRITICAL"

            patch_dto = PatchDetailResponse.model_validate(patch)
            assert patch_dto.review_status == "pending_review"

            report_dto = ReportDetailResponse.model_validate(report)
            report_dto.test_results = [
                ReportDetailResponse.model_fields["test_results"].annotation.__args__[0].model_validate(test_res)
            ]
            assert report_dto.human_review_required is True
            assert report_dto.original_repository_modified is False
            assert len(report_dto.test_results) == 1
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()