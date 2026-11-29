import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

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


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:  # type: ignore[no-untyped-def]
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture
def db_session_factory():
    engine = create_db_engine(
        "sqlite:///:memory:",
        settings=Settings(app_env="testing"),
    )
    Base.metadata.create_all(bind=engine)
    factory = create_session_factory(engine)
    yield factory
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_all_eight_models_registered_on_base_metadata() -> None:
    expected_tables = {
        "users",
        "projects",
        "repositories",
        "scans",
        "vulnerabilities",
        "patches",
        "test_results",
        "reports",
    }
    assert expected_tables.issubset(set(Base.metadata.tables.keys()))


def test_full_domain_graph_persistence_relationships_and_cascade_delete(
    db_session_factory,
) -> None:
    with session_scope(db_session_factory) as db:
        user = User(
            email="security.engineer@codeguard.local",
            full_name="Mohamed Eid",
            hashed_password="hashed_secret_value",
        )
        project = Project(
            owner=user,
            name="Core Payments API",
            description="Production backend service",
        )
        repo = Repository(
            project=project,
            name="payments-backend",
            source_type="zip_upload",
            storage_path="./data/repositories/payments-backend",
            primary_language="python",
            total_files=24,
            has_tests=True,
            test_frameworks=["pytest"],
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
            vulnerability_key="vuln-a1b2c3d4e5f6",
            priority_rank=1,
            analysis_source="llm",
            rule_id="python.security.formatted-sql",
            title="Formatted SQL Query",
            cwe_id="CWE-89",
            owasp_categories=["A03:2021 - Injection"],
            scanner_severity="HIGH",
            scanner_confidence="HIGH",
            file_path="app/db.py",
            start_line=12,
            end_line=14,
            code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
            assessed_severity="CRITICAL",
            assessed_confidence="HIGH",
            is_likely_false_positive=False,
            technical_explanation="Direct f-string SQL interpolation.",
            potential_impact="Arbitrary database compromise.",
            affected_code_paths=["app/db.py:get_user"],
            recommended_remediation="Use parameterized query placeholders.",
            status="verified",
        )
        patch = Patch(
            scan=scan,
            vulnerability=vuln,
            file_path="app/db.py",
            unified_diff="--- a/app/db.py\n+++ b/app/db.py\n@@ -12,1 +12,1 @@\n-bad\n+good\n",
            explanation="Replaced f-string SQL with parameterized query.",
            expected_security_improvement="Prevents CWE-89 SQL injection.",
            attempt_number=1,
            generation_status="applied",
            validation_status="Verified",
            hunks_applied=1,
            lines_added=1,
            lines_removed=1,
            source_references=[{"document_id": "owasp-sqli-py"}],
        )
        baseline_test = TestResult(
            scan=scan,
            patch=None,
            suite_kind="baseline",
            runner="pytest",
            status="passed",
            exit_code=0,
            duration_seconds=0.45,
            passed_count=12,
        )
        security_test = TestResult(
            scan=scan,
            patch=patch,
            suite_kind="security",
            runner="pytest",
            status="passed",
            exit_code=0,
            duration_seconds=0.31,
            passed_count=4,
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
            verification_scope_note="Scoped to executed rules and sandboxed test suites.",
        )

        db.add_all(
            [
                user,
                project,
                repo,
                scan,
                vuln,
                patch,
                baseline_test,
                security_test,
                report,
            ]
        )

    # Verify bidirectional ORM navigation and defaults
    with session_scope(db_session_factory) as db:
        loaded_scan = db.query(Scan).one()
        assert loaded_scan.repository.name == "payments-backend"
        assert loaded_scan.repository.project.owner.email == "security.engineer@codeguard.local"
        assert len(loaded_scan.vulnerabilities) == 1
        assert loaded_scan.vulnerabilities[0].scanner_severity == "HIGH"
        assert loaded_scan.vulnerabilities[0].assessed_severity == "CRITICAL"
        assert len(loaded_scan.patches) == 1
        assert loaded_scan.patches[0].review_status == "pending_review"
        assert len(loaded_scan.test_results) == 2
        assert loaded_scan.report is not None
        assert loaded_scan.report.human_review_required is True
        assert loaded_scan.report.original_repository_modified is False

        # Deleting the user must cascade cleanly across the entire graph
        db.delete(loaded_scan.repository.project.owner)

    with session_scope(db_session_factory) as db:
        assert db.query(User).count() == 0
        assert db.query(Project).count() == 0
        assert db.query(Repository).count() == 0
        assert db.query(Scan).count() == 0
        assert db.query(Vulnerability).count() == 0
        assert db.query(Patch).count() == 0
        assert db.query(TestResult).count() == 0
        assert db.query(Report).count() == 0


def test_unique_constraints_enforced(db_session_factory) -> None:
    with session_scope(db_session_factory) as db:
        db.add(
            User(
                email="dup@codeguard.local",
                full_name="User One",
                hashed_password="pw1",
            )
        )

    with pytest.raises(IntegrityError):
        with session_scope(db_session_factory) as db:
            db.add(
                User(
                    email="dup@codeguard.local",
                    full_name="User Two",
                    hashed_password="pw2",
                )
            )