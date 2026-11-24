import json
from pathlib import Path
from typing import Any

import pytest

from app.agents.orchestrator import (
    OrchestrationRequest,
    Orchestrator,
    OrchestratorConfigurationError,
    OrchestratorExecutionError,
    OrchestratorValidationError,
)
from app.agents.repair_agent import LLMRepairOutput, RepairAgent
from app.agents.research_agent import ResearchAgent
from app.agents.security_agent import LLMSecurityAssessment, SecurityAgent
from app.agents.testing_agent import TestingAgent
from app.core.config import Settings
from app.tools.patch_tool import PatchTool
from app.tools.rag_tool import RAGTool
from app.tools.repository_tool import RepositoryTool
from app.tools.scanner_tool import NormalizedFinding, ScanExecutionResult, ScannerTool
from app.tools.testing_tool import (
    SandboxExecutionOutput,
    SandboxExecutionRequest,
    TestingTool,
)


# ---------------------------------------------------------
# Controlled Test Doubles
# ---------------------------------------------------------


class FakeStructuredRunnable:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    def invoke(self, messages: list[dict[str, str]]) -> Any:
        self.calls.append(messages)
        if len(self._responses) == 1:
            return self._responses[0]
        return self._responses.pop(0)


class FakeChatModel:
    def __init__(self, responses: list[Any]) -> None:
        self.runnable = FakeStructuredRunnable(responses)

    def with_structured_output(self, schema: Any) -> FakeStructuredRunnable:
        return self.runnable


class FakeScannerTool(ScannerTool):
    def __init__(
        self,
        findings: list[NormalizedFinding],
        *,
        settings: Settings,
        repo_tool: RepositoryTool,
    ) -> None:
        super().__init__(settings=settings, repository_tool=repo_tool)
        self._findings = findings

    def scan_repository(
        self,
        repo_root: Path | str,
        *,
        rulesets: list[str] | tuple[str, ...] | None = None,
        timeout_seconds: int | None = None,
    ) -> ScanExecutionResult:
        counts = {level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        for f in self._findings:
            counts[f.severity] += 1
        return ScanExecutionResult(
            repository_path=str(Path(repo_root).resolve()),
            rulesets=list(rulesets or ["p/security-audit"]),
            findings=self._findings,
            errors=[],
            scanned_files_count=2,
            duration_seconds=0.05,
            total_findings=len(self._findings),
            severity_counts=counts,
        )


class FakeRetriever:
    def __init__(self, records: list[dict[str, Any]]) -> None:
        self._records = records

    def search(
        self,
        *,
        query: str,
        collection_name: str,
        top_k: int,
        filters: dict[str, str],
    ) -> list[dict[str, Any]]:
        return [
            r
            for r in self._records
            if all(r.get(k) == v for k, v in filters.items())
        ]


class FakeSandboxRunner:
    def __init__(self, outputs: list[SandboxExecutionOutput]) -> None:
        self._outputs = list(outputs)
        self.requests: list[SandboxExecutionRequest] = []

    def run(self, request: SandboxExecutionRequest) -> SandboxExecutionOutput:
        self.requests.append(request)
        if not self._outputs:
            return SandboxExecutionOutput(
                exit_code=0,
                stdout="2 passed in 0.05s\n",
                duration_seconds=0.05,
            )
        return self._outputs.pop(0)


# ---------------------------------------------------------
# Shared Fixtures
# ---------------------------------------------------------


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "storage",
        docker_sandbox_enabled=True,
        sandbox_network_disabled=True,
    )


@pytest.fixture
def repo_tool(test_settings: Settings, tmp_path: Path) -> RepositoryTool:
    return RepositoryTool(
        settings=test_settings,
        temp_workspaces_root=tmp_path / "temp_workspaces",
    )


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "target_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "tests" / "security").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(
        "def get_user(cursor, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "    cursor.execute(query)\n"
        "    return cursor.fetchone()\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_db.py").write_text(
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "tests" / "security" / "test_sqli.py").write_text(
        "def test_sqli():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    return repo


@pytest.fixture
def sqli_finding() -> NormalizedFinding:
    return NormalizedFinding(
        rule_id="python.security.formatted-sql",
        title="Formatted SQL Query",
        cwe_id="CWE-89",
        severity="HIGH",
        confidence="HIGH",
        file_path="app/db.py",
        start_line=2,
        end_line=3,
        code_snippet='    query = f"SELECT * FROM users WHERE id = {user_id}"',
        description="Formatted SQL query allows SQL injection.",
        owasp_categories=["A03:2021 - Injection"],
    )


@pytest.fixture
def rag_records() -> list[dict[str, Any]]:
    return [
        {
            "document_id": "owasp-sqli-py",
            "chunk_id": "c1",
            "source": "OWASP Cheat Sheet Series",
            "title": "SQL Injection Prevention",
            "category": "OWASP",
            "cwe_id": "CWE-89",
            "language": "python",
            "version": "2024.1",
            "score": 0.94,
            "content": "Use parameterized DB-API queries.",
        }
    ]


def _valid_patch_output() -> LLMRepairOutput:
    return LLMRepairOutput(
        unified_diff=(
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,4 +1,3 @@\n"
            " def get_user(cursor, user_id):\n"
            '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
            "-    cursor.execute(query)\n"
            '+    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
            "     return cursor.fetchone()\n"
        ),
        explanation="Replaced formatted SQL with a parameterized query.",
        expected_security_improvement="Prevents SQL injection (CWE-89).",
    )


def _valid_security_assessment() -> LLMSecurityAssessment:
    return LLMSecurityAssessment(
        is_likely_false_positive=False,
        assessed_severity="HIGH",
        assessed_confidence="HIGH",
        technical_explanation="user_id is interpolated directly into SQL.",
        potential_impact="Arbitrary database compromise.",
        affected_code_paths=["app/db.py:get_user"],
        recommended_remediation="Use parameterized query.",
    )


def _build_orchestrator(
    *,
    test_settings: Settings,
    repo_tool: RepositoryTool,
    findings: list[NormalizedFinding],
    rag_records: list[dict[str, Any]],
    security_responses: list[Any],
    repair_responses: list[Any],
    sandbox_outputs: list[SandboxExecutionOutput],
    cleanup_workspace_on_finish: bool = True,
) -> tuple[Orchestrator, FakeChatModel, FakeSandboxRunner]:
    scanner_tool = FakeScannerTool(
        findings,
        settings=test_settings,
        repo_tool=repo_tool,
    )
    rag_tool = RAGTool(
        retriever=FakeRetriever(rag_records),
        settings=test_settings,
    )
    patch_tool = PatchTool(settings=test_settings, repository_tool=repo_tool)
    sandbox = FakeSandboxRunner(sandbox_outputs)
    testing_tool = TestingTool(
        sandbox_runner=sandbox,
        settings=test_settings,
        repository_tool=repo_tool,
    )

    repair_model = FakeChatModel(repair_responses)

    orchestrator = Orchestrator(
        settings=test_settings,
        repository_tool=repo_tool,
        scanner_tool=scanner_tool,
        rag_tool=rag_tool,
        patch_tool=patch_tool,
        testing_tool=testing_tool,
        security_agent=SecurityAgent(
            chat_model=FakeChatModel(security_responses),
            repository_tool=repo_tool,
        ),
        research_agent=ResearchAgent(rag_tool=rag_tool),
        repair_agent=RepairAgent(
            chat_model=repair_model,
            repository_tool=repo_tool,
            patch_tool=patch_tool,
            capture_failures_in_state=True,
        ),
        testing_agent=TestingAgent(
            testing_tool=testing_tool,
            repository_tool=repo_tool,
            capture_sandbox_errors_in_state=True,
        ),
        cleanup_workspace_on_finish=cleanup_workspace_on_finish,
    )
    return orchestrator, repair_model, sandbox


# ---------------------------------------------------------
# End-to-End LangGraph Workflow Tests
# ---------------------------------------------------------


def test_full_workflow_verified_on_first_attempt_and_cleans_up(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
    sqli_finding: NormalizedFinding,
    rag_records: list[dict[str, Any]],
) -> None:
    original_code = (sample_repo / "app" / "db.py").read_text(encoding="utf-8")

    orchestrator, repair_model, sandbox = _build_orchestrator(
        test_settings=test_settings,
        repo_tool=repo_tool,
        findings=[sqli_finding],
        rag_records=rag_records,
        security_responses=[_valid_security_assessment()],
        repair_responses=[_valid_patch_output()],
        sandbox_outputs=[
            # Baseline, post-patch regression, post-patch security
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            SandboxExecutionOutput(exit_code=0, stdout="1 passed in 0.1s\n", duration_seconds=0.1),
        ],
    )

    result = orchestrator.execute(
        OrchestrationRequest(
            scan_id="scan-001",
            repository_id="repo-001",
            repository_path=str(sample_repo),
        )
    )

    assert result.validation_status == "Verified"
    assert result.retry_count == 0
    assert result.attempts_made == 1
    assert len(repair_model.runnable.calls) == 1
    assert len(sandbox.requests) == 3

    # Human-in-the-loop & original repository integrity guarantees.
    assert result.final_report.human_review_required is True
    assert result.final_report.original_repository_modified is False
    assert (sample_repo / "app" / "db.py").read_text(encoding="utf-8") == original_code

    # Report evidence completeness.
    assert result.final_report.findings_summary["actionable_count"] == 1
    assert result.final_report.proposed_patch["status"] == "applied"
    assert len(result.final_report.retrieved_sources) == 1
    assert result.final_report.test_evidence["security"]["status"] == "passed"

    # Temporary workspaces must be completely cleaned up after workflow finish.
    if repo_tool.temp_workspaces_root.exists():
        assert list(repo_tool.temp_workspaces_root.iterdir()) == []

    # Entire result must be JSON-serializable.
    serialized = json.dumps(result.model_dump())
    assert "scan-001" in serialized


def test_workflow_retries_after_regression_and_succeeds_on_second_attempt(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
    sqli_finding: NormalizedFinding,
    rag_records: list[dict[str, Any]],
) -> None:
    orchestrator, repair_model, _ = _build_orchestrator(
        test_settings=test_settings,
        repo_tool=repo_tool,
        findings=[sqli_finding],
        rag_records=rag_records,
        security_responses=[_valid_security_assessment()],
        repair_responses=[_valid_patch_output(), _valid_patch_output()],
        sandbox_outputs=[
            # Baseline
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            # Attempt 1: regression fails, security passes
            SandboxExecutionOutput(
                exit_code=1,
                stdout="FAILED tests/test_db.py::test_ok\n2 passed, 1 failed in 0.1s\n",
                duration_seconds=0.1,
            ),
            SandboxExecutionOutput(exit_code=0, stdout="1 passed in 0.1s\n", duration_seconds=0.1),
            # Attempt 2: both pass
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            SandboxExecutionOutput(exit_code=0, stdout="1 passed in 0.1s\n", duration_seconds=0.1),
        ],
    )

    result = orchestrator.execute(
        {
            "scan_id": "scan-retry-ok",
            "repository_id": "repo-001",
            "repository_path": str(sample_repo),
            "max_retries": 2,
        }
    )

    assert result.validation_status == "Verified"
    assert result.retry_count == 1
    assert result.attempts_made == 2
    assert len(repair_model.runnable.calls) == 2

    # Second repair prompt must contain structured feedback from attempt 1.
    second_prompt = repair_model.runnable.calls[1][1]["content"]
    assert "Repair Attempt: 2" in second_prompt
    assert "tests/test_db.py::test_ok" in second_prompt


def test_workflow_enforces_max_retries_bound_without_infinite_loop(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
    sqli_finding: NormalizedFinding,
    rag_records: list[dict[str, Any]],
) -> None:
    # Every post-patch security check fails -> 1 initial + 2 retries = 3 repair attempts.
    orchestrator, repair_model, _ = _build_orchestrator(
        test_settings=test_settings,
        repo_tool=repo_tool,
        findings=[sqli_finding],
        rag_records=rag_records,
        security_responses=[_valid_security_assessment()],
        repair_responses=[
            _valid_patch_output(),
            _valid_patch_output(),
            _valid_patch_output(),
        ],
        sandbox_outputs=[
            # Baseline
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            # Attempt 1: regression ok, security fails
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            SandboxExecutionOutput(exit_code=1, stdout="FAILED tests/security/test_sqli.py::test_sqli\n1 failed\n", duration_seconds=0.1),
            # Attempt 2 (retry 1): regression ok, security fails
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            SandboxExecutionOutput(exit_code=1, stdout="FAILED tests/security/test_sqli.py::test_sqli\n1 failed\n", duration_seconds=0.1),
            # Attempt 3 (retry 2): regression ok, security fails
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
            SandboxExecutionOutput(exit_code=1, stdout="FAILED tests/security/test_sqli.py::test_sqli\n1 failed\n", duration_seconds=0.1),
        ],
    )

    result = orchestrator.execute(
        OrchestrationRequest(
            scan_id="scan-max-retry",
            repository_id="repo-001",
            repository_path=str(sample_repo),
            max_retries=2,
        )
    )

    assert result.validation_status == "Failed"
    assert result.retry_count == 2
    assert result.attempts_made == 3
    assert len(repair_model.runnable.calls) == 3
    assert any(
        "failed after all permitted attempts" in risk
        for risk in result.final_report.remaining_risks
    )


def test_workflow_with_zero_findings_finishes_cleanly_without_llm_or_retries(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    orchestrator, repair_model, sandbox = _build_orchestrator(
        test_settings=test_settings,
        repo_tool=repo_tool,
        findings=[],
        rag_records=[],
        security_responses=[],
        repair_responses=[],
        sandbox_outputs=[
            SandboxExecutionOutput(exit_code=0, stdout="3 passed in 0.1s\n", duration_seconds=0.1),
        ],
    )

    result = orchestrator.execute(
        OrchestrationRequest(
            scan_id="scan-clean",
            repository_id="repo-clean",
            repository_path=str(sample_repo),
        )
    )

    assert result.validation_status == "No Action Required"
    assert result.attempts_made == 0
    assert len(repair_model.runnable.calls) == 0
    assert len(sandbox.requests) == 1  # Baseline tests only
    assert result.final_report.findings_summary["total_scanner_findings"] == 0


# ---------------------------------------------------------
# Validation & Configuration Error Tests
# ---------------------------------------------------------


def test_execute_missing_repository_path_raises_validation_error(
    test_settings: Settings,
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    orchestrator, _, _ = _build_orchestrator(
        test_settings=test_settings,
        repo_tool=repo_tool,
        findings=[],
        rag_records=[],
        security_responses=[],
        repair_responses=[],
        sandbox_outputs=[],
    )

    with pytest.raises(OrchestratorValidationError, match="Invalid repository_path"):
        orchestrator.execute(
            OrchestrationRequest(
                scan_id="scan-missing",
                repository_id="repo-missing",
                repository_path=str(tmp_path / "does_not_exist"),
            )
        )


def test_invalid_orchestrator_configuration_raises() -> None:
    with pytest.raises(OrchestratorConfigurationError):
        Orchestrator(default_max_retries=-1)

    with pytest.raises(OrchestratorConfigurationError):
        Orchestrator(default_max_retries=99)