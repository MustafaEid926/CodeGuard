from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.agents.repair_agent import RepairAgent
from app.agents.research_agent import ResearchAgent
from app.agents.security_agent import SecurityAgent
from app.agents.testing_agent import TestingAgent
from app.core.config import Settings, get_settings
from app.core.langgraph.nodes import NodeOperations
from app.core.langgraph.state import CodeGuardState
from app.core.langgraph.workflow import create_workflow, run_workflow
from app.tools.patch_tool import PatchTool
from app.tools.rag_tool import RAGTool
from app.tools.repository_tool import (
    PathTraversalError,
    RepositoryTool,
    RepositoryToolError,
)
from app.tools.scanner_tool import ScannerTool, ScannerToolError
from app.tools.testing_tool import TestingTool


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_MAX_RETRIES: Final[int] = 2
MAX_ALLOWED_RETRIES: Final[int] = 5


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class OrchestratorError(Exception):
    """Base exception for Orchestrator workflow coordination errors."""


class OrchestratorConfigurationError(OrchestratorError):
    """Raised when Orchestrator is initialized with invalid configuration."""


class OrchestratorValidationError(OrchestratorError):
    """Raised when a workflow execution request fails input validation."""


class OrchestratorExecutionError(OrchestratorError):
    """Raised when a fatal error prevents workflow completion."""


# ---------------------------------------------------------
# Structured Request, Report & Result Schemas
# ---------------------------------------------------------


class OrchestrationRequest(BaseModel):
    """Validated input request to run the CodeGuard remediation workflow."""

    model_config = ConfigDict(frozen=True)

    scan_id: str = Field(min_length=1)
    repository_id: str = Field(min_length=1)
    repository_path: str = Field(min_length=1)
    max_retries: int = Field(default=DEFAULT_MAX_RETRIES, ge=0, le=MAX_ALLOWED_RETRIES)
    rulesets: list[str] | None = None

    @field_validator("scan_id", "repository_id", "repository_path", mode="before")
    @classmethod
    def strip_required_fields(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class SecurityReport(BaseModel):
    """
    Final structured security report generated at the end of a CodeGuard
    workflow run (Blueprint Sections 9.1, 9.4, 34).
    """

    model_config = ConfigDict(frozen=True)

    scan_id: str
    repository_id: str
    generated_at: str
    validation_status: str
    human_review_required: bool = True
    original_repository_modified: bool = False

    repository_summary: dict[str, Any] = Field(default_factory=dict)
    findings_summary: dict[str, Any] = Field(default_factory=dict)
    selected_vulnerability: dict[str, Any] = Field(default_factory=dict)
    proposed_patch: dict[str, Any] = Field(default_factory=dict)
    retrieved_sources: list[dict[str, Any]] = Field(default_factory=list)
    test_evidence: dict[str, Any] = Field(default_factory=dict)

    retry_count: int = Field(default=0, ge=0)
    max_retries: int = Field(default=DEFAULT_MAX_RETRIES, ge=0)
    attempts_made: int = Field(default=0, ge=0)

    execution_errors: list[dict[str, Any]] = Field(default_factory=list)
    remaining_risks: list[str] = Field(default_factory=list)
    verification_scope_note: str


class OrchestrationResult(BaseModel):
    """Top-level result returned after executing the compiled LangGraph workflow."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    repository_id: str
    validation_status: str
    retry_count: int = Field(ge=0)
    max_retries: int = Field(ge=0)
    attempts_made: int = Field(ge=0)
    final_report: SecurityReport
    final_state: dict[str, Any]
    execution_errors: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------


class Orchestrator:
    """
    Central CodeGuard Workflow Orchestrator (Blueprint Section 8.1).

    Responsibilities:
    - Coordinate RepositoryTool, ScannerTool, and all four specialized agents
      (SecurityAgent, ResearchAgent, RepairAgent, TestingAgent).
    - Bind deterministic node operations to LangGraph's NodeOperations contract.
    - Enforce explicit workflow state, bounded retries, and workspace cleanup.
    - Assemble the final evidence-based SecurityReport without ever modifying
      the original repository or bypassing human-in-the-loop review.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        repository_tool: RepositoryTool | None = None,
        scanner_tool: ScannerTool | None = None,
        rag_tool: RAGTool | None = None,
        patch_tool: PatchTool | None = None,
        testing_tool: TestingTool | None = None,
        security_agent: SecurityAgent | None = None,
        research_agent: ResearchAgent | None = None,
        repair_agent: RepairAgent | None = None,
        testing_agent: TestingAgent | None = None,
        default_rulesets: Sequence[str] | None = None,
        default_max_retries: int = DEFAULT_MAX_RETRIES,
        cleanup_workspace_on_finish: bool = True,
    ) -> None:
        if not (0 <= default_max_retries <= MAX_ALLOWED_RETRIES):
            raise OrchestratorConfigurationError(
                f"default_max_retries must be between 0 and {MAX_ALLOWED_RETRIES}."
            )

        self._settings = settings or get_settings()
        self._repo_tool = repository_tool or RepositoryTool(settings=self._settings)
        self._scanner_tool = scanner_tool or ScannerTool(
            settings=self._settings,
            repository_tool=self._repo_tool,
        )
        self._rag_tool = rag_tool or RAGTool(settings=self._settings)
        self._patch_tool = patch_tool or PatchTool(
            settings=self._settings,
            repository_tool=self._repo_tool,
        )
        self._testing_tool = testing_tool or TestingTool(
            settings=self._settings,
            repository_tool=self._repo_tool,
        )

        self._security_agent = security_agent or SecurityAgent(
            repository_tool=self._repo_tool,
        )
        self._research_agent = research_agent or ResearchAgent(
            rag_tool=self._rag_tool,
        )
        self._repair_agent = repair_agent or RepairAgent(
            repository_tool=self._repo_tool,
            patch_tool=self._patch_tool,
            capture_failures_in_state=True,
        )
        self._testing_agent = testing_agent or TestingAgent(
            testing_tool=self._testing_tool,
            repository_tool=self._repo_tool,
            capture_sandbox_errors_in_state=True,
        )

        self._default_rulesets = (
            list(default_rulesets) if default_rulesets is not None else None
        )
        self._default_max_retries = default_max_retries
        self._cleanup_workspace_on_finish = cleanup_workspace_on_finish

    # ---------------------------------------------------------
    # Public Execution API
    # ---------------------------------------------------------

    def build_node_operations(
        self,
        *,
        rulesets: Sequence[str] | None = None,
        tracked_workspaces: list[str] | None = None,
    ) -> NodeOperations:
        """
        Bind concrete tools and specialized agents to LangGraph NodeOperations.
        """
        effective_rulesets = (
            list(rulesets) if rulesets is not None else self._default_rulesets
        )

        def _scan_node(state: CodeGuardState) -> dict[str, Any]:
            return self._run_security_scan_node(
                state,
                rulesets=effective_rulesets,
            )

        def _repair_node(state: CodeGuardState) -> dict[str, Any]:
            update = self._repair_agent.run_on_state(state)
            if tracked_workspaces is not None:
                ws = str(update.get("temporary_workspace") or "").strip()
                if ws:
                    tracked_workspaces.append(ws)
            return update

        return NodeOperations(
            receive_repository=self._receive_repository_node,
            inspect_repository=self._inspect_repository_node,
            run_baseline_tests=self._testing_agent.run_baseline_on_state,
            run_security_scan=_scan_node,
            analyze_security_findings=self._security_agent.run_on_state,
            retrieve_research_context=self._research_agent.run_on_state,
            execute_repair=_repair_node,
            run_validation_tests=self._testing_agent.run_validation_tests_on_state,
            evaluate_results=self._testing_agent.evaluate_on_state,
            analyze_failure=self._testing_agent.analyze_failure_on_state,
            generate_report=self._generate_report_node,
        )

    def create_compiled_workflow(
        self,
        *,
        rulesets: Sequence[str] | None = None,
    ) -> Any:
        """
        Build and compile the CodeGuard LangGraph workflow using current bindings.
        """
        operations = self.build_node_operations(rulesets=rulesets)
        return create_workflow(operations)

    def execute(
        self,
        request: OrchestrationRequest | Mapping[str, Any],
        *,
        config: Mapping[str, Any] | None = None,
    ) -> OrchestrationResult:
        """
        Validate inputs, execute the full LangGraph remediation workflow,
        clean up temporary workspaces (when configured), and return the
        structured OrchestrationResult.
        """
        parsed_request = self._coerce_request(request)
        tracked_workspaces: list[str] = []

        operations = self.build_node_operations(
            rulesets=parsed_request.rulesets,
            tracked_workspaces=tracked_workspaces,
        )

        initial_state: CodeGuardState = {
            "scan_id": parsed_request.scan_id,
            "repository_id": parsed_request.repository_id,
            "repository_path": parsed_request.repository_path,
            "retry_count": 0,
            "max_retries": parsed_request.max_retries,
            "execution_errors": [],
        }

        final_state: dict[str, Any] = {}
        try:
            final_state = run_workflow(
                initial_state=initial_state,
                operations=operations,
                config=config,
            )
        except OrchestratorError:
            raise
        except Exception as exc:
            raise OrchestratorExecutionError(
                f"CodeGuard workflow execution failed for scan "
                f"'{parsed_request.scan_id}': {exc}"
            ) from exc
        finally:
            if self._cleanup_workspace_on_finish:
                final_ws = str(final_state.get("temporary_workspace") or "").strip()
                if final_ws:
                    tracked_workspaces.append(final_ws)
                for ws_path in dict.fromkeys(tracked_workspaces):
                    self._safe_cleanup_workspace(ws_path)

        raw_report = final_state.get("final_report") or {}
        report = SecurityReport.model_validate(raw_report)

        return OrchestrationResult(
            scan_id=parsed_request.scan_id,
            repository_id=parsed_request.repository_id,
            validation_status=report.validation_status,
            retry_count=report.retry_count,
            max_retries=report.max_retries,
            attempts_made=report.attempts_made,
            final_report=report,
            final_state=dict(final_state),
            execution_errors=list(final_state.get("execution_errors") or []),
        )

    # ---------------------------------------------------------
    # Deterministic Operational Workflow Nodes
    # ---------------------------------------------------------

    def _receive_repository_node(self, state: CodeGuardState) -> dict[str, Any]:
        """Validate initial workflow inputs and normalize repository_path."""
        scan_id = str(state.get("scan_id") or "").strip()
        repository_id = str(state.get("repository_id") or "").strip()
        raw_repo_path = str(state.get("repository_path") or "").strip()

        if not scan_id:
            raise OrchestratorValidationError("Workflow state is missing 'scan_id'.")
        if not repository_id:
            raise OrchestratorValidationError(
                "Workflow state is missing 'repository_id'."
            )
        if not raw_repo_path:
            raise OrchestratorValidationError(
                "Workflow state is missing 'repository_path'."
            )

        try:
            resolved_root = self._repo_tool.resolve_safe_path(
                raw_repo_path,
                ".",
                allow_root=True,
            )
        except RepositoryToolError as exc:
            raise OrchestratorValidationError(
                f"Invalid repository_path '{raw_repo_path}': {exc}"
            ) from exc

        retry_count = int(state.get("retry_count") or 0)
        max_retries = int(
            state.get("max_retries")
            if state.get("max_retries") is not None
            else self._default_max_retries
        )
        if retry_count < 0 or max_retries < 0:
            raise OrchestratorValidationError(
                "retry_count and max_retries cannot be negative."
            )

        return {
            "scan_id": scan_id,
            "repository_id": repository_id,
            "repository_path": str(resolved_root),
            "retry_count": retry_count,
            "max_retries": max_retries,
            "execution_errors": list(state.get("execution_errors") or []),
        }

    def _inspect_repository_node(self, state: CodeGuardState) -> dict[str, Any]:
        """Inspect repository structure, languages, and test frameworks."""
        repo_path = state.get("repository_path", "")
        if not repo_path:
            raise OrchestratorValidationError(
                "Workflow state is missing 'repository_path' for inspection."
            )

        inspection = self._repo_tool.inspect_repository(repo_path)
        return {"repository_metadata": inspection.model_dump()}

    def _run_security_scan_node(
        self,
        state: CodeGuardState,
        *,
        rulesets: list[str] | None,
    ) -> dict[str, Any]:
        """Execute Semgrep static analysis and persist normalized findings."""
        repo_path = state.get("repository_path", "")
        if not repo_path:
            raise OrchestratorValidationError(
                "Workflow state is missing 'repository_path' for security scan."
            )

        try:
            scan_result = self._scanner_tool.scan_repository(
                repo_path,
                rulesets=rulesets,
            )
        except ScannerToolError as exc:
            raise OrchestratorExecutionError(
                f"Security scan failed for '{repo_path}': {exc}"
            ) from exc

        update: dict[str, Any] = {
            "scanner_findings": [f.model_dump() for f in scan_result.findings],
        }

        if scan_result.errors:
            existing_errors = list(state.get("execution_errors") or [])
            for err in scan_result.errors:
                existing_errors.append(
                    {
                        "stage": "security_scan",
                        "level": err.level,
                        "file_path": err.file_path,
                        "message": err.message,
                    }
                )
            update["execution_errors"] = existing_errors

        return update

    def _generate_report_node(self, state: CodeGuardState) -> dict[str, Any]:
        """
        Assemble the final evidence-based SecurityReport strictly from recorded
        workflow state.
        """
        scan_id = str(state.get("scan_id") or "")
        repository_id = str(state.get("repository_id") or "")
        validation_status = str(state.get("validation_status") or "Failed")
        retry_count = int(state.get("retry_count") or 0)
        max_retries = int(state.get("max_retries", self._default_max_retries))

        repo_meta = dict(state.get("repository_metadata") or {})
        scanner_findings = list(state.get("scanner_findings") or [])
        analyzed_vulns = list(state.get("analyzed_vulnerabilities") or [])
        selected_vuln = dict(state.get("selected_vulnerability") or {})
        generated_patch = dict(state.get("generated_patch") or {})
        retrieved_context = list(state.get("retrieved_context") or [])
        baseline_results = dict(state.get("baseline_results") or {})
        regression_results = dict(state.get("regression_test_results") or {})
        security_results = dict(state.get("security_test_results") or {})
        execution_errors = list(state.get("execution_errors") or [])

        attempts_made = self._compute_attempts_made(
            selected_vuln=selected_vuln,
            generated_patch=generated_patch,
            retry_count=retry_count,
        )

        actionable_count = sum(
            1
            for item in analyzed_vulns
            if isinstance(item, Mapping)
            and not item.get("ai_assessment", {}).get("is_likely_false_positive", False)
        )
        false_positive_count = len(analyzed_vulns) - actionable_count

        severity_breakdown: dict[str, int] = {
            level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        for item in analyzed_vulns:
            if not isinstance(item, Mapping):
                continue
            sev = str(
                item.get("ai_assessment", {}).get("assessed_severity")
                or item.get("scanner_evidence", {}).get("severity")
                or ""
            ).upper()
            if sev in severity_breakdown:
                severity_breakdown[sev] += 1

        retrieved_sources = self._deduplicate_sources(retrieved_context)
        remaining_risks = self._compile_remaining_risks(
            validation_status=validation_status,
            actionable_count=actionable_count,
            security_results=security_results,
            regression_results=regression_results,
            baseline_results=baseline_results,
            execution_errors=execution_errors,
        )

        report = SecurityReport(
            scan_id=scan_id,
            repository_id=repository_id,
            generated_at=datetime.now(timezone.utc).isoformat(),
            validation_status=validation_status,
            human_review_required=True,
            original_repository_modified=False,
            repository_summary={
                "primary_language": repo_meta.get("primary_language"),
                "total_files": repo_meta.get("total_files", 0),
                "has_tests": repo_meta.get("has_tests", False),
                "test_frameworks": repo_meta.get("test_frameworks", []),
            },
            findings_summary={
                "total_scanner_findings": len(scanner_findings),
                "total_analyzed": len(analyzed_vulns),
                "actionable_count": actionable_count,
                "likely_false_positive_count": false_positive_count,
                "severity_breakdown": severity_breakdown,
            },
            selected_vulnerability=selected_vuln,
            proposed_patch=generated_patch,
            retrieved_sources=retrieved_sources,
            test_evidence={
                "baseline": self._summarize_test_run(baseline_results),
                "regression": self._summarize_test_run(regression_results),
                "security": self._summarize_test_run(security_results),
            },
            retry_count=retry_count,
            max_retries=max_retries,
            attempts_made=attempts_made,
            execution_errors=execution_errors,
            remaining_risks=remaining_risks,
            verification_scope_note=(
                "Verification status is strictly scoped to the static rules and "
                "sandboxed test suites actually executed. A passing test suite "
                "does not prove the complete absence of vulnerabilities. Human "
                "review is required before applying any proposed patch."
            ),
        )

        return {"final_report": report.model_dump()}

    # ---------------------------------------------------------
    # Helpers
    # ---------------------------------------------------------

    def _coerce_request(
        self,
        request: OrchestrationRequest | Mapping[str, Any],
    ) -> OrchestrationRequest:
        if isinstance(request, OrchestrationRequest):
            return request
        try:
            payload = dict(request)
            payload.setdefault("max_retries", self._default_max_retries)
            return OrchestrationRequest.model_validate(payload)
        except Exception as exc:
            raise OrchestratorValidationError(
                f"Invalid orchestration request: {exc}"
            ) from exc

    @staticmethod
    def _compute_attempts_made(
        *,
        selected_vuln: Mapping[str, Any],
        generated_patch: Mapping[str, Any],
        retry_count: int,
    ) -> int:
        if not selected_vuln:
            return 0
        recorded = generated_patch.get("attempt_number")
        if isinstance(recorded, int) and recorded >= 1:
            return recorded
        return retry_count + 1

    @staticmethod
    def _summarize_test_run(result: Mapping[str, Any]) -> dict[str, Any]:
        if not result:
            return {"executed": False}
        return {
            "executed": True,
            "runner": result.get("runner"),
            "status": result.get("status"),
            "exit_code": result.get("exit_code"),
            "timed_out": result.get("timed_out", False),
            "passed_count": result.get("passed_count", 0),
            "failed_count": result.get("failed_count", 0),
            "error_count": result.get("error_count", 0),
            "skipped_count": result.get("skipped_count", 0),
            "failed_tests": list(result.get("failed_tests") or []),
            "duration_seconds": result.get("duration_seconds", 0.0),
        }

    @staticmethod
    def _deduplicate_sources(
        retrieved_context: list[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        sources: list[dict[str, Any]] = []
        seen: set[str] = set()
        for doc in retrieved_context:
            if not isinstance(doc, Mapping):
                continue
            doc_id = str(doc.get("document_id") or "").strip()
            if not doc_id or doc_id in seen:
                continue
            seen.add(doc_id)
            sources.append(
                {
                    "document_id": doc_id,
                    "source": doc.get("source"),
                    "title": doc.get("title"),
                    "category": doc.get("category"),
                    "cwe_id": doc.get("cwe_id"),
                    "reference_url": doc.get("reference_url"),
                }
            )
        return sources

    @staticmethod
    def _compile_remaining_risks(
        *,
        validation_status: str,
        actionable_count: int,
        security_results: Mapping[str, Any],
        regression_results: Mapping[str, Any],
        baseline_results: Mapping[str, Any],
        execution_errors: list[Mapping[str, Any]],
    ) -> list[str]:
        risks: list[str] = []

        if actionable_count > 1:
            risks.append(
                f"{actionable_count - 1} additional actionable finding(s) remain "
                "unpatched in this single-target workflow run."
            )
        if validation_status == "Partially Verified":
            risks.append(
                "Patch validation was incomplete or lacked dedicated passing "
                "security tests; manual security verification is required."
            )
        elif validation_status == "Failed":
            risks.append(
                "Automated patch validation failed after all permitted attempts; "
                "manual remediation is required."
            )
        if not security_results and actionable_count > 0:
            risks.append("No dedicated security test suite was executed.")
        if baseline_results.get("status") in {"failed", "error", "timeout", "no_tests"}:
            risks.append(
                f"Baseline test suite status was '{baseline_results.get('status')}', "
                "which limits regression detection confidence."
            )
        if regression_results.get("status") in {"failed", "error", "timeout"}:
            risks.append(
                f"Post-patch regression suite ended with status "
                f"'{regression_results.get('status')}'."
            )
        if execution_errors and validation_status != "Verified":
            risks.append(
                f"{len(execution_errors)} workflow diagnostic/error entry(ies) "
                "were recorded during execution."
            )

        return risks

    def _safe_cleanup_workspace(self, workspace_path: str) -> None:
        if not workspace_path:
            return
        try:
            self._repo_tool.cleanup_temporary_workspace(workspace_path)
        except (PathTraversalError, OSError):
            pass

