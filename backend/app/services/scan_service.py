from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from enum import Enum
import importlib
import inspect
from pathlib import Path
import types
import typing
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db.session import get_session_factory, session_scope
from app.models.patch import Patch
from app.models.report import Report
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.test_result import TestResult
from app.models.vulnerability import Vulnerability
from app.schemas.scan_schema import ScanCreateRequest


# ---------------------------------------------------------
# Service Exceptions
# ---------------------------------------------------------


class ScanServiceError(Exception):
    """Base exception for ScanService domain operations."""


class ScanNotFoundError(ScanServiceError):
    """Raised when a requested scan or target repository does not exist."""


class ScanConflictError(ScanServiceError):
    """Raised when an invalid scan state transition or duplicate run is attempted."""


# ---------------------------------------------------------
# JSON Normalization Helper
# ---------------------------------------------------------


def _to_json_safe(value: Any) -> Any:
    """Recursively convert Pydantic models, Paths, UUIDs, datetimes, and Enums to JSON-safe values."""
    if hasattr(value, "model_dump"):
        try:
            return _to_json_safe(value.model_dump(mode="json"))
        except TypeError:
            return _to_json_safe(value.model_dump())
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): _to_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_to_json_safe(item) for item in value]
    return value


# ---------------------------------------------------------
# Scan Service
# ---------------------------------------------------------


class ScanService:
    """
    Manages the lifecycle of CodeGuard security scans and persists all
    multi-agent workflow outputs (findings, patches, sandbox test evidence,
    and final security reports) in PostgreSQL.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        session_factory: sessionmaker[Session] | None = None,
        workflow_runner: Callable[..., Any] | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._session_factory = session_factory or get_session_factory()
        self._workflow_runner = workflow_runner

    # ---------------------------------------------------------
    # Scan Creation & Query Operations
    # ---------------------------------------------------------

    def create_scan(
        self,
        db: Session,
        *,
        request: ScanCreateRequest,
        allow_concurrent: bool = False,
    ) -> Scan:
        repository = db.get(Repository, request.repository_id)
        if repository is None:
            raise ScanNotFoundError(
                f"Repository '{request.repository_id}' was not found."
            )

        if not allow_concurrent:
            active_scan = db.execute(
                select(Scan.id).where(
                    Scan.repository_id == repository.id,
                    Scan.status.in_(["pending", "running"]),
                )
            ).scalar_one_or_none()
            if active_scan is not None:
                raise ScanConflictError(
                    f"Repository '{repository.id}' already has an active scan "
                    f"('{active_scan}') in progress."
                )

        scan = Scan(
            repository_id=repository.id,
            status="pending",
            rulesets=list(request.rulesets),
            retry_count=0,
            max_retries=request.max_retries,
            attempts_made=0,
            execution_errors=[],
        )
        db.add(scan)
        db.flush()
        db.refresh(scan)
        return scan

    def get_scan(self, db: Session, scan_id: uuid.UUID) -> Scan:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise ScanNotFoundError(f"Scan '{scan_id}' was not found.")
        return scan

    def list_scans(
        self,
        db: Session,
        *,
        repository_id: uuid.UUID | None = None,
        status: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Scan], int]:
        base_stmt = select(Scan)
        count_stmt = select(func.count()).select_from(Scan)

        if repository_id is not None:
            base_stmt = base_stmt.where(Scan.repository_id == repository_id)
            count_stmt = count_stmt.where(Scan.repository_id == repository_id)

        if status is not None:
            base_stmt = base_stmt.where(Scan.status == status)
            count_stmt = count_stmt.where(Scan.status == status)

        total = int(db.execute(count_stmt).scalar_one() or 0)
        items = list(
            db.execute(
                base_stmt.order_by(Scan.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return items, total

    def cancel_scan(self, db: Session, scan_id: uuid.UUID) -> Scan:
        scan = self.get_scan(db, scan_id)
        if scan.status in {"completed", "failed", "cancelled"}:
            raise ScanConflictError(
                f"Cannot cancel scan '{scan_id}' in terminal status '{scan.status}'."
            )

        scan.status = "cancelled"
        scan.completed_at = datetime.now(timezone.utc)
        db.flush()
        db.refresh(scan)
        return scan

    # ---------------------------------------------------------
    # Background Workflow Execution & Atomic Persistence
    # ---------------------------------------------------------

    def _mark_scan_failed(self, scan_id: uuid.UUID, error_message: str) -> None:
        with session_scope(self._session_factory) as db:
            scan = db.get(Scan, scan_id)
            if scan is not None and scan.status != "cancelled":
                scan.status = "failed"
                scan.error_message = error_message
                scan.completed_at = datetime.now(timezone.utc)

    def execute_scan_background(self, scan_id: uuid.UUID) -> None:
        """
        Entry point designed for FastAPI BackgroundTasks.
        Executes the multi-agent pipeline outside an open DB transaction, then
        persists all findings, patches, test evidence, and the final report.
        """
        with session_scope(self._session_factory) as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status == "cancelled":
                return

            repository = db.get(Repository, scan.repository_id)
            if repository is None:
                scan.status = "failed"
                scan.error_message = "Target repository no longer exists."
                scan.completed_at = datetime.now(timezone.utc)
                return

            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            repo_storage_path = Path(repository.storage_path)
            repository_id = repository.id
            rulesets = list(scan.rulesets or ["p/security-audit"])
            max_retries = int(scan.max_retries)

        try:
            raw_result = self._invoke_workflow(
                repository_path=repo_storage_path,
                rulesets=rulesets,
                max_retries=max_retries,
                scan_id=scan_id,
                repository_id=repository_id,
            )
        except Exception as exc:
            self._mark_scan_failed(scan_id, str(exc))
        else:
            try:
                with session_scope(self._session_factory) as db:
                    scan = db.get(Scan, scan_id)
                    if scan is None or scan.status == "cancelled":
                        return
                    self._persist_workflow_result(db, scan=scan, raw_result=raw_result)
            except Exception as exc:
                self._mark_scan_failed(scan_id, f"Failed to persist scan results: {exc}")
                raise

    def _invoke_workflow(
        self,
        *,
        repository_path: Path,
        rulesets: list[str],
        max_retries: int,
        scan_id: uuid.UUID | None = None,
        repository_id: uuid.UUID | None = None,
    ) -> dict[str, Any]:
        runner = self._workflow_runner or self._build_default_workflow_runner()

        try:
            sig = inspect.signature(runner)
            params = [
                p
                for p in sig.parameters.values()
                if p.kind
                not in (
                    inspect.Parameter.VAR_POSITIONAL,
                    inspect.Parameter.VAR_KEYWORD,
                )
            ]
            accepts_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD
                for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            sig = None
            params = []
            accepts_var_kw = True

        # Case A: Single request-object parameter (e.g., Orchestrator.execute(request))
        if (
            sig is not None
            and len(params) >= 1
            and params[0].name
            in {"request", "scan_request", "workflow_request", "execution_request"}
            and "repository_path" not in sig.parameters
        ):
            req_obj = self._build_request_object(
                runner,
                params[0],
                repository_path=repository_path,
                rulesets=rulesets,
                max_retries=max_retries,
                scan_id=scan_id,
                repository_id=repository_id,
            )
            outcome = runner(req_obj)
        else:
            # Case B: Keyword-argument callable (e.g., run(repository_path=..., rulesets=..., max_retries=...))
            call_kwargs: dict[str, Any] = {
                "repository_path": repository_path,
                "rulesets": rulesets,
                "max_retries": max_retries,
            }
            if sig is not None and not accepts_var_kw:
                call_kwargs = {
                    k: v for k, v in call_kwargs.items() if k in sig.parameters
                }
            outcome = runner(**call_kwargs)

        normalized = _to_json_safe(outcome)
        if isinstance(normalized, dict):
            return normalized
        raise RuntimeError(
            f"Unsupported workflow output type: {type(outcome).__name__}"
        )

    @staticmethod
    def _build_request_object(
        runner: Callable[..., Any],
        request_param: inspect.Parameter,
        *,
        repository_path: Path,
        rulesets: list[str],
        max_retries: int,
        scan_id: uuid.UUID | None = None,
        repository_id: uuid.UUID | None = None,
    ) -> Any:
        req_cls: Any = None
        try:
            target = runner.__func__ if inspect.ismethod(runner) else runner
            hints = typing.get_type_hints(target)
            req_cls = hints.get(request_param.name)
        except Exception:
            if inspect.isclass(request_param.annotation):
                req_cls = request_param.annotation

        if req_cls is not None:
            origin = typing.get_origin(req_cls)
            if origin is typing.Union or isinstance(req_cls, types.UnionType):
                non_none = [
                    arg for arg in typing.get_args(req_cls) if arg is not type(None)
                ]
                if non_none:
                    req_cls = non_none[0]

        candidate_values: dict[str, Any] = {
            "repository_path": str(repository_path),
            "repo_path": str(repository_path),
            "target_path": str(repository_path),
            "workspace_path": str(repository_path),
            "rulesets": list(rulesets),
            "semgrep_rulesets": list(rulesets),
            "scan_rulesets": list(rulesets),
            "max_retries": max_retries,
            "max_repair_retries": max_retries,
            "retry_limit": max_retries,
        }
        if scan_id is not None:
            candidate_values["scan_id"] = str(scan_id)
            candidate_values["run_id"] = str(scan_id)
            candidate_values["workflow_id"] = str(scan_id)
        if repository_id is not None:
            candidate_values["repository_id"] = str(repository_id)

        if inspect.isclass(req_cls) and hasattr(req_cls, "model_fields"):
            payload: dict[str, Any] = {}
            for field_name, field_info in req_cls.model_fields.items():
                if field_name in candidate_values:
                    val = candidate_values[field_name]
                    if (
                        field_name
                        in {
                            "repository_path",
                            "repo_path",
                            "target_path",
                            "workspace_path",
                        }
                        and field_info.annotation is Path
                    ):
                        val = repository_path
                    payload[field_name] = val
            return req_cls.model_validate(payload)

        if inspect.isclass(req_cls):
            init_sig = inspect.signature(req_cls.__init__)
            init_kwargs = {
                k: v for k, v in candidate_values.items() if k in init_sig.parameters
            }
            return req_cls(**init_kwargs)

        return {
            "repository_path": str(repository_path),
            "rulesets": list(rulesets),
            "max_retries": max_retries,
        }

    def _build_runtime_components(self) -> dict[str, Any]:
        """
        Assemble live runtime tools/agents (RepositoryTool, PatchTool,
        DockerSandboxRunner, TestingTool, TestingAgent, and optional Qdrant RAG)
        with a short isolated temp workspaces directory outside repository_storage_path.
        """
        import os
        import tempfile

        from app.agents.testing_agent import TestingAgent
        from app.sandbox.docker_runner import DockerSandboxRunner
        from app.tools.patch_tool import PatchTool
        from app.tools.repository_tool import RepositoryTool
        from app.tools.testing_tool import TestingTool

        components: dict[str, Any] = {"settings": self._settings}

        # Keep temp workspaces outside repository_storage_path and well under Windows 260-char limit
        if os.name == "nt":
            short_root = Path("C:/cg_ws")
            try:
                short_root.mkdir(parents=True, exist_ok=True)
                temp_workspaces_root = short_root
            except OSError:
                temp_workspaces_root = Path(tempfile.gettempdir()) / "cg_ws"
                temp_workspaces_root.mkdir(parents=True, exist_ok=True)
        else:
            temp_workspaces_root = Path(tempfile.gettempdir()) / "codeguard_workspaces"
            temp_workspaces_root.mkdir(parents=True, exist_ok=True)

        repo_tool = RepositoryTool(
            settings=self._settings,
            temp_workspaces_root=temp_workspaces_root,
        )
        components["repository_tool"] = repo_tool

        # Wire PatchTool with the same repo_tool so patched workspaces also stay isolated
        patch_sig = inspect.signature(PatchTool.__init__)
        patch_kwargs = {
            k: v
            for k, v in {
                "settings": self._settings,
                "repository_tool": repo_tool,
            }.items()
            if k in patch_sig.parameters
        }
        components["patch_tool"] = PatchTool(**patch_kwargs)

        sandbox_runner: Any = None
        if self._settings.docker_sandbox_enabled:
            sandbox_runner = DockerSandboxRunner(
                settings=self._settings,
                repository_tool=repo_tool,
            )
            components["sandbox_runner"] = sandbox_runner

        testing_tool = TestingTool(
            sandbox_runner=sandbox_runner,
            settings=self._settings,
            repository_tool=repo_tool,
        )
        testing_agent = TestingAgent(
            testing_tool=testing_tool,
            repository_tool=repo_tool,
        )
        components["testing_tool"] = testing_tool
        components["testing_agent"] = testing_agent

        # Wire Qdrant + Cohere RAG retriever when configured, otherwise safe empty retriever
        from app.agents.research_agent import ResearchAgent
        from app.tools.rag_tool import RAGTool

        class _EmptySecurityKnowledgeRetriever:
            def search(
                self,
                *,
                query: str,
                collection_name: str,
                top_k: int,
                filters: dict[str, str],
            ) -> list[Any]:
                return []

        retriever: Any = _EmptySecurityKnowledgeRetriever()
        cohere_key = getattr(self._settings, "cohere_api_key", None) or os.environ.get(
            "COHERE_API_KEY", ""
        )
        has_cohere_key = bool(
            cohere_key.get_secret_value().strip()
            if hasattr(cohere_key, "get_secret_value")
            else str(cohere_key).strip()
        )
        if has_cohere_key:
            try:
                from app.rag.retriever import create_security_knowledge_retriever

                retriever = create_security_knowledge_retriever(
                    settings=self._settings,
                    ignore_missing_collection=True,
                )
            except Exception:
                retriever = _EmptySecurityKnowledgeRetriever()

        rag_tool = RAGTool(retriever=retriever, settings=self._settings)
        components["rag_tool"] = rag_tool
        components["research_agent"] = ResearchAgent(
            rag_tool=rag_tool,
            allow_empty_on_error=True,
        )

        return components

    def _build_default_workflow_runner(self) -> Callable[..., Any]:
        orchestrator_mod = importlib.import_module("app.agents.orchestrator")
        components = self._build_runtime_components()

        for cls_name in (
            "Orchestrator",
            "CodeGuardOrchestrator",
            "SecurityOrchestrator",
            "AuditOrchestrator",
        ):
            cls = getattr(orchestrator_mod, cls_name, None)
            if inspect.isclass(cls):
                init_sig = inspect.signature(cls.__init__)
                init_kwargs = {
                    name: value
                    for name, value in components.items()
                    if name in init_sig.parameters
                }
                instance = cls(**init_kwargs)
                for method_name in ("run", "execute", "run_scan"):
                    method = getattr(instance, method_name, None)
                    if callable(method):
                        return method

        for fn_name in ("run_orchestrator", "run_workflow", "run_scan"):
            fn = getattr(orchestrator_mod, fn_name, None)
            if callable(fn):
                return fn

        workflow_mod = importlib.import_module("app.core.langgraph.workflow")
        for fn_name in (
            "run_codeguard_workflow",
            "run_security_workflow",
            "run_workflow",
        ):
            fn = getattr(workflow_mod, fn_name, None)
            if callable(fn):
                return fn

        raise RuntimeError(
            "Unable to locate a runnable Orchestrator or workflow entry point."
        )

    def _persist_workflow_result(
        self,
        db: Session,
        *,
        scan: Scan,
        raw_result: dict[str, Any],
    ) -> None:
        safe_result = _to_json_safe(raw_result)
        state_data = dict(
            safe_result.get("final_state")
            or safe_result.get("state")
            or safe_result
        )
        report_data = dict(
            safe_result.get("final_report")
            or state_data.get("final_report")
            or safe_result.get("report")
            or state_data.get("report")
            or state_data
        )

        validation_status = str(
            safe_result.get("validation_status")
            or state_data.get("validation_status")
            or report_data.get("validation_status")
            or "Unverified"
        )
        retry_count = int(
            safe_result.get(
                "retry_count",
                state_data.get("retry_count", report_data.get("retry_count", 0)),
            )
            or 0
        )
        attempts_made = int(
            safe_result.get(
                "attempts_made",
                state_data.get("attempts_made", report_data.get("attempts_made", 0)),
            )
            or 0
        )
        execution_errors = list(
            safe_result.get("execution_errors")
            or state_data.get("execution_errors")
            or report_data.get("execution_errors")
            or []
        )

        # 1) Persist discovered vulnerabilities (verbatim Semgrep + AI assessment)
        vuln_by_key: dict[str, Vulnerability] = {}
        raw_vulns = list(
            safe_result.get("prioritized_vulnerabilities")
            or state_data.get("prioritized_vulnerabilities")
            or safe_result.get("analyzed_vulnerabilities")
            or state_data.get("analyzed_vulnerabilities")
            or safe_result.get("vulnerabilities")
            or state_data.get("vulnerabilities")
            or safe_result.get("raw_findings")
            or state_data.get("raw_findings")
            or []
        )
        for rank, item in enumerate(raw_vulns, start=1):
            v_dict = _to_json_safe(item)
            if not isinstance(v_dict, dict):
                continue
            v_key = str(
                v_dict.get("vulnerability_id")
                or v_dict.get("vulnerability_key")
                or f"vuln-{uuid.uuid4().hex[:12]}"
            )
            is_fp = bool(v_dict.get("is_likely_false_positive", False))
            vuln_row = Vulnerability(
                scan_id=scan.id,
                vulnerability_key=v_key,
                priority_rank=int(v_dict.get("priority_rank") or rank),
                analysis_source=str(v_dict.get("analysis_source") or "llm"),
                rule_id=str(v_dict.get("rule_id") or "unknown.rule"),
                title=str(
                    v_dict.get("title") or v_dict.get("rule_id") or "Security Finding"
                ),
                cwe_id=v_dict.get("cwe_id"),
                owasp_categories=list(v_dict.get("owasp_categories") or []),
                scanner_severity=str(
                    v_dict.get("scanner_severity")
                    or v_dict.get("severity")
                    or "MEDIUM"
                ),
                scanner_confidence=str(
                    v_dict.get("scanner_confidence")
                    or v_dict.get("confidence")
                    or "MEDIUM"
                ),
                file_path=str(v_dict.get("file_path") or "unknown"),
                start_line=max(1, int(v_dict.get("start_line") or 1)),
                end_line=max(
                    1, int(v_dict.get("end_line") or v_dict.get("start_line") or 1)
                ),
                code_snippet=str(v_dict.get("code_snippet") or ""),
                assessed_severity=str(
                    v_dict.get("assessed_severity")
                    or v_dict.get("scanner_severity")
                    or v_dict.get("severity")
                    or "MEDIUM"
                ),
                assessed_confidence=str(
                    v_dict.get("assessed_confidence")
                    or v_dict.get("scanner_confidence")
                    or v_dict.get("confidence")
                    or "MEDIUM"
                ),
                is_likely_false_positive=is_fp,
                false_positive_rationale=v_dict.get("false_positive_rationale"),
                technical_explanation=str(
                    v_dict.get("technical_explanation")
                    or v_dict.get("message")
                    or "Contextual security analysis recorded."
                ),
                potential_impact=str(
                    v_dict.get("potential_impact")
                    or "Potential security exposure if exploited."
                ),
                affected_code_paths=list(v_dict.get("affected_code_paths") or []),
                recommended_remediation=str(
                    v_dict.get("recommended_remediation")
                    or "Apply validated input sanitization and secure coding controls."
                ),
                status="false_positive" if is_fp else "open",
                raw_finding_payload=v_dict,
            )
            db.add(vuln_row)
            vuln_by_key[v_key] = vuln_row

        db.flush()

        # 2) Persist generated patches (always awaiting human review)
        selected_vuln = dict(
            safe_result.get("selected_vulnerability")
            or state_data.get("selected_vulnerability")
            or report_data.get("selected_vulnerability")
            or {}
        )
        selected_key = str(
            selected_vuln.get("vulnerability_id")
            or selected_vuln.get("vulnerability_key")
            or ""
        )
        target_vuln = vuln_by_key.get(selected_key) or next(
            iter(vuln_by_key.values()), None
        )

        raw_patches = list(
            safe_result.get("patch_attempts")
            or state_data.get("patch_attempts")
            or []
        )
        proposed_patch = dict(
            safe_result.get("proposed_patch")
            or state_data.get("proposed_patch")
            or report_data.get("proposed_patch")
            or {}
        )
        if not raw_patches and proposed_patch and proposed_patch.get("unified_diff"):
            raw_patches = [proposed_patch]

        latest_patch: Patch | None = None
        for idx, p_item in enumerate(raw_patches, start=1):
            if target_vuln is None:
                break
            p_dict = _to_json_safe(p_item)
            if not isinstance(p_dict, dict):
                continue
            diff_text = str(p_dict.get("unified_diff") or "")
            if not diff_text.strip():
                continue

            patch_row = Patch(
                scan_id=scan.id,
                vulnerability_id=target_vuln.id,
                file_path=str(p_dict.get("file_path") or target_vuln.file_path),
                unified_diff=diff_text,
                explanation=str(
                    p_dict.get("explanation")
                    or "Generated security remediation patch."
                ),
                expected_security_improvement=str(
                    p_dict.get("expected_security_improvement")
                    or "Mitigates the targeted vulnerability."
                ),
                attempt_number=int(p_dict.get("attempt_number") or idx),
                generation_status=str(p_dict.get("generation_status") or "applied"),
                validation_status=validation_status,
                review_status="pending_review",
                hunks_applied=int(p_dict.get("hunks_applied") or 0),
                lines_added=int(p_dict.get("lines_added") or 0),
                lines_removed=int(p_dict.get("lines_removed") or 0),
                original_sha256=p_dict.get("original_sha256"),
                patched_sha256=p_dict.get("patched_sha256"),
                source_references=list(
                    p_dict.get("source_references")
                    or report_data.get("retrieved_sources")
                    or []
                ),
                error_message=p_dict.get("error_message"),
            )
            db.add(patch_row)
            latest_patch = patch_row

        if target_vuln is not None and validation_status == "Verified":
            target_vuln.status = "verified"

        db.flush()

        # 3) Persist sandbox test execution evidence
        test_evidence = dict(
            safe_result.get("test_evidence")
            or state_data.get("test_evidence")
            or report_data.get("test_evidence")
            or {}
        )
        for suite_key, suite_kind in (
            ("baseline", "baseline"),
            ("regression", "regression"),
            ("security", "security"),
        ):
            suite_payload = test_evidence.get(suite_key)
            if not isinstance(suite_payload, dict) or not suite_payload:
                continue

            db.add(
                TestResult(
                    scan_id=scan.id,
                    patch_id=(
                        None
                        if suite_kind == "baseline"
                        else (latest_patch.id if latest_patch else None)
                    ),
                    suite_kind=suite_kind,
                    runner=str(suite_payload.get("runner") or "pytest"),
                    status=str(suite_payload.get("status") or "passed"),
                    exit_code=int(suite_payload.get("exit_code", 0)),
                    timed_out=bool(suite_payload.get("timed_out", False)),
                    duration_seconds=float(
                        suite_payload.get("duration_seconds", 0.0)
                    ),
                    passed_count=int(suite_payload.get("passed_count", 0)),
                    failed_count=int(suite_payload.get("failed_count", 0)),
                    error_count=int(suite_payload.get("error_count", 0)),
                    skipped_count=int(suite_payload.get("skipped_count", 0)),
                    failed_tests=list(suite_payload.get("failed_tests") or []),
                    stdout_excerpt=str(suite_payload.get("stdout_excerpt") or ""),
                    stderr_excerpt=str(suite_payload.get("stderr_excerpt") or ""),
                )
            )

        # 4) Persist final security report
        db.add(
            Report(
                scan_id=scan.id,
                validation_status=validation_status,
                human_review_required=True,
                original_repository_modified=False,
                retry_count=retry_count,
                max_retries=scan.max_retries,
                attempts_made=attempts_made,
                repository_summary=dict(report_data.get("repository_summary") or {}),
                findings_summary=dict(report_data.get("findings_summary") or {}),
                selected_vulnerability_snapshot=selected_vuln,
                proposed_patch_snapshot=proposed_patch,
                retrieved_sources=list(report_data.get("retrieved_sources") or []),
                test_evidence=test_evidence,
                execution_errors=execution_errors,
                remaining_risks=[
                    str(r) for r in (report_data.get("remaining_risks") or [])
                ],
                verification_scope_note=str(
                    report_data.get("verification_scope_note")
                    or "Verification is scoped strictly to executed rules and sandboxed test suites."
                ),
            )
        )

        # 5) Finalize Scan status
        scan.status = "completed"
        scan.validation_status = validation_status
        scan.retry_count = retry_count
        scan.attempts_made = attempts_made
        scan.execution_errors = execution_errors
        scan.completed_at = datetime.now(timezone.utc)
        db.flush()