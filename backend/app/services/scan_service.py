from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import importlib
import inspect
from pathlib import Path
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
# Scan Service
# ---------------------------------------------------------


class ScanService:
    """
    Manages the lifecycle of CodeGuard security scans and persists all
    multi-agent workflow outputs (findings, patches, sandbox test evidence,
    and final security reports) in PostgreSQL (Blueprint Sections 6.2 & 14).

    Design guarantees:
    - Creates Scan records synchronously in 'pending' state so API endpoints
      return 202 Accepted immediately.
    - Executes the multi-agent Orchestrator workflow inside an isolated
      background session scope (for FastAPI BackgroundTasks).
    - Preserves explicit separation between Semgrep evidence and AI analysis.
    - Forces every generated Patch to start with review_status='pending_review'
      and every Report to enforce human_review_required=True.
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
        """
        Validate target repository and create a new Scan record in 'pending' state.
        """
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
        """Retrieve a Scan by UUID or raise ScanNotFoundError."""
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
        """Return paginated scans filtered optionally by repository_id and status."""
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
        """Cancel a scan that has not yet completed."""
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

    def execute_scan_background(self, scan_id: uuid.UUID) -> None:
        """
        Entry point designed for FastAPI BackgroundTasks.
        Opens an independent transactional session scope, executes the
        CodeGuard multi-agent pipeline, and persists all findings, patches,
        test evidence, and the final security report.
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
            rulesets = list(scan.rulesets or ["p/security-audit"])
            max_retries = int(scan.max_retries)

        # Execute heavy multi-agent workflow outside open DB transaction lock.
        try:
            raw_result = self._invoke_workflow(
                repository_path=repo_storage_path,
                rulesets=rulesets,
                max_retries=max_retries,
            )
        except Exception as exc:
            with session_scope(self._session_factory) as db:
                scan = db.get(Scan, scan_id)
                if scan is not None and scan.status != "cancelled":
                    scan.status = "failed"
                    scan.error_message = str(exc)
                    scan.completed_at = datetime.now(timezone.utc)
            return

        # Persist structured workflow results atomically.
        with session_scope(self._session_factory) as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status == "cancelled":
                return

            self._persist_workflow_result(db, scan=scan, raw_result=raw_result)

    def _invoke_workflow(
        self,
        *,
        repository_path: Path,
        rulesets: list[str],
        max_retries: int,
    ) -> dict[str, Any]:
        runner = self._workflow_runner or self._build_default_workflow_runner()

        call_kwargs: dict[str, Any] = {
            "repository_path": repository_path,
            "rulesets": rulesets,
            "max_retries": max_retries,
        }
        try:
            sig = inspect.signature(runner)
            accepts_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD
                for p in sig.parameters.values()
            )
            if not accepts_var_kw:
                call_kwargs = {
                    k: v for k, v in call_kwargs.items() if k in sig.parameters
                }
        except (TypeError, ValueError):
            pass

        outcome = runner(**call_kwargs)
        if hasattr(outcome, "model_dump"):
            return outcome.model_dump()
        if isinstance(outcome, dict):
            return dict(outcome)
        raise RuntimeError(
            f"Unsupported workflow output type: {type(outcome).__name__}"
        )

    def _build_default_workflow_runner(self) -> Callable[..., Any]:
        """
        Dynamically resolve the default Orchestrator or LangGraph workflow
        callable from app.agents.orchestrator or app.core.langgraph.workflow.
        """
        orchestrator_mod = importlib.import_module("app.agents.orchestrator")
        for cls_name in (
            "Orchestrator",
            "CodeGuardOrchestrator",
            "SecurityOrchestrator",
            "AuditOrchestrator",
        ):
            cls = getattr(orchestrator_mod, cls_name, None)
            if inspect.isclass(cls):
                init_sig = inspect.signature(cls.__init__)
                instance = (
                    cls(settings=self._settings)
                    if "settings" in init_sig.parameters
                    else cls()
                )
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
        report_data = dict(raw_result.get("final_report") or raw_result)
        validation_status = str(
            raw_result.get("validation_status")
            or report_data.get("validation_status")
            or "Unverified"
        )
        retry_count = int(
            raw_result.get("retry_count", report_data.get("retry_count", 0)) or 0
        )
        attempts_made = int(
            raw_result.get("attempts_made", report_data.get("attempts_made", 0)) or 0
        )
        execution_errors = list(
            raw_result.get("execution_errors")
            or report_data.get("execution_errors")
            or []
        )

        # 1) Persist discovered vulnerabilities (verbatim Semgrep + AI assessment)
        vuln_by_key: dict[str, Vulnerability] = {}
        raw_vulns = list(
            raw_result.get("prioritized_vulnerabilities")
            or raw_result.get("vulnerabilities")
            or []
        )
        for rank, item in enumerate(raw_vulns, start=1):
            v_dict = item.model_dump() if hasattr(item, "model_dump") else dict(item)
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
                scanner_severity=str(v_dict.get("scanner_severity") or "MEDIUM"),
                scanner_confidence=str(v_dict.get("scanner_confidence") or "MEDIUM"),
                file_path=str(v_dict.get("file_path") or "unknown"),
                start_line=max(1, int(v_dict.get("start_line") or 1)),
                end_line=max(
                    1, int(v_dict.get("end_line") or v_dict.get("start_line") or 1)
                ),
                code_snippet=str(v_dict.get("code_snippet") or ""),
                assessed_severity=str(
                    v_dict.get("assessed_severity")
                    or v_dict.get("scanner_severity")
                    or "MEDIUM"
                ),
                assessed_confidence=str(
                    v_dict.get("assessed_confidence")
                    or v_dict.get("scanner_confidence")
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
            raw_result.get("selected_vulnerability")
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

        raw_patches = list(raw_result.get("patch_attempts") or [])
        proposed_patch = dict(
            raw_result.get("proposed_patch")
            or report_data.get("proposed_patch")
            or {}
        )
        if not raw_patches and proposed_patch and proposed_patch.get("unified_diff"):
            raw_patches = [proposed_patch]

        latest_patch: Patch | None = None
        for idx, p_item in enumerate(raw_patches, start=1):
            if target_vuln is None:
                break
            p_dict = (
                p_item.model_dump() if hasattr(p_item, "model_dump") else dict(p_item)
            )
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
            raw_result.get("test_evidence")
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