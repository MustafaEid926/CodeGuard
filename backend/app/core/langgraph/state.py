
"""
Shared typed state definitions for the CodeGuard LangGraph workflow.

The state contains references and structured results exchanged
between the Orchestrator and specialized agents.

Large source files and complete repository contents must not be
stored in the workflow state. Use secure artifact references instead.
"""

from typing import Any, Dict, List, TypedDict


class CodeGuardState(TypedDict, total=False):
    """
    Shared state passed between CodeGuard workflow nodes.

    Fields are optional during workflow construction because each
    node populates its own outputs as execution progresses.

    The state must remain serializable for checkpoint persistence.
    """

    # Workflow and repository identification
    scan_id: str
    repository_id: str

    # Repository locations
    repository_path: str
    temporary_workspace: str

    # Repository inspection
    repository_metadata: Dict[str, Any]

    # Baseline test results (before applying any patch)
    baseline_results: Dict[str, Any]

    # Security scanner and vulnerability analysis
    scanner_findings: List[Dict[str, Any]]
    analyzed_vulnerabilities: List[Dict[str, Any]]
    selected_vulnerability: Dict[str, Any]

    # RAG research context
    retrieved_context: List[Dict[str, Any]]

    # Patch generation and application
    generated_patch: Dict[str, Any]
    applied_patch_path: str

    # Post-patch validation results
    security_test_results: Dict[str, Any]
    regression_test_results: Dict[str, Any]

    # Workflow evaluation
    validation_status: str

    # Retry control
    retry_count: int
    max_retries: int

    # Errors and final output
    execution_errors: List[Dict[str, Any]]
    final_report: Dict[str, Any]
