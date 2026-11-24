
"""
LangGraph construction for the CodeGuard remediation workflow.

This module defines the workflow topology and conditional routing.
Individual node implementations are injected by the workflow layer.
"""

from typing import Any, Callable, Dict, Mapping

from langgraph.graph import END, START, StateGraph

from app.core.langgraph.state import CodeGuardState


# Workflow node identifiers
RECEIVE_REPOSITORY = "receive_repository"
INSPECT_REPOSITORY = "inspect_repository"
BASELINE_TESTS = "baseline_tests"
SECURITY_SCAN = "security_scan"
SECURITY_ANALYSIS = "security_analysis"
RESEARCH = "research"
REPAIR = "repair"
TESTING = "testing"
EVALUATE_RESULTS = "evaluate_results"
ANALYZE_FAILURE = "analyze_failure"
GENERATE_REPORT = "generate_report"


# All nodes required to construct the workflow
REQUIRED_NODES = (
    RECEIVE_REPOSITORY,
    INSPECT_REPOSITORY,
    BASELINE_TESTS,
    SECURITY_SCAN,
    SECURITY_ANALYSIS,
    RESEARCH,
    REPAIR,
    TESTING,
    EVALUATE_RESULTS,
    ANALYZE_FAILURE,
    GENERATE_REPORT,
)


# Conditional routing destinations
ROUTE_FINISH = "finish"
ROUTE_RETRY = "retry"


NodeFunction = Callable[
    [CodeGuardState],
    Dict[str, Any],
]


def route_after_evaluation(state: CodeGuardState) -> str:
    """
    Decide whether the workflow should finish or retry a repair.

    A successful validation ends the remediation workflow.

    Failed or incomplete validation can trigger another repair
    attempt, provided the retry limit has not been reached.

    retry_count represents retries already performed, excluding
    the initial repair attempt.
    """

    validation_status = state.get("validation_status", "")

    normalized_status = (
        validation_status.strip().lower().replace(" ", "_")
    )

    if normalized_status == "verified":
        return ROUTE_FINISH

    retry_count = state.get("retry_count", 0)
    max_retries = state.get("max_retries", 2)

    if retry_count < 0 or max_retries < 0:
        raise ValueError(
            "retry_count and max_retries cannot be negative."
        )

    if retry_count < max_retries:
        return ROUTE_RETRY

    return ROUTE_FINISH


def build_graph(
    node_functions: Mapping[str, NodeFunction],
) -> Any:
    """
    Construct and compile the CodeGuard LangGraph workflow.

    Args:
        node_functions:
            Mapping between workflow node identifiers and their
            corresponding implementations.

    Returns:
        A compiled LangGraph workflow.

    Raises:
        ValueError:
            If one or more required node implementations are missing.
        TypeError:
            If a provided node implementation is not callable.
    """

    missing_nodes = [
        node_name
        for node_name in REQUIRED_NODES
        if node_name not in node_functions
    ]

    if missing_nodes:
        missing_names = ", ".join(missing_nodes)

        raise ValueError(
            "Missing required workflow node implementations: "
            f"{missing_names}"
        )

    invalid_nodes = [
        node_name
        for node_name in REQUIRED_NODES
        if not callable(node_functions[node_name])
    ]

    if invalid_nodes:
        invalid_names = ", ".join(invalid_nodes)

        raise TypeError(
            "Workflow node implementations must be callable: "
            f"{invalid_names}"
        )

    workflow = StateGraph(CodeGuardState)

    # Register workflow nodes
    for node_name in REQUIRED_NODES:
        workflow.add_node(
            node_name,
            node_functions[node_name],
        )

    # Main execution sequence
    workflow.add_edge(START, RECEIVE_REPOSITORY)

    workflow.add_edge(
        RECEIVE_REPOSITORY,
        INSPECT_REPOSITORY,
    )

    workflow.add_edge(
        INSPECT_REPOSITORY,
        BASELINE_TESTS,
    )

    workflow.add_edge(
        BASELINE_TESTS,
        SECURITY_SCAN,
    )

    workflow.add_edge(
        SECURITY_SCAN,
        SECURITY_ANALYSIS,
    )

    workflow.add_edge(
        SECURITY_ANALYSIS,
        RESEARCH,
    )

    workflow.add_edge(
        RESEARCH,
        REPAIR,
    )

    workflow.add_edge(
        REPAIR,
        TESTING,
    )

    workflow.add_edge(
        TESTING,
        EVALUATE_RESULTS,
    )

    # Conditional routing after validation
    workflow.add_conditional_edges(
        EVALUATE_RESULTS,
        route_after_evaluation,
        {
            ROUTE_FINISH: GENERATE_REPORT,
            ROUTE_RETRY: ANALYZE_FAILURE,
        },
    )

    # Retry cycle
    workflow.add_edge(
        ANALYZE_FAILURE,
        REPAIR,
    )

    # Final workflow termination
    workflow.add_edge(
        GENERATE_REPORT,
        END,
    )

    return workflow.compile()
