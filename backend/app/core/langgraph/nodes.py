
"""
LangGraph node adapters for the CodeGuard workflow.

Each node delegates its work to an injected application operation.
This keeps the LangGraph layer independent from concrete agents,
tools, and service implementations.

Node operations must return partial CodeGuardState updates.
Large source files and repository contents must never be returned
as workflow state values.
"""

from dataclasses import dataclass
from functools import wraps
from typing import Any, Callable, Dict, Mapping

from app.core.langgraph.graph import (
    ANALYZE_FAILURE,
    BASELINE_TESTS,
    EVALUATE_RESULTS,
    GENERATE_REPORT,
    INSPECT_REPOSITORY,
    RECEIVE_REPOSITORY,
    REPAIR,
    RESEARCH,
    SECURITY_ANALYSIS,
    SECURITY_SCAN,
    TESTING,
)
from app.core.langgraph.state import CodeGuardState


# ---------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------

NodeOperation = Callable[
    [CodeGuardState],
    Mapping[str, Any],
]

NodeFunction = Callable[
    [CodeGuardState],
    Dict[str, Any],
]


# ---------------------------------------------------------------------
# Node operation dependencies
# ---------------------------------------------------------------------

@dataclass(frozen=True)
class NodeOperations:
    """
    Application operations required by the CodeGuard workflow.

    Each operation represents the actual work performed by an
    agent, tool, or application service.

    All operations receive the current workflow state and return
    a mapping containing only the state fields they update.
    """

    receive_repository: NodeOperation
    inspect_repository: NodeOperation
    run_baseline_tests: NodeOperation
    run_security_scan: NodeOperation
    analyze_security_findings: NodeOperation
    retrieve_research_context: NodeOperation
    execute_repair: NodeOperation
    run_validation_tests: NodeOperation
    evaluate_results: NodeOperation
    analyze_failure: NodeOperation
    generate_report: NodeOperation


# ---------------------------------------------------------------------
# State update validation
# ---------------------------------------------------------------------

def _validate_state_update(
    node_name: str,
    update: Any,
) -> Dict[str, Any]:
    """
    Validate and normalize a node's returned state update.

    Raises:
        TypeError:
            If the operation does not return a mapping or contains
            non-string state keys.

        ValueError:
            If the operation attempts to update an unknown state field.
    """

    if not isinstance(update, Mapping):
        raise TypeError(
            f"Node '{node_name}' must return a mapping, "
            f"but received {type(update).__name__}."
        )

    valid_fields = set(CodeGuardState.__annotations__.keys())

    invalid_fields = [
        key
        for key in update.keys()
        if not isinstance(key, str) or key not in valid_fields
    ]

    if invalid_fields:
        invalid_names = ", ".join(
            repr(field) for field in invalid_fields
        )

        raise ValueError(
            f"Node '{node_name}' returned unknown state fields: "
            f"{invalid_names}"
        )

    return dict(update)


# ---------------------------------------------------------------------
# Node adapter factory
# ---------------------------------------------------------------------

def _create_node_adapter(
    node_name: str,
    operation: NodeOperation,
) -> NodeFunction:
    """
    Wrap an application operation as a LangGraph-compatible node.

    The adapter validates the returned state update while allowing
    the original operation's exceptions to propagate unchanged.
    """

    if not callable(operation):
        raise TypeError(
            f"Operation for node '{node_name}' must be callable."
        )

    @wraps(operation)
    def node(state: CodeGuardState) -> Dict[str, Any]:
        if not isinstance(state, Mapping):
            raise TypeError(
                f"Node '{node_name}' expected a state mapping, "
                f"but received {type(state).__name__}."
            )

        update = operation(state)

        return _validate_state_update(
            node_name=node_name,
            update=update,
        )

    return node


# ---------------------------------------------------------------------
# Workflow node registration
# ---------------------------------------------------------------------

def create_node_functions(
    operations: NodeOperations,
) -> Dict[str, NodeFunction]:
    """
    Create all LangGraph node functions from injected operations.

    The returned mapping uses the exact node identifiers required
    by app.core.langgraph.graph.build_graph().

    Args:
        operations:
            Concrete application operations for all workflow stages.

    Returns:
        A mapping of workflow node identifiers to validated adapters.

    Raises:
        TypeError:
            If the dependencies object or one of its operations
            is invalid.
    """

    if not isinstance(operations, NodeOperations):
        raise TypeError(
            "operations must be an instance of NodeOperations."
        )

    node_bindings = {
        RECEIVE_REPOSITORY: operations.receive_repository,
        INSPECT_REPOSITORY: operations.inspect_repository,
        BASELINE_TESTS: operations.run_baseline_tests,
        SECURITY_SCAN: operations.run_security_scan,
        SECURITY_ANALYSIS: operations.analyze_security_findings,
        RESEARCH: operations.retrieve_research_context,
        REPAIR: operations.execute_repair,
        TESTING: operations.run_validation_tests,
        EVALUATE_RESULTS: operations.evaluate_results,
        ANALYZE_FAILURE: operations.analyze_failure,
        GENERATE_REPORT: operations.generate_report,
    }

    node_functions = {}

    for node_name, operation in node_bindings.items():
        node_functions[node_name] = _create_node_adapter(
            node_name=node_name,
            operation=operation,
        )

    return node_functions
