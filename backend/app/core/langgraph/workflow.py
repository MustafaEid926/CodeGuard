
"""
CodeGuard workflow entry points.

This module connects injected application operations to the
LangGraph construction layer and exposes a consistent interface
for creating and executing the remediation workflow.

Workflow topology and conditional routing remain defined in graph.py.
Concrete node adapters remain defined in nodes.py.
"""

from typing import Any, Dict, Mapping, Optional

from app.core.langgraph.graph import build_graph
from app.core.langgraph.nodes import (
    NodeOperations,
    create_node_functions,
)
from app.core.langgraph.state import CodeGuardState


def create_workflow(
    operations: NodeOperations,
) -> Any:
    """
    Create and compile the CodeGuard remediation workflow.

    Args:
        operations:
            Concrete application operations required by the workflow.

    Returns:
        A compiled LangGraph workflow.

    Raises:
        TypeError:
            If the supplied operations are invalid.
        ValueError:
            If workflow construction detects missing implementations.
    """

    node_functions = create_node_functions(operations)

    return build_graph(node_functions)


def run_workflow(
    initial_state: Mapping[str, Any],
    operations: NodeOperations,
    config: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Execute the CodeGuard workflow synchronously.

    Args:
        initial_state:
            Initial workflow state containing the repository and
            scan information required by the application operations.

        operations:
            Concrete application operations used by workflow nodes.

        config:
            Optional LangGraph runtime configuration, such as
            configurable checkpoint or execution settings.

    Returns:
        The final workflow state produced by LangGraph.

    Raises:
        TypeError:
            If initial_state or config is not a mapping.
        Exception:
            Exceptions raised by node operations or LangGraph
            execution are propagated to the caller.
    """

    if not isinstance(initial_state, Mapping):
        raise TypeError(
            "initial_state must be a mapping."
        )

    if config is not None and not isinstance(config, Mapping):
        raise TypeError(
            "config must be a mapping or None."
        )

    workflow = create_workflow(operations)

    execution_config = dict(config) if config is not None else None

    result = workflow.invoke(
        dict(initial_state),
        config=execution_config,
    )

    return result
