import json
from typing import Any

import pytest

from app.agents.research_agent import (
    RemediationBrief,
    ResearchAgent,
    ResearchAgentConfigurationError,
    ResearchExecutionError,
    ResearchValidationError,
)
from app.core.langgraph.state import CodeGuardState
from app.tools.rag_tool import RAGTool
from app.tools.scanner_tool import NormalizedFinding


class FakeRetriever:
    """In-memory test double implementing SecurityKnowledgeRetriever."""

    def __init__(
        self,
        records: list[dict[str, Any]] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self._records = records or []
        self._error = error
        self.calls: list[dict[str, Any]] = []

    def search(
        self,
        *,
        query: str,
        collection_name: str,
        top_k: int,
        filters: dict[str, str],
    ) -> list[dict[str, Any]]:
        self.calls.append(
            {
                "query": query,
                "collection_name": collection_name,
                "top_k": top_k,
                "filters": dict(filters),
            }
        )
        if self._error is not None:
            raise self._error

        return [
            record
            for record in self._records
            if all(record.get(k) == v for k, v in filters.items())
        ]


class FakeStructuredRunnable:
    def __init__(self, response: Any) -> None:
        self._response = response
        self.received_messages: list[list[dict[str, str]]] = []

    def invoke(self, messages: list[dict[str, str]]) -> Any:
        self.received_messages.append(messages)
        return self._response


class FakeChatModel:
    def __init__(self, response: Any) -> None:
        self.runnable = FakeStructuredRunnable(response)
        self.requested_schema: Any = None

    def with_structured_output(self, schema: Any) -> FakeStructuredRunnable:
        self.requested_schema = schema
        return self.runnable


class FakeRawJsonChatModel:
    def __init__(self, content: str) -> None:
        self._content = content

    def invoke(self, messages: list[dict[str, str]]) -> Any:
        class _Msg:
            def __init__(self, text: str) -> None:
                self.content = text

        return _Msg(self._content)


@pytest.fixture
def knowledge_records() -> list[dict[str, Any]]:
    return [
        {
            "document_id": "owasp-sqli-py",
            "chunk_id": "c1",
            "source": "OWASP Cheat Sheet Series",
            "title": "SQL Injection Prevention in Python",
            "category": "OWASP",
            "cwe_id": "CWE-89",
            "language": "python",
            "version": "2024.1",
            "score": 0.93,
            "content": "Use parameterized DB-API queries with %s or ? placeholders.",
            "reference_url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        },
        {
            "document_id": "owasp-general-injection",
            "chunk_id": "c2",
            "source": "OWASP Top 10",
            "title": "General Injection Prevention",
            "category": "OWASP",
            "cwe_id": None,
            "language": "typescript",
            "version": "2021",
            "score": 0.81,
            "content": "Validate and bind all external parameters before query execution.",
        },
    ]


# ---------------------------------------------------------
# Retrieval, Language Inference & Fallback Tests
# ---------------------------------------------------------


def test_research_infers_language_from_file_path_and_preserves_sources(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    selected_vuln = {
        "vulnerability_id": "vuln-123",
        "rule_id": "python.security.sqli",
        "title": "Formatted SQL Query",
        "cwe_id": "CWE-89",
        "file_path": "backend/app/db.py",
        "description": "User input formatted into SQL query.",
        "owasp_categories": ["A03:2021 - Injection"],
    }

    # Even if repo primary language is typescript, file_path (.py) takes precedence.
    result = agent.research(
        selected_vuln,
        repository_metadata={"primary_language": "typescript"},
    )

    assert result.inferred_language == "python"
    assert result.fallback_stage == "none"
    assert result.total_retrieved == 1
    assert result.documents[0].document_id == "owasp-sqli-py"
    assert len(result.sources) == 1
    assert result.sources[0].source == "OWASP Cheat Sheet Series"
    assert "UNTRUSTED SECURITY REFERENCE MATERIAL" in result.formatted_context
    assert result.remediation_brief is None


def test_research_falls_back_to_repo_primary_language_when_extension_unknown(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    finding = NormalizedFinding(
        rule_id="custom.sqli",
        title="SQL Injection",
        cwe_id="CWE-89",
        severity="HIGH",
        confidence="HIGH",
        file_path="scripts/query_runner",  # No file extension
        start_line=1,
        end_line=1,
        code_snippet="execute(q)",
        description="Dynamic SQL execution.",
    )

    result = agent.research(
        finding,
        repository_metadata={"primary_language": "python"},
    )

    assert result.inferred_language == "python"
    assert result.total_retrieved == 1


def test_research_executes_secondary_fallback_without_cwe_when_cwe_unmatched(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    # CWE-943 does not exist in knowledge_records, but a general typescript doc exists.
    vuln = {
        "vulnerability_id": "vuln-nosql",
        "title": "NoSQL Injection",
        "cwe_id": "CWE-943",
        "file_path": "src/users.ts",
        "description": "Unsanitized object passed to query.",
    }

    result = agent.research(vuln)

    assert result.inferred_language == "typescript"
    assert result.fallback_stage == "without_cwe"
    assert result.total_retrieved == 1
    assert result.documents[0].document_id == "owasp-general-injection"
    # Verify progressive filter relaxation sequence:
    # 1) {cwe_id, language} -> 2) {cwe_id} -> 3) {language}
    assert retriever.calls[0]["filters"] == {"cwe_id": "CWE-943", "language": "typescript"}
    assert retriever.calls[1]["filters"] == {"cwe_id": "CWE-943"}
    assert retriever.calls[2]["filters"] == {"language": "typescript"}


def test_research_accepts_nested_analyzed_vulnerability_structure(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    nested_vuln = {
        "vulnerability_id": "vuln-nested",
        "scanner_evidence": {
            "rule_id": "python.security.sqli",
            "title": "Formatted SQL Query",
            "cwe_id": "CWE-89",
            "file_path": "app/db.py",
            "description": "Formatted SQL.",
            "owasp_categories": ["A03:2021 - Injection"],
        },
        "ai_assessment": {
            "technical_explanation": "Direct f-string SQL query in get_user.",
        },
    }

    result = agent.research(nested_vuln)
    assert result.vulnerability_id == "vuln-nested"
    assert result.total_retrieved == 1
    assert "Direct f-string SQL query" in result.query


# ---------------------------------------------------------
# LangGraph State Compatibility Tests
# ---------------------------------------------------------


def test_run_on_state_handles_empty_selected_vulnerability_gracefully() -> None:
    retriever = FakeRetriever([], error=AssertionError("Retriever must not be called"))
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    state: CodeGuardState = {
        "scan_id": "scan-1",
        "selected_vulnerability": {},
    }

    update = agent.run_on_state(state)

    assert update == {"retrieved_context": []}
    assert retriever.calls == []


def test_run_on_state_returns_only_valid_codeguard_state_keys(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    state: CodeGuardState = {
        "scan_id": "scan-1",
        "repository_metadata": {"primary_language": "python"},
        "selected_vulnerability": {
            "vulnerability_id": "vuln-001",
            "title": "SQL Injection",
            "cwe_id": "CWE-89",
            "file_path": "app/db.py",
            "description": "Unsanitized SQL query.",
        },
    }

    update = agent.run_on_state(state)

    valid_state_keys = set(CodeGuardState.__annotations__.keys())
    assert set(update.keys()).issubset(valid_state_keys)
    assert len(update["retrieved_context"]) == 1
    assert update["retrieved_context"][0]["document_id"] == "owasp-sqli-py"

    # Must be JSON-serializable for LangGraph checkpointing.
    serialized = json.dumps(update)
    assert "owasp-sqli-py" in serialized


# ---------------------------------------------------------
# Optional Grounded LLM Synthesis Tests
# ---------------------------------------------------------


def test_optional_llm_synthesis_filters_out_unretrieved_hallucinated_citations(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    raw_brief = RemediationBrief(
        summary="Replace string interpolation with parameterized DB-API queries.",
        key_remediation_steps=["Pass user input as a separate parameter tuple."],
        secure_coding_patterns=["cursor.execute('SELECT ... WHERE id = %s', (uid,))"],
        pitfalls_to_avoid=["Never use f-strings or % formatting on SQL strings."],
        cited_document_ids=["owasp-sqli-py", "hallucinated-doc-999"],
    )
    chat_model = FakeChatModel(raw_brief)

    agent = ResearchAgent(
        rag_tool=RAGTool(retriever=retriever),
        chat_model=chat_model,
        synthesize_with_llm=True,
    )

    result = agent.research(
        {
            "vulnerability_id": "vuln-1",
            "title": "SQLi",
            "cwe_id": "CWE-89",
            "file_path": "app/db.py",
            "description": "Formatted SQL.",
        }
    )

    assert chat_model.requested_schema is RemediationBrief
    assert result.remediation_brief is not None
    # Hallucinated document ID must be stripped out.
    assert result.remediation_brief.cited_document_ids == ["owasp-sqli-py"]
    # Untrusted reference framing must appear in the LLM user prompt.
    sent_user_prompt = chat_model.runnable.received_messages[0][1]["content"]
    assert "UNTRUSTED SECURITY REFERENCE MATERIAL" in sent_user_prompt


def test_optional_llm_synthesis_invalid_json_raises_validation_error(
    knowledge_records: list[dict[str, Any]],
) -> None:
    retriever = FakeRetriever(knowledge_records)
    agent = ResearchAgent(
        rag_tool=RAGTool(retriever=retriever),
        chat_model=FakeRawJsonChatModel("not-json"),
        synthesize_with_llm=True,
    )

    with pytest.raises(ResearchValidationError):
        agent.research(
            {
                "title": "SQLi",
                "cwe_id": "CWE-89",
                "file_path": "app/db.py",
                "description": "Formatted SQL.",
            }
        )


# ---------------------------------------------------------
# Error Handling & Validation Tests
# ---------------------------------------------------------


def test_rag_failure_raises_execution_error_by_default() -> None:
    retriever = FakeRetriever(error=ConnectionError("Qdrant unreachable"))
    agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

    with pytest.raises(ResearchExecutionError, match="Qdrant unreachable"):
        agent.research(
            {
                "vulnerability_id": "vuln-1",
                "title": "SQLi",
                "cwe_id": "CWE-89",
                "file_path": "app/db.py",
            }
        )


def test_rag_failure_returns_empty_and_logs_error_when_degraded_mode_enabled() -> None:
    retriever = FakeRetriever(error=ConnectionError("Qdrant timeout"))
    agent = ResearchAgent(
        rag_tool=RAGTool(retriever=retriever),
        allow_empty_on_error=True,
    )

    state: CodeGuardState = {
        "selected_vulnerability": {
            "vulnerability_id": "vuln-1",
            "title": "SQLi",
            "cwe_id": "CWE-89",
            "file_path": "app/db.py",
        },
        "execution_errors": [],
    }

    update = agent.run_on_state(state)

    assert update["retrieved_context"] == []
    assert len(update["execution_errors"]) == 1
    assert "Qdrant timeout" in update["execution_errors"][0]["message"]


def test_invalid_vulnerability_metadata_raises_validation_error() -> None:
    agent = ResearchAgent(rag_tool=RAGTool(retriever=FakeRetriever()))
    with pytest.raises(ResearchValidationError):
        agent.research({"file_path": "app/db.py"})


def test_invalid_research_agent_configuration_raises() -> None:
    with pytest.raises(ResearchAgentConfigurationError):
        ResearchAgent(top_k=0)

    with pytest.raises(ResearchAgentConfigurationError):
        ResearchAgent(min_score=-0.1)

