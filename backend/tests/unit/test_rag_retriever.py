from collections.abc import Sequence

import pytest

from app.agents.research_agent import ResearchAgent
from app.rag.embeddings import (
    EmbeddingExecutionError,
    EmbeddingModelSpec,
)
from app.rag.metadata import ChunkPayload, DocumentMetadata
from app.rag.retriever import (
    QdrantSecurityRetriever,
    RetrieverCollectionNotFoundError,
    RetrieverConfigurationError,
    RetrieverExecutionError,
    RetrieverValidationError,
    create_security_knowledge_retriever,
)
from app.rag.vector_store import QdrantVectorStore
from app.tools.rag_tool import RAGTool, SecurityKnowledgeRetriever


class DeterministicFakeEmbedder:
    """Deterministic 4D embedder double implementing EmbeddingProvider."""

    def __init__(
        self,
        *,
        error_on_query: Exception | None = None,
    ) -> None:
        self._error_on_query = error_on_query
        self.embedded_queries: list[str] = []

    @property
    def model_name(self) -> str:
        return "fake-cohere-embed-v3"

    @property
    def dimensions(self) -> int:
        return 4

    def get_spec(self) -> EmbeddingModelSpec:
        return EmbeddingModelSpec(
            provider="cohere",
            model_name=self.model_name,
            dimensions=self.dimensions,
        )

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._vectorize(t) for t in texts]

    def embed_query(self, query: str) -> list[float]:
        self.embedded_queries.append(query)
        if self._error_on_query is not None:
            raise self._error_on_query
        return self._vectorize(query)

    @staticmethod
    def _vectorize(text: str) -> list[float]:
        lower = text.lower()
        return [
            1.0 if ("sql" in lower or "cwe-89" in lower) else 0.0,
            1.0 if ("xss" in lower or "cwe-79" in lower) else 0.0,
            1.0 if ("ssrf" in lower or "cwe-918" in lower) else 0.0,
            0.2,
        ]


def _seed_store(store: QdrantVectorStore, embedder: DeterministicFakeEmbedder) -> None:
    store.ensure_collection(vector_size=embedder.dimensions)

    docs = [
        (
            DocumentMetadata(
                document_id="owasp-sqli-py",
                source="OWASP Cheat Sheet Series",
                title="SQL Injection Prevention in Python",
                category="OWASP",
                cwe_id="CWE-89",
                language="python",
                version="2024.1",
                reference_url="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            ),
            "Use parameterized DB-API queries with %s or ? placeholders instead of f-strings.",
        ),
        (
            DocumentMetadata(
                document_id="owasp-sqli-general",
                source="MITRE CWE",
                title="CWE-89 SQL Injection Overview",
                category="CWE",
                cwe_id="CWE-89",
                language=None,
                version="4.14",
            ),
            "Separate SQL command structure from user-controlled input parameters.",
        ),
        (
            DocumentMetadata(
                document_id="owasp-xss-ts",
                source="OWASP Cheat Sheet Series",
                title="Cross-Site Scripting Prevention",
                category="OWASP",
                cwe_id="CWE-79",
                language="typescript",
                version="2024.1",
            ),
            "Apply context-aware HTML output encoding and avoid raw innerHTML.",
        ),
    ]

    chunks = [
        ChunkPayload.from_metadata(
            metadata=meta,
            content=content,
            chunk_index=0,
            total_chunks=1,
        )
        for meta, content in docs
    ]
    vectors = embedder.embed_documents([c.content for c in chunks])
    store.upsert_chunks(chunks, vectors)


@pytest.fixture
def populated_retriever() -> tuple[QdrantSecurityRetriever, DeterministicFakeEmbedder, QdrantVectorStore]:
    embedder = DeterministicFakeEmbedder()
    store = QdrantVectorStore(
        collection_name="security_knowledge",
        in_memory=True,
    )
    _seed_store(store, embedder)
    retriever = create_security_knowledge_retriever(
        embedding_provider=embedder,
        vector_store=store,
    )
    yield retriever, embedder, store
    store.close()


# ---------------------------------------------------------
# Protocol Compliance & End-to-End Integration Tests
# ---------------------------------------------------------


def test_retriever_satisfies_rag_tool_protocol_and_filters_accurately(
    populated_retriever: tuple[QdrantSecurityRetriever, DeterministicFakeEmbedder, QdrantVectorStore],
) -> None:
    retriever, embedder, _ = populated_retriever

    assert isinstance(retriever, SecurityKnowledgeRetriever)

    results = retriever.search(
        query="SQL injection parameterized query",
        collection_name="security_knowledge",
        top_k=5,
        filters={"cwe_id": "89", "language": "Python"},
    )

    assert len(results) == 1
    assert results[0].document_id == "owasp-sqli-py"
    assert results[0].cwe_id == "CWE-89"
    assert results[0].language == "python"
    assert embedder.embedded_queries == ["SQL injection parameterized query"]


def test_end_to_end_rag_tool_and_research_agent_with_qdrant_retriever(
    populated_retriever: tuple[QdrantSecurityRetriever, DeterministicFakeEmbedder, QdrantVectorStore],
) -> None:
    retriever, _, _ = populated_retriever
    rag_tool = RAGTool(retriever=retriever)
    research_agent = ResearchAgent(rag_tool=rag_tool)

    # Go vulnerability has no Go-specific doc in Qdrant -> ResearchAgent + RAGTool
    # automatically fall back to language-agnostic CWE-89 guidance in Qdrant!
    result = research_agent.research(
        {
            "vulnerability_id": "vuln-go-sqli",
            "title": "Formatted SQL Query",
            "cwe_id": "CWE-89",
            "file_path": "internal/db/users.go",
            "description": "User input concatenated into SQL query.",
        }
    )

    assert result.inferred_language == "go"
    assert result.fallback_stage == "without_language"
    assert result.total_retrieved == 2
    assert {doc.document_id for doc in result.documents} == {
        "owasp-sqli-py",
        "owasp-sqli-general",
    }
    assert "UNTRUSTED SECURITY REFERENCE MATERIAL" in result.formatted_context


# ---------------------------------------------------------
# Missing Collection, Validation & Error Wrapping Tests
# ---------------------------------------------------------


def test_missing_collection_raises_or_returns_empty_based_on_flag() -> None:
    embedder = DeterministicFakeEmbedder()
    empty_store = QdrantVectorStore(
        collection_name="nonexistent_kb",
        in_memory=True,
    )
    try:
        strict_retriever = QdrantSecurityRetriever(
            embedding_provider=embedder,
            vector_store=empty_store,
            ignore_missing_collection=False,
        )
        with pytest.raises(RetrieverCollectionNotFoundError, match="does not exist"):
            strict_retriever.search(
                query="SQL injection",
                collection_name="nonexistent_kb",
                top_k=3,
                filters={},
            )

        # Must not waste an embedding API call when collection is missing.
        assert embedder.embedded_queries == []

        lenient_retriever = QdrantSecurityRetriever(
            embedding_provider=embedder,
            vector_store=empty_store,
            ignore_missing_collection=True,
        )
        assert (
            lenient_retriever.search(
                query="SQL injection",
                collection_name="nonexistent_kb",
                top_k=3,
                filters={},
            )
            == []
        )
    finally:
        empty_store.close()


def test_validation_rejects_bad_inputs_before_calling_embedder(
    populated_retriever: tuple[QdrantSecurityRetriever, DeterministicFakeEmbedder, QdrantVectorStore],
) -> None:
    retriever, embedder, _ = populated_retriever

    with pytest.raises(RetrieverValidationError, match="Search query cannot be empty"):
        retriever.search(
            query="   ",
            collection_name="security_knowledge",
            top_k=5,
            filters={},
        )

    with pytest.raises(RetrieverValidationError, match="top_k"):
        retriever.search(
            query="SQL injection",
            collection_name="security_knowledge",
            top_k=0,
            filters={},
        )

    with pytest.raises(RetrieverValidationError, match="Unsupported RAG metadata filter"):
        retriever.search(
            query="SQL injection",
            collection_name="security_knowledge",
            top_k=5,
            filters={"invalid_key": "value"},
        )

    assert embedder.embedded_queries == []


def test_embedding_error_is_wrapped_in_retriever_execution_error() -> None:
    embedder = DeterministicFakeEmbedder(
        error_on_query=EmbeddingExecutionError("Cohere API unavailable")
    )
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        store.ensure_collection(vector_size=4)
        retriever = QdrantSecurityRetriever(
            embedding_provider=embedder,
            vector_store=store,
        )

        with pytest.raises(RetrieverExecutionError, match="Cohere API unavailable"):
            retriever.search(
                query="SQL injection",
                collection_name="security_knowledge",
                top_k=3,
                filters={},
            )
    finally:
        store.close()


def test_invalid_retriever_configuration_raises() -> None:
    with pytest.raises(RetrieverConfigurationError):
        QdrantSecurityRetriever(
            embedding_provider=DeterministicFakeEmbedder(),
            vector_store=QdrantVectorStore(in_memory=True),
            default_score_threshold=float("nan"),
        )