from collections.abc import Sequence
import json
from pathlib import Path

import pytest

from app.agents.research_agent import ResearchAgent
from app.rag.chunking import DocumentChunker
from app.rag.embeddings import EmbeddingExecutionError, EmbeddingModelSpec
from app.rag.ingestion import (
    IngestionConfigurationError,
    IngestionExecutionError,
    SecurityKnowledgeIngestionPipeline,
    create_ingestion_pipeline,
)
from app.rag.retriever import QdrantSecurityRetriever
from app.rag.vector_store import QdrantVectorStore
from app.tools.rag_tool import RAGTool


class DeterministicFakeEmbedder:
    """Deterministic 4D embedder double implementing EmbeddingProvider."""

    def __init__(
        self,
        *,
        error_on_documents: Exception | None = None,
    ) -> None:
        self._error_on_documents = error_on_documents
        self.document_calls: list[list[str]] = []
        self.query_calls: list[str] = []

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
        self.document_calls.append(list(texts))
        if self._error_on_documents is not None:
            raise self._error_on_documents
        return [self._vectorize(t) for t in texts]

    def embed_query(self, query: str) -> list[float]:
        self.query_calls.append(query)
        return self._vectorize(query)

    @staticmethod
    def _vectorize(text: str) -> list[float]:
        lower = text.lower()
        return [
            1.0 if ("sql" in lower or "cwe-89" in lower or "parameterized" in lower) else 0.0,
            1.0 if ("xss" in lower or "cwe-79" in lower or "escape" in lower) else 0.0,
            1.0 if ("ssrf" in lower or "cwe-918" in lower) else 0.0,
            0.25,
        ]


@pytest.fixture
def knowledge_base_dir(tmp_path: Path) -> Path:
    kb = tmp_path / "data" / "security_knowledge"
    (kb / "owasp").mkdir(parents=True)
    (kb / "cwe").mkdir(parents=True)

    (kb / "owasp" / "sqli_python.md").write_text(
        "---\n"
        "document_id: owasp-sqli-py\n"
        "source: OWASP Cheat Sheet Series\n"
        "title: SQL Injection Prevention in Python\n"
        "category: OWASP\n"
        "cwe_id: CWE-89\n"
        "language: python\n"
        "version: 2024.1\n"
        "reference_url: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html\n"
        "---\n"
        "# SQL Injection Prevention\n\n"
        "Always use parameterized queries with DB-API placeholders.\n\n"
        "## Safe Example\n\n"
        "```python\n"
        'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
        "```\n",
        encoding="utf-8",
    )

    (kb / "cwe" / "xss_and_ssrf.json").write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "document_id": "cwe-79-ts",
                        "title": "Cross-Site Scripting Prevention",
                        "cwe_id": "CWE-79",
                        "language": "typescript",
                        "content": "Escape untrusted HTML output and avoid raw innerHTML.",
                    },
                    {
                        "document_id": "cwe-918-general",
                        "title": "Server-Side Request Forgery Prevention",
                        "cwe_id": "CWE-918",
                        "content": "Block localhost, private IP ranges, and link-local addresses.",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    return kb


# ---------------------------------------------------------
# Full Ingestion -> Retrieval -> ResearchAgent E2E Tests
# ---------------------------------------------------------


def test_full_directory_ingestion_and_end_to_end_research_retrieval(
    knowledge_base_dir: Path,
) -> None:
    embedder = DeterministicFakeEmbedder()
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        pipeline = create_ingestion_pipeline(
            embedding_provider=embedder,
            vector_store=store,
            chunker=DocumentChunker(chunk_size=300, chunk_overlap=30),
        )

        result = pipeline.ingest_directory(knowledge_base_dir)

        assert result.dry_run is False
        assert result.loaded_files_count == 2
        assert result.documents_count == 3
        assert result.chunks_count >= 3
        assert result.upserted_count == result.chunks_count
        assert result.vector_size == 4
        assert result.issues == []
        assert store.get_collection_summary().points_count == result.upserted_count

        # Wire directly into QdrantSecurityRetriever -> RAGTool -> ResearchAgent!
        retriever = QdrantSecurityRetriever(
            embedding_provider=embedder,
            vector_store=store,
        )
        research_agent = ResearchAgent(rag_tool=RAGTool(retriever=retriever))

        research_out = research_agent.research(
            {
                "vulnerability_id": "vuln-sqli-1",
                "title": "Formatted SQL Query",
                "cwe_id": "CWE-89",
                "file_path": "app/db.py",
                "description": "User input interpolated directly into SQL string.",
            }
        )

        assert research_out.total_retrieved >= 1
        assert research_out.documents[0].document_id == "owasp-sqli-py"
        assert research_out.sources[0].source == "OWASP Cheat Sheet Series"
    finally:
        store.close()


def test_replace_existing_documents_removes_stale_chunks_and_recreate_wipes_all(
    tmp_path: Path,
) -> None:
    kb = tmp_path / "kb"
    kb.mkdir()
    guide = kb / "guide.md"

    # Initial version spans multiple chunks.
    guide.write_text(
        "---\n"
        "document_id: guide-evolving\n"
        "title: Evolving Security Guide\n"
        "category: OWASP\n"
        "cwe_id: CWE-89\n"
        "language: python\n"
        "---\n"
        + "\n\n".join(
            f"Section {i}: Always parameterize SQL statements safely."
            for i in range(10)
        ),
        encoding="utf-8",
    )

    embedder = DeterministicFakeEmbedder()
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        pipeline = SecurityKnowledgeIngestionPipeline(
            embedding_provider=embedder,
            vector_store=store,
            chunker=DocumentChunker(chunk_size=150, chunk_overlap=20),
        )

        first = pipeline.ingest_directory(kb)
        assert first.chunks_count >= 3
        assert store.get_collection_summary().points_count == first.chunks_count

        # Updated version shrinks to 1 single chunk.
        guide.write_text(
            "---\n"
            "document_id: guide-evolving\n"
            "title: Evolving Security Guide\n"
            "category: OWASP\n"
            "cwe_id: CWE-89\n"
            "language: python\n"
            "---\n"
            "Use parameterized queries exclusively.\n",
            encoding="utf-8",
        )

        second = pipeline.ingest_directory(kb, replace_existing_documents=True)
        assert second.chunks_count == 1
        # Stale chunks from the first run must have been deleted!
        assert store.get_collection_summary().points_count == 1

        # Add an extra file, then test recreate_collection=True after deleting it.
        extra = kb / "extra.md"
        extra.write_text(
            "# Extra Guide\nValidate all external URLs against SSRF.\n",
            encoding="utf-8",
        )
        third = pipeline.ingest_directory(kb)
        assert third.documents_count == 2
        assert store.get_collection_summary().points_count == 2

        extra.unlink()
        recreated = pipeline.ingest_directory(kb, recreate_collection=True)
        assert recreated.recreated_collection is True
        assert recreated.documents_count == 1
        assert store.get_collection_summary().points_count == 1
    finally:
        store.close()


def test_dry_run_validates_loading_and_chunking_without_embedding_or_indexing(
    knowledge_base_dir: Path,
) -> None:
    embedder = DeterministicFakeEmbedder(
        error_on_documents=AssertionError("Embedder must not be called in dry_run")
    )
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        pipeline = SecurityKnowledgeIngestionPipeline(
            embedding_provider=embedder,
            vector_store=store,
        )

        result = pipeline.ingest_directory(knowledge_base_dir, dry_run=True)

        assert result.dry_run is True
        assert result.documents_count == 3
        assert result.chunks_count >= 3
        assert result.upserted_count == 0
        assert store.collection_exists() is False
    finally:
        store.close()


def test_ingest_single_file_indexes_cleanly(knowledge_base_dir: Path) -> None:
    embedder = DeterministicFakeEmbedder()
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        pipeline = SecurityKnowledgeIngestionPipeline(
            embedding_provider=embedder,
            vector_store=store,
        )

        result = pipeline.ingest_file(
            knowledge_base_dir / "owasp" / "sqli_python.md",
            knowledge_root=knowledge_base_dir,
        )

        assert result.loaded_files_count == 1
        assert result.documents_count == 1
        assert result.upserted_count >= 1
    finally:
        store.close()


# ---------------------------------------------------------
# Error Handling & Configuration Tests
# ---------------------------------------------------------


def test_mixed_directory_collects_loading_issues_and_indexes_valid_docs(
    tmp_path: Path,
) -> None:
    kb = tmp_path / "mixed_kb"
    kb.mkdir()
    (kb / "valid.md").write_text(
        "# Valid SQLi Guide\nUse parameterized SQL queries everywhere.\n",
        encoding="utf-8",
    )
    (kb / "corrupt.json").write_text("{broken json", encoding="utf-8")

    embedder = DeterministicFakeEmbedder()
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        pipeline = SecurityKnowledgeIngestionPipeline(
            embedding_provider=embedder,
            vector_store=store,
        )

        result = pipeline.ingest_directory(kb, fail_fast=False)
        assert result.documents_count == 1
        assert result.upserted_count == 1
        assert len(result.issues) == 1
        assert result.issues[0].stage == "loading"
        assert result.issues[0].source_path == "corrupt.json"

        with pytest.raises(IngestionExecutionError):
            pipeline.ingest_directory(kb, fail_fast=True)
    finally:
        store.close()


def test_embedding_failure_wraps_in_ingestion_execution_error(
    knowledge_base_dir: Path,
) -> None:
    embedder = DeterministicFakeEmbedder(
        error_on_documents=EmbeddingExecutionError("Cohere quota exceeded")
    )
    store = QdrantVectorStore(collection_name="security_knowledge", in_memory=True)
    try:
        pipeline = SecurityKnowledgeIngestionPipeline(
            embedding_provider=embedder,
            vector_store=store,
        )

        with pytest.raises(IngestionExecutionError, match="Cohere quota exceeded"):
            pipeline.ingest_directory(knowledge_base_dir)
    finally:
        store.close()


def test_invalid_ingestion_pipeline_configuration_raises() -> None:
    with pytest.raises(IngestionConfigurationError):
        SecurityKnowledgeIngestionPipeline(distance="manhattan")  # type: ignore[arg-type]
        