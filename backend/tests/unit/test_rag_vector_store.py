import uuid

import pytest

from app.rag.metadata import ChunkPayload, DocumentMetadata
from app.rag.vector_store import (
    QdrantVectorStore,
    VectorStoreConfigurationError,
    VectorStoreConnectionError,
    VectorStoreValidationError,
)


def _make_chunk(
    *,
    doc_id: str,
    title: str,
    cwe_id: str,
    language: str | None,
    category: str = "OWASP",
    source: str = "OWASP Cheat Sheet Series",
    content: str,
    chunk_index: int = 0,
    total_chunks: int = 1,
) -> ChunkPayload:
    meta = DocumentMetadata(
        document_id=doc_id,
        source=source,
        title=title,
        category=category,
        cwe_id=cwe_id,
        language=language,
        version="2024.1",
    )
    return ChunkPayload.from_metadata(
        metadata=meta,
        content=content,
        chunk_index=chunk_index,
        total_chunks=total_chunks,
    )


@pytest.fixture
def memory_store() -> QdrantVectorStore:
    store = QdrantVectorStore(
        collection_name="test_security_knowledge",
        in_memory=True,
        upsert_batch_size=2,
    )
    yield store
    store.close()


# ---------------------------------------------------------
# In-Memory Real Qdrant Engine Tests
# ---------------------------------------------------------


def test_ensure_collection_idempotent_and_enforces_dimension_consistency(
    memory_store: QdrantVectorStore,
) -> None:
    assert memory_store.health_check() is True
    assert memory_store.collection_exists() is False

    created = memory_store.ensure_collection(vector_size=4, distance="cosine")
    assert created.exists is True
    assert created.vector_size == 4
    assert created.distance == "cosine"
    assert created.points_count == 0

    # Repeated ensure with matching size succeeds cleanly.
    again = memory_store.ensure_collection(vector_size=4)
    assert again.exists is True

    # Mismatched vector dimension must raise VectorStoreValidationError.
    with pytest.raises(VectorStoreValidationError, match="conflicts with requested"):
        memory_store.ensure_collection(vector_size=8)


def test_upsert_search_filtering_idempotency_and_delete_by_document(
    memory_store: QdrantVectorStore,
) -> None:
    memory_store.ensure_collection(vector_size=4)

    sqli_py = _make_chunk(
        doc_id="owasp-sqli-py",
        title="SQL Injection Prevention in Python",
        cwe_id="CWE-89",
        language="python",
        content="Use parameterized DB-API queries with placeholders.",
    )
    sqli_js = _make_chunk(
        doc_id="owasp-sqli-js",
        title="SQL Injection Prevention in Node.js",
        cwe_id="CWE-89",
        language="javascript",
        content="Use prepared statements in pg or mysql2.",
    )
    xss_ts = _make_chunk(
        doc_id="owasp-xss-ts",
        title="XSS Prevention in TypeScript",
        cwe_id="CWE-79",
        language="typescript",
        category="SECURE_CODING",
        source="Secure Coding Guidelines",
        content="Avoid dangerouslySetInnerHTML and encode untrusted text.",
    )

    vectors = [
        [1.0, 0.0, 0.0, 0.0],  # sqli_py
        [0.9, 0.1, 0.0, 0.0],  # sqli_js
        [0.0, 0.0, 1.0, 0.0],  # xss_ts
    ]

    # 3 chunks with batch_size=2 -> 2 batches
    upsert_res = memory_store.upsert_chunks([sqli_py, sqli_js, xss_ts], vectors)
    assert upsert_res.upserted_count == 3
    assert upsert_res.batches == 2
    assert memory_store.get_collection_summary().points_count == 3

    # Re-upserting the exact same chunks must be idempotent (still 3 points, not 6).
    memory_store.upsert_chunks([sqli_py, sqli_js, xss_ts], vectors)
    assert memory_store.get_collection_summary().points_count == 3

    # Unfiltered search closest to SQLi Python vector
    hits = memory_store.search([1.0, 0.0, 0.0, 0.0], top_k=2)
    assert len(hits) == 2
    assert hits[0].payload.document_id == "owasp-sqli-py"
    assert hits[0].score >= hits[1].score

    # Bridge match cleanly to RAGTool's RetrievedDocument
    doc = hits[0].to_retrieved_document()
    assert doc.document_id == "owasp-sqli-py"
    assert doc.cwe_id == "CWE-89"
    assert doc.language == "python"

    # Metadata-filtered search (CWE-89 + javascript)
    filtered_hits = memory_store.search(
        [1.0, 0.0, 0.0, 0.0],
        top_k=5,
        filters={"cwe_id": "89", "language": "JavaScript"},
    )
    assert len(filtered_hits) == 1
    assert filtered_hits[0].payload.document_id == "owasp-sqli-js"

    # Delete only owasp-sqli-js by document_id
    memory_store.delete_by_document_id("owasp-sqli-js")
    assert memory_store.get_collection_summary().points_count == 2

    after_delete = memory_store.search(
        [1.0, 0.0, 0.0, 0.0],
        top_k=5,
        filters={"cwe_id": "CWE-89", "language": "javascript"},
    )
    assert after_delete == []

    # Delete entire collection
    assert memory_store.delete_collection() is True
    assert memory_store.collection_exists() is False


# ---------------------------------------------------------
# Validation & Configuration Error Tests
# ---------------------------------------------------------


def test_upsert_and_search_validate_inputs_strictly(
    memory_store: QdrantVectorStore,
) -> None:
    memory_store.ensure_collection(vector_size=4)
    chunk = _make_chunk(
        doc_id="doc-1",
        title="Guide",
        cwe_id="CWE-89",
        language="python",
        content="Use bind parameters.",
    )

    with pytest.raises(VectorStoreValidationError, match="does not match vectors count"):
        memory_store.upsert_chunks([chunk], [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]])

    with pytest.raises(VectorStoreValidationError, match="finite floats"):
        memory_store.upsert_chunks([chunk], [[1.0, float("nan"), 0.0, 0.0]])

    with pytest.raises(VectorStoreValidationError, match="Unsupported RAG metadata filter"):
        memory_store.search([1.0, 0.0, 0.0, 0.0], filters={"content": "hack"})

    with pytest.raises(VectorStoreValidationError, match="top_k"):
        memory_store.search([1.0, 0.0, 0.0, 0.0], top_k=0)


def test_invalid_vector_store_configuration_raises() -> None:
    with pytest.raises(VectorStoreValidationError):
        QdrantVectorStore(collection_name="bad name!", in_memory=True)

    with pytest.raises(VectorStoreConfigurationError):
        QdrantVectorStore(url="ftp://localhost:6333")

    with pytest.raises(VectorStoreConfigurationError):
        QdrantVectorStore(in_memory=True, local_path="./tmp_qdrant")

    with pytest.raises(VectorStoreConfigurationError):
        QdrantVectorStore(upsert_batch_size=0, in_memory=True)


# ---------------------------------------------------------
# Live Local Docker Qdrant Integration Smoke Test
# ---------------------------------------------------------


def test_live_local_docker_qdrant_smoke_if_running() -> None:
    """
    Verify real connectivity, payload indexing, upsert, filtered search,
    and cleanup against local Docker Qdrant (http://localhost:6333).

    Automatically skips if local Qdrant server is not currently running.
    """
    temp_collection = f"codeguard_smoke_{uuid.uuid4().hex[:8]}"
    store = QdrantVectorStore(
        url="http://localhost:6333",
        collection_name=temp_collection,
        timeout_seconds=5.0,
    )
    try:
        try:
            store.health_check()
        except VectorStoreConnectionError:
            pytest.skip("Local Docker Qdrant server is not reachable on localhost:6333.")

        summary = store.ensure_collection(vector_size=4, create_payload_indexes=True)
        assert summary.exists is True
        assert summary.vector_size == 4

        chunk = _make_chunk(
            doc_id="smoke-cwe-89",
            title="Live Smoke SQLi Guide",
            cwe_id="CWE-89",
            language="python",
            content="Always parameterize SQL queries against PostgreSQL.",
        )
        store.upsert_chunks([chunk], [[0.5, 0.5, 0.5, 0.5]])

        hits = store.search(
            [0.5, 0.5, 0.5, 0.5],
            top_k=3,
            filters={"cwe_id": "CWE-89", "language": "python"},
        )
        assert len(hits) == 1
        assert hits[0].payload.document_id == "smoke-cwe-89"
    finally:
        try:
            store.delete_collection(temp_collection)
        except Exception:
            pass
        store.close()

    