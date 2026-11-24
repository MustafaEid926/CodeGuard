import uuid

from pydantic import ValidationError
import pytest

from app.rag.metadata import (
    ChunkPayload,
    DocumentMetadata,
    MetadataValidationError,
    build_deterministic_chunk_id,
    build_deterministic_document_id,
    generate_point_id,
    validate_metadata_filters,
)


# ---------------------------------------------------------
# DocumentMetadata Validation & Normalization Tests
# ---------------------------------------------------------


def test_document_metadata_normalizes_fields() -> None:
    meta = DocumentMetadata(
        document_id="owasp-sqli-python",
        source="OWASP Cheat Sheet Series",
        title="  SQL Injection Prevention  ",
        category="owasp",
        cwe_id="89",
        language=" Python ",
        version="2024.1",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        tags=["SQLi", " Injection ", "sqli"],
        source_path="./owasp/sqli_python.md",
    )

    assert meta.category == "OWASP"
    assert meta.cwe_id == "CWE-89"
    assert meta.language == "python"
    assert meta.title == "SQL Injection Prevention"
    assert meta.tags == ["sqli", "injection"]
    assert meta.source_path == "owasp/sqli_python.md"


@pytest.mark.parametrize(
    "field_overrides",
    [
        {"document_id": "bad id with spaces!"},
        {"cwe_id": "CWE-notanumber"},
        {"reference_url": "javascript:alert(1)"},
        {"reference_url": "file:///etc/passwd"},
        {"source_path": "../../etc/passwd"},
        {"source_path": "/abs/path.md"},
        {"category": "   "},
        {"source": "bad; source"},
    ],
)
def test_document_metadata_rejects_invalid_or_unsafe_values(
    field_overrides: dict[str, object],
) -> None:
    base: dict[str, object] = {
        "document_id": "doc-001",
        "source": "OWASP",
        "title": "Valid Title",
        "category": "OWASP",
    }
    base.update(field_overrides)

    with pytest.raises((ValidationError, MetadataValidationError)):
        DocumentMetadata.model_validate(base)


# ---------------------------------------------------------
# ChunkPayload & Deterministic ID Tests
# ---------------------------------------------------------


def test_chunk_payload_from_metadata_builds_deterministic_point_id_and_bridges_rag_tool() -> None:
    meta = DocumentMetadata(
        document_id="owasp-sqli-py",
        source="OWASP Cheat Sheet Series",
        title="SQL Injection Prevention",
        category="owasp",
        cwe_id="cwe-89",
        language="Python",
        version="2024.1",
        reference_url="https://owasp.org/www-community/attacks/SQL_Injection",
    )

    payload_a = ChunkPayload.from_metadata(
        metadata=meta,
        content="Use parameterized queries with DB-API placeholders.",
        chunk_index=0,
        total_chunks=2,
        section_heading="Parameterized Queries",
    )
    payload_b = ChunkPayload.from_metadata(
        metadata=meta,
        content="Use parameterized queries with DB-API placeholders.",
        chunk_index=0,
        total_chunks=2,
    )

    assert payload_a.chunk_id == payload_b.chunk_id
    assert payload_a.point_id == payload_b.point_id
    # Must be a valid UUID string required by Qdrant.
    parsed_uuid = uuid.UUID(payload_a.point_id)
    assert parsed_uuid.version == 5
    assert len(payload_a.content_sha256) == 64

    # Bridge directly to RAGTool's RetrievedDocument contract.
    retrieved = payload_a.to_retrieved_document(score=0.9123456)
    assert retrieved.document_id == "owasp-sqli-py"
    assert retrieved.cwe_id == "CWE-89"
    assert retrieved.language == "python"
    assert retrieved.score == 0.912346
    assert retrieved.chunk_id == payload_a.chunk_id


def test_chunk_payload_rejects_out_of_range_index_and_tampered_hash() -> None:
    meta = DocumentMetadata(
        document_id="doc-1",
        source="MITRE CWE",
        title="CWE-79",
        category="CWE",
    )

    with pytest.raises(ValidationError, match="chunk_index"):
        ChunkPayload.from_metadata(
            metadata=meta,
            content="Escape HTML output.",
            chunk_index=2,
            total_chunks=2,
        )

    with pytest.raises(ValidationError, match="content_sha256"):
        ChunkPayload(
            document_id="doc-1",
            chunk_id="doc-1:chunk-0000:abc",
            chunk_index=0,
            total_chunks=1,
            source="MITRE CWE",
            title="CWE-79",
            category="CWE",
            content="Escape HTML output.",
            content_sha256="0" * 64,
        )


def test_deterministic_id_helpers_are_stable() -> None:
    doc_id_1 = build_deterministic_document_id(
        source="OWASP",
        title="XSS Prevention",
        source_path="owasp/xss.md",
    )
    doc_id_2 = build_deterministic_document_id(
        source="OWASP",
        title="XSS Prevention",
        source_path="owasp/xss.md",
    )
    assert doc_id_1 == doc_id_2

    chunk_id = build_deterministic_chunk_id(
        document_id=doc_id_1,
        chunk_index=3,
        content="Encode untrusted output.",
    )
    assert chunk_id.startswith(f"{doc_id_1}:chunk-0003:")
    assert generate_point_id(doc_id_1, chunk_id) == generate_point_id(
        doc_id_1, chunk_id
    )


# ---------------------------------------------------------
# Filter Validation Tests
# ---------------------------------------------------------


def test_validate_metadata_filters_normalizes_allowed_keys() -> None:
    result = validate_metadata_filters(
        {
            "cwe_id": "89",
            "language": " Python ",
            "category": "secure coding",
            "source": "OWASP Cheat Sheet Series",
            "document_id": "owasp-sqli-py",
        }
    )

    assert result == {
        "cwe_id": "CWE-89",
        "language": "python",
        "category": "SECURE_CODING",
        "source": "OWASP Cheat Sheet Series",
        "document_id": "owasp-sqli-py",
    }


@pytest.mark.parametrize(
    "bad_filters",
    [
        {"unknown_field": "abc"},
        {"content": "secret"},
        {"cwe_id": "DROP TABLE"},
        {"language": "python; rm -rf /"},
        {"document_id": "bad id!"},
    ],
)
def test_validate_metadata_filters_blocks_unknown_or_invalid_filters(
    bad_filters: dict[str, object],
) -> None:
    with pytest.raises(MetadataValidationError):
        validate_metadata_filters(bad_filters)

