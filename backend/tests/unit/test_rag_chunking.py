import pytest

from app.rag.chunking import (
    ChunkingConfigurationError,
    DocumentChunker,
)
from app.rag.document_loader import LoadedDocument
from app.rag.metadata import DocumentMetadata, compute_content_sha256


def _make_loaded_doc(
    content: str,
    *,
    file_format: str = "markdown",
    doc_id: str = "owasp-sqli-py",
) -> LoadedDocument:
    meta = DocumentMetadata(
        document_id=doc_id,
        source="OWASP Cheat Sheet Series",
        title="SQL Injection Prevention",
        category="OWASP",
        cwe_id="CWE-89",
        language="python",
        version="2024.1",
    )
    return LoadedDocument(
        metadata=meta,
        content=content,
        content_sha256=compute_content_sha256(content),
        char_count=len(content),
        file_format=file_format,
    )


# ---------------------------------------------------------
# Markdown Structure & Code Block Preservation Tests
# ---------------------------------------------------------


def test_chunk_markdown_preserves_heading_hierarchy_and_ignores_code_comments() -> None:
    md_content = (
        "# SQL Injection\n\n"
        "SQL injection occurs when untrusted user input is concatenated into a query.\n\n"
        "## Parameterized Queries\n\n"
        "Use DB-API placeholders instead of f-strings or string concatenation.\n\n"
        "### Python Example\n\n"
        "```python\n"
        "# This Python comment must NOT split the section as a heading\n"
        'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
        "```"
    )
    doc = _make_loaded_doc(md_content, file_format="markdown")
    chunker = DocumentChunker(chunk_size=500, chunk_overlap=50)

    chunks = chunker.chunk_document(doc)

    assert len(chunks) == 3
    assert chunks[0].section_heading == "SQL Injection"
    assert chunks[1].section_heading == "SQL Injection > Parameterized Queries"
    assert chunks[2].section_heading == "SQL Injection > Parameterized Queries > Python Example"
    assert "# This Python comment must NOT split" in chunks[2].content
    assert "```python" in chunks[2].content
    assert all(c.total_chunks == 3 for c in chunks)
    assert [c.chunk_index for c in chunks] == [0, 1, 2]


def test_chunk_document_is_deterministic_with_unique_point_ids() -> None:
    content = "\n\n".join(
        f"Paragraph {i}: Validate and parameterize all external query inputs safely."
        for i in range(10)
    )
    doc = _make_loaded_doc(content, file_format="text")
    chunker = DocumentChunker(chunk_size=220, chunk_overlap=40)

    first_run = chunker.chunk_document(doc)
    second_run = chunker.chunk_document(doc)

    assert len(first_run) > 1
    assert [c.chunk_id for c in first_run] == [c.chunk_id for c in second_run]
    assert [c.point_id for c in first_run] == [c.point_id for c in second_run]
    assert len({c.point_id for c in first_run}) == len(first_run)
    assert all(len(c.content) <= 220 for c in first_run)
    assert all(c.section_heading is None for c in first_run)


def test_chunking_applies_overlap_between_adjacent_chunks() -> None:
    paragraphs = [
        "Alpha paragraph explaining input validation rules for web endpoints.",
        "Beta paragraph describing parameterized SQL query construction safely.",
        "Gamma paragraph covering strict allowlist validation for table identifiers.",
        "Delta paragraph summarizing least-privilege database user accounts.",
    ]
    doc = _make_loaded_doc("\n\n".join(paragraphs), file_format="text")
    chunker = DocumentChunker(chunk_size=160, chunk_overlap=45, min_chunk_chars=20)

    chunks = chunker.chunk_document(doc)

    assert len(chunks) >= 3
    assert all(len(c.content) <= 160 for c in chunks)
    # Adjacent chunks should share trailing overlap tokens.
    tail_word = chunks[0].content.split()[-1]
    assert tail_word in chunks[1].content


def test_chunk_oversized_unbroken_text_and_large_code_block_respects_limit() -> None:
    unbroken = "A" * 450
    doc_unbroken = _make_loaded_doc(unbroken, file_format="text", doc_id="doc-unbroken")

    chunker = DocumentChunker(chunk_size=120, chunk_overlap=20)
    chunks = chunker.chunk_document(doc_unbroken)

    assert len(chunks) >= 4
    assert all(len(c.content) <= 120 for c in chunks)

    long_code = "```python\n" + "\n".join(f"x_{i} = {i}" for i in range(40)) + "\n```"
    doc_code = _make_loaded_doc(long_code, file_format="markdown", doc_id="doc-code")
    code_chunks = chunker.chunk_document(doc_code)

    assert len(code_chunks) > 1
    assert all(len(c.content) <= 120 for c in code_chunks)


def test_chunk_documents_batch_summary() -> None:
    doc1 = _make_loaded_doc("# Title One\n\nShort remediation guidance for SQLi.", doc_id="doc-1")
    doc2 = _make_loaded_doc(
        "# Title Two\n\n" + "\n\n".join(f"Guideline {i} about safe output encoding." for i in range(8)),
        doc_id="doc-2",
    )

    chunker = DocumentChunker(chunk_size=180, chunk_overlap=30)
    result = chunker.chunk_documents([doc1, doc2])

    assert result.total_documents == 2
    assert result.total_chunks == len(result.chunks)
    assert result.total_chunks >= 3
    assert result.avg_chunk_chars > 0.0
    assert {c.document_id for c in result.chunks} == {"doc-1", "doc-2"}


def test_heading_only_markdown_document_still_produces_valid_chunk() -> None:
    doc = _make_loaded_doc("# Security Checklist", file_format="markdown")
    chunker = DocumentChunker(chunk_size=200, chunk_overlap=20)

    chunks = chunker.chunk_document(doc)

    assert len(chunks) == 1
    assert chunks[0].section_heading == "Security Checklist"
    assert chunks[0].content == "Security Checklist"


# ---------------------------------------------------------
# Configuration Validation Tests
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"chunk_size": 50},
        {"chunk_size": 200, "chunk_overlap": -1},
        {"chunk_size": 200, "chunk_overlap": 200},
        {"chunk_size": 200, "min_chunk_chars": 0},
        {"chunk_size": 200, "min_chunk_chars": 250},
    ],
)
def test_invalid_chunker_configuration_raises(kwargs: dict[str, int]) -> None:
    with pytest.raises(ChunkingConfigurationError):
        DocumentChunker(**kwargs)

