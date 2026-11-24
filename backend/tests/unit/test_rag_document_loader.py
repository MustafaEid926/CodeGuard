import json
from pathlib import Path

import pytest

from app.rag.document_loader import (
    DocumentLoaderConfigurationError,
    DocumentParseError,
    DocumentPathError,
    SecurityDocumentLoader,
    UnsupportedDocumentFormatError,
)


@pytest.fixture
def knowledge_dir(tmp_path: Path) -> Path:
    root = tmp_path / "security_knowledge"
    (root / "owasp").mkdir(parents=True)
    (root / "cwe").mkdir(parents=True)
    (root / "secure_coding").mkdir(parents=True)

    # 1) Markdown with frontmatter, CRLF, BOM, and extra blank lines
    (root / "owasp" / "sqli_python.md").write_bytes(
        (
            "\ufeff---\r\n"
            "document_id: owasp-sqli-py\r\n"
            "source: OWASP Cheat Sheet Series\r\n"
            "title: SQL Injection Prevention in Python\r\n"
            "category: owasp\r\n"
            "cwe_id: CWE-89\r\n"
            "language: Python\r\n"
            "version: 2024.1\r\n"
            "reference_url: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html\r\n"
            "tags: [sqli, database, owasp]\r\n"
            "---\r\n"
            "# SQL Injection Prevention   \r\n"
            "\r\n\r\n\r\n"
            "Always use parameterized queries with DB-API placeholders.\r\n"
        ).encode("utf-8")
    )

    # 2) Plain text with sidecar .meta.json
    (root / "secure_coding" / "xss_notes.txt").write_text(
        "Context-aware output encoding prevents Cross-Site Scripting in HTML templates.\n",
        encoding="utf-8",
    )
    (root / "secure_coding" / "xss_notes.meta.json").write_text(
        json.dumps(
            {
                "title": "Output Encoding for XSS",
                "cwe_id": "79",
                "language": "typescript",
                "tags": ["xss", "frontend"],
            }
        ),
        encoding="utf-8",
    )

    # 3) Multi-record JSON knowledge file
    (root / "cwe" / "top_cwes.json").write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "title": "CWE-78 OS Command Injection",
                        "cwe_id": "CWE-78",
                        "language": "python",
                        "content": "Avoid shell=True and pass explicit argument lists to subprocess.run.",
                    },
                    {
                        "title": "CWE-22 Path Traversal",
                        "cwe_id": "CWE-22",
                        "language": "python",
                        "content": "Resolve paths and verify candidate.is_relative_to(allowed_root).",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    # 4) Unsupported file format (should be skipped during directory scan)
    (root / "notes.pdf").write_bytes(b"%PDF-1.4 dummy")

    return root


# ---------------------------------------------------------
# Markdown, Text + Sidecar, JSON & Directory Loading Tests
# ---------------------------------------------------------


def test_load_markdown_with_frontmatter_cleans_and_normalizes(
    knowledge_dir: Path,
) -> None:
    loader = SecurityDocumentLoader()
    docs = loader.load_file(
        knowledge_dir / "owasp" / "sqli_python.md",
        knowledge_root=knowledge_dir,
    )

    assert len(docs) == 1
    doc = docs[0]
    assert doc.file_format == "markdown"
    assert doc.metadata.document_id == "owasp-sqli-py"
    assert doc.metadata.category == "OWASP"
    assert doc.metadata.cwe_id == "CWE-89"
    assert doc.metadata.language == "python"
    assert doc.metadata.source_path == "owasp/sqli_python.md"
    assert doc.metadata.tags == ["sqli", "database", "owasp"]
    assert "\r" not in doc.content
    assert "\ufeff" not in doc.content
    assert "\n\n\n" not in doc.content
    assert doc.content == (
        "# SQL Injection Prevention\n\n"
        "Always use parameterized queries with DB-API placeholders."
    )


def test_load_text_file_merges_sidecar_metadata_and_folder_hints(
    knowledge_dir: Path,
) -> None:
    loader = SecurityDocumentLoader()
    docs = loader.load_file(
        knowledge_dir / "secure_coding" / "xss_notes.txt",
        knowledge_root=knowledge_dir,
    )

    assert len(docs) == 1
    doc = docs[0]
    assert doc.file_format == "text"
    assert doc.metadata.title == "Output Encoding for XSS"
    assert doc.metadata.category == "SECURE_CODING"
    assert doc.metadata.source == "Secure Coding Guidelines"
    assert doc.metadata.cwe_id == "CWE-79"
    assert doc.metadata.language == "typescript"
    assert doc.metadata.tags == ["xss", "frontend"]


def test_load_directory_loads_all_supported_formats_deterministically(
    knowledge_dir: Path,
) -> None:
    loader = SecurityDocumentLoader()
    result = loader.load_directory(knowledge_dir)

    assert result.loaded_files_count == 3  # md + txt + json (sidecar not counted separately)
    assert result.total_documents == 4  # 1 md + 1 txt + 2 json records
    assert result.errors == []
    assert result.skipped_files == ["notes.pdf"]

    cwe_ids = {doc.metadata.cwe_id for doc in result.documents}
    assert cwe_ids == {"CWE-89", "CWE-79", "CWE-78", "CWE-22"}

    # All document IDs must be unique even across multi-record JSON files.
    doc_ids = [doc.metadata.document_id for doc in result.documents]
    assert len(doc_ids) == len(set(doc_ids))


def test_markdown_without_frontmatter_infers_h1_title_and_cwe(
    tmp_path: Path,
) -> None:
    root = tmp_path / "kb"
    (root / "cwe").mkdir(parents=True)
    doc_path = root / "cwe" / "cwe-918_ssrf.md"
    doc_path.write_text(
        "# Preventing SSRF (CWE-918)\n\n"
        "Block private IP ranges, loopback, and link-local addresses.\n",
        encoding="utf-8",
    )

    loader = SecurityDocumentLoader()
    docs = loader.load_file(doc_path, knowledge_root=root)

    assert docs[0].metadata.title == "Preventing SSRF (CWE-918)"
    assert docs[0].metadata.category == "CWE"
    assert docs[0].metadata.source == "MITRE CWE"
    assert docs[0].metadata.cwe_id == "CWE-918"


def test_multiline_yaml_list_frontmatter_supported(tmp_path: Path) -> None:
    doc_path = tmp_path / "guide.md"
    doc_path.write_text(
        "---\n"
        "title: Secure JWT Handling\n"
        "category: OWASP\n"
        "tags:\n"
        "  - jwt\n"
        "  - auth\n"
        "---\n"
        "Always validate JWT algorithms explicitly and reject 'none'.\n",
        encoding="utf-8",
    )

    loader = SecurityDocumentLoader()
    docs = loader.load_file(doc_path)

    assert docs[0].metadata.tags == ["jwt", "auth"]
    assert docs[0].metadata.title == "Secure JWT Handling"


# ---------------------------------------------------------
# Security, Boundary & Error Handling Tests
# ---------------------------------------------------------


def test_load_file_blocks_escape_outside_knowledge_root(
    knowledge_dir: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.md"
    outside.write_text("# Secret\nThis file sits outside knowledge root.\n", encoding="utf-8")

    loader = SecurityDocumentLoader()
    with pytest.raises(DocumentPathError, match="escapes knowledge root"):
        loader.load_file(outside, knowledge_root=knowledge_dir)


def test_load_file_rejects_binary_oversized_and_unsupported_files(
    tmp_path: Path,
) -> None:
    binary_txt = tmp_path / "blob.txt"
    binary_txt.write_bytes(b"hello\x00world" * 5)

    oversized_txt = tmp_path / "big.txt"
    oversized_txt.write_text("A" * 500, encoding="utf-8")

    unsupported = tmp_path / "doc.docx"
    unsupported.write_text("fake docx", encoding="utf-8")

    loader = SecurityDocumentLoader(max_file_size_bytes=200)

    with pytest.raises(DocumentParseError, match="Binary file"):
        loader.load_file(binary_txt)

    with pytest.raises(DocumentParseError, match="exceeds limit"):
        loader.load_file(oversized_txt)

    with pytest.raises(UnsupportedDocumentFormatError):
        loader.load_file(unsupported)


def test_load_directory_collects_bad_file_errors_unless_fail_fast(
    tmp_path: Path,
) -> None:
    root = tmp_path / "mixed_kb"
    root.mkdir()
    (root / "good.md").write_text(
        "# Good Guide\nValidate all untrusted inputs before use.\n",
        encoding="utf-8",
    )
    (root / "broken.json").write_text("{invalid json", encoding="utf-8")

    loader = SecurityDocumentLoader()
    result = loader.load_directory(root, fail_fast=False)

    assert result.loaded_files_count == 1
    assert result.total_documents == 1
    assert len(result.errors) == 1
    assert result.errors[0].file_path == "broken.json"

    with pytest.raises(DocumentParseError):
        loader.load_directory(root, fail_fast=True)


def test_invalid_loader_configuration_raises() -> None:
    with pytest.raises(DocumentLoaderConfigurationError):
        SecurityDocumentLoader(max_file_size_bytes=0)

    with pytest.raises(DocumentLoaderConfigurationError):
        SecurityDocumentLoader(min_content_chars=0)
