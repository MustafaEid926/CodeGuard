from collections.abc import Mapping
import json
import os
from pathlib import Path
import re
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

from app.rag.metadata import (
    CATEGORY_ALIASES,
    CONTROL_CHARS_PATTERN,
    DocumentMetadata,
    MetadataValidationError,
    build_deterministic_document_id,
    compute_content_sha256,
    normalize_cwe_id,
)


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

SUPPORTED_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".md", ".markdown", ".txt", ".json"}
)
SIDECAR_METADATA_SUFFIX: Final[str] = ".meta.json"
DEFAULT_MAX_FILE_SIZE_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MB
DEFAULT_MIN_CONTENT_CHARS: Final[int] = 10

CATEGORY_TO_DEFAULT_SOURCE: Final[dict[str, str]] = {
    "OWASP": "OWASP Documentation",
    "CWE": "MITRE CWE",
    "SECURE_CODING": "Secure Coding Guidelines",
    "LANGUAGE_DOCS": "Official Language Security Documentation",
    "ENGINEERING_REFERENCE": "Security Engineering Reference",
    "REFERENCE": "Security Knowledge Base",
}

MARKDOWN_H1_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^\s*#\s+(.+?)\s*$",
    re.MULTILINE,
)
CWE_IN_TEXT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(CWE-\d{1,6})\b",
    re.IGNORECASE,
)
EXCESSIVE_NEWLINES_PATTERN: Final[re.Pattern[str]] = re.compile(r"\n{3,}")
TRAILING_SPACES_PATTERN: Final[re.Pattern[str]] = re.compile(r"[ \t]+$", re.MULTILINE)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class DocumentLoaderError(Exception):
    """Base exception for security knowledge document loading."""


class DocumentLoaderConfigurationError(DocumentLoaderError):
    """Raised when DocumentLoader is initialized with invalid limits."""


class DocumentPathError(DocumentLoaderError):
    """Raised when a document or root path is missing, symlinked, or escapes root."""


class UnsupportedDocumentFormatError(DocumentLoaderError):
    """Raised when a file format or structure is not supported."""


class DocumentParseError(DocumentLoaderError):
    """Raised when a document's text, frontmatter, JSON, or metadata is invalid."""


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class LoadedDocument(BaseModel):
    """
    A cleaned, normalized, and metadata-validated security knowledge document
    ready for chunking.
    """

    model_config = ConfigDict(frozen=True)

    metadata: DocumentMetadata
    content: str = Field(min_length=1)
    content_sha256: str = Field(min_length=64, max_length=64)
    char_count: int = Field(ge=1)
    file_format: str


class DocumentLoadErrorEntry(BaseModel):
    """Recorded non-fatal error encountered while loading a knowledge directory."""

    model_config = ConfigDict(frozen=True)

    file_path: str
    message: str


class DocumentLoadResult(BaseModel):
    """Batch summary returned from loading a security knowledge directory."""

    model_config = ConfigDict(frozen=True)

    root_path: str
    documents: list[LoadedDocument]
    loaded_files_count: int = Field(ge=0)
    total_documents: int = Field(ge=0)
    skipped_files: list[str] = Field(default_factory=list)
    errors: list[DocumentLoadErrorEntry] = Field(default_factory=list)


# ---------------------------------------------------------
# Security Knowledge Document Loader
# ---------------------------------------------------------


class SecurityDocumentLoader:
    """
    Controlled loader for CodeGuard's security knowledge base
    (Blueprint Sections 12.1 and 12.2).

    Security guarantees:
    - Enforces root-directory confinement (blocks path traversal and symlinks).
    - Rejects binary files and files exceeding max_file_size_bytes.
    - Strips control characters and normalizes text deterministically.
    - Validates every document's metadata via DocumentMetadata.
    """

    def __init__(
        self,
        *,
        max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
        min_content_chars: int = DEFAULT_MIN_CONTENT_CHARS,
    ) -> None:
        if max_file_size_bytes <= 0:
            raise DocumentLoaderConfigurationError("max_file_size_bytes must be > 0.")
        if min_content_chars < 1:
            raise DocumentLoaderConfigurationError("min_content_chars must be >= 1.")

        self._max_file_size_bytes = max_file_size_bytes
        self._min_content_chars = min_content_chars

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def load_file(
        self,
        file_path: Path | str,
        *,
        knowledge_root: Path | str | None = None,
        default_metadata: Mapping[str, Any] | None = None,
    ) -> list[LoadedDocument]:
        """
        Load, clean, normalize, and validate one supported knowledge file.

        Returns a list because structured JSON files may contain multiple
        security knowledge records.
        """
        raw_path = Path(file_path)
        if raw_path.is_symlink():
            raise DocumentPathError(f"Refusing to load symbolic link: {file_path}")
        if not raw_path.exists() or not raw_path.is_file():
            raise DocumentPathError(f"Knowledge document does not exist: {file_path}")

        resolved_file = raw_path.resolve(strict=True)
        resolved_root: Path | None = None
        relative_source_path = resolved_file.name

        if knowledge_root is not None:
            resolved_root = self._validate_root_directory(knowledge_root)
            if not resolved_file.is_relative_to(resolved_root):
                raise DocumentPathError(
                    f"Document path '{file_path}' escapes knowledge root "
                    f"'{knowledge_root}'."
                )
            relative_source_path = resolved_file.relative_to(resolved_root).as_posix()

        if resolved_file.name.lower().endswith(SIDECAR_METADATA_SUFFIX):
            raise UnsupportedDocumentFormatError(
                f"Sidecar metadata file cannot be loaded directly as a document: "
                f"{relative_source_path}"
            )

        suffix = resolved_file.suffix.lower()
        if suffix not in SUPPORTED_EXTENSIONS:
            raise UnsupportedDocumentFormatError(
                f"Unsupported document extension '{suffix}' for '{relative_source_path}'. "
                f"Supported: {sorted(SUPPORTED_EXTENSIONS)}."
            )

        raw_text = self._read_safe_utf8(resolved_file, relative_source_path)
        base_defaults = dict(default_metadata or {})
        inferred_hints = self._infer_path_hints(relative_source_path)

        if suffix == ".json":
            return self._load_json_documents(
                raw_text=raw_text,
                relative_source_path=relative_source_path,
                inferred_hints=inferred_hints,
                default_metadata=base_defaults,
            )

        sidecar_meta = self._load_optional_sidecar(resolved_file)
        frontmatter_meta: dict[str, Any] = {}
        body_text = raw_text

        if suffix in {".md", ".markdown"}:
            frontmatter_meta, body_text = self._split_frontmatter(raw_text)

        cleaned_body = self.normalize_text(body_text)
        if len(cleaned_body) < self._min_content_chars:
            raise DocumentParseError(
                f"Document '{relative_source_path}' content is shorter than "
                f"minimum required length ({self._min_content_chars} chars)."
            )

        merged_meta: dict[str, Any] = {}
        merged_meta.update(inferred_hints)
        merged_meta.update(base_defaults)
        merged_meta.update(sidecar_meta)
        merged_meta.update(frontmatter_meta)

        if not merged_meta.get("title"):
            merged_meta["title"] = self._infer_title(
                cleaned_body=cleaned_body,
                file_path=resolved_file,
                is_markdown=suffix in {".md", ".markdown"},
            )

        doc = self._build_loaded_document(
            raw_meta=merged_meta,
            cleaned_content=cleaned_body,
            relative_source_path=relative_source_path,
            file_format="markdown" if suffix in {".md", ".markdown"} else "text",
        )
        return [doc]

    def load_directory(
        self,
        knowledge_root: Path | str,
        *,
        default_metadata: Mapping[str, Any] | None = None,
        fail_fast: bool = False,
    ) -> DocumentLoadResult:
        """
        Recursively load all supported security knowledge documents under
        knowledge_root in deterministic path order.
        """
        resolved_root = self._validate_root_directory(knowledge_root)

        documents: list[LoadedDocument] = []
        skipped_files: list[str] = []
        errors: list[DocumentLoadErrorEntry] = []
        loaded_files_count = 0

        for current_root, dirnames, filenames in os.walk(
            resolved_root,
            topdown=True,
            followlinks=False,
        ):
            current_path = Path(current_root)
            # Prune hidden and symlinked directories in deterministic order.
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not d.startswith(".") and not (current_path / d).is_symlink()
            ]

            for filename in sorted(filenames):
                file_path = current_path / filename
                rel_posix = file_path.relative_to(resolved_root).as_posix()

                if filename.startswith(".") or file_path.is_symlink():
                    skipped_files.append(rel_posix)
                    continue

                lower_name = filename.lower()
                if lower_name.endswith(SIDECAR_METADATA_SUFFIX):
                    continue

                if file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    skipped_files.append(rel_posix)
                    continue

                try:
                    loaded = self.load_file(
                        file_path,
                        knowledge_root=resolved_root,
                        default_metadata=default_metadata,
                    )
                    documents.extend(loaded)
                    loaded_files_count += 1
                except DocumentLoaderError as exc:
                    if fail_fast:
                        raise
                    errors.append(
                        DocumentLoadErrorEntry(
                            file_path=rel_posix,
                            message=str(exc),
                        )
                    )

        return DocumentLoadResult(
            root_path=str(resolved_root),
            documents=documents,
            loaded_files_count=loaded_files_count,
            total_documents=len(documents),
            skipped_files=skipped_files,
            errors=errors,
        )

    @staticmethod
    def normalize_text(text: str) -> str:
        """
        Clean and normalize extracted document text while preserving paragraph
        breaks and markdown structure.
        """
        normalized = text.lstrip("\ufeff")
        normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
        normalized = CONTROL_CHARS_PATTERN.sub("", normalized)
        normalized = TRAILING_SPACES_PATTERN.sub("", normalized)
        normalized = EXCESSIVE_NEWLINES_PATTERN.sub("\n\n", normalized)
        return normalized.strip()

    # ---------------------------------------------------------
    # Format-Specific Loaders & Parsers
    # ---------------------------------------------------------

    def _load_json_documents(
        self,
        *,
        raw_text: str,
        relative_source_path: str,
        inferred_hints: dict[str, Any],
        default_metadata: dict[str, Any],
    ) -> list[LoadedDocument]:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise DocumentParseError(
                f"Invalid JSON in knowledge file '{relative_source_path}': {exc}"
            ) from exc

        records: list[Any]
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("documents"), list):
            records = parsed["documents"]
        elif isinstance(parsed, dict):
            records = [parsed]
        else:
            raise DocumentParseError(
                f"JSON knowledge file '{relative_source_path}' must contain a "
                "document object or a list of document objects."
            )

        if not records:
            raise DocumentParseError(
                f"JSON knowledge file '{relative_source_path}' contains no documents."
            )

        loaded_docs: list[LoadedDocument] = []
        for idx, record in enumerate(records):
            if not isinstance(record, Mapping):
                raise DocumentParseError(
                    f"Record #{idx} in '{relative_source_path}' must be a JSON object."
                )
            raw_content = record.get("content")
            if not isinstance(raw_content, str):
                raise DocumentParseError(
                    f"Record #{idx} in '{relative_source_path}' is missing string 'content'."
                )
            cleaned_content = self.normalize_text(raw_content)
            if len(cleaned_content) < self._min_content_chars:
                raise DocumentParseError(
                    f"Record #{idx} in '{relative_source_path}' content is shorter "
                    f"than minimum length ({self._min_content_chars} chars)."
                )

            merged_meta: dict[str, Any] = {}
            merged_meta.update(inferred_hints)
            merged_meta.update(default_metadata)
            for key, value in record.items():
                if key != "content":
                    merged_meta[key] = value

            if not merged_meta.get("title"):
                merged_meta["title"] = f"{Path(relative_source_path).stem} #{idx + 1}"

            record_source_path = (
                relative_source_path
                if len(records) == 1
                else f"{relative_source_path}#item-{idx}"
            )
            # Only pass actual filesystem path into source_path; use record index
            # to keep deterministic document_ids distinct when omitted.
            if not merged_meta.get("document_id"):
                category = str(merged_meta.get("category") or "REFERENCE").upper()
                source = str(
                    merged_meta.get("source")
                    or CATEGORY_TO_DEFAULT_SOURCE.get(
                        category, "Security Knowledge Base"
                    )
                )
                merged_meta["document_id"] = build_deterministic_document_id(
                    source=source,
                    title=str(merged_meta["title"]),
                    source_path=record_source_path,
                )

            loaded_docs.append(
                self._build_loaded_document(
                    raw_meta=merged_meta,
                    cleaned_content=cleaned_content,
                    relative_source_path=relative_source_path,
                    file_format="json",
                )
            )

        return loaded_docs

    def _load_optional_sidecar(self, doc_file: Path) -> dict[str, Any]:
        sidecar_path = doc_file.with_name(f"{doc_file.stem}{SIDECAR_METADATA_SUFFIX}")
        if not sidecar_path.exists():
            return {}
        if sidecar_path.is_symlink() or not sidecar_path.is_file():
            raise DocumentPathError(
                f"Sidecar metadata file is not a regular file: {sidecar_path.name}"
            )

        raw = self._read_safe_utf8(sidecar_path, sidecar_path.name)
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DocumentParseError(
                f"Invalid JSON in sidecar metadata '{sidecar_path.name}': {exc}"
            ) from exc

        if not isinstance(parsed, dict):
            raise DocumentParseError(
                f"Sidecar metadata '{sidecar_path.name}' must be a JSON object."
            )
        return parsed

    @staticmethod
    def _split_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
        """
        Parse optional lightweight YAML-style frontmatter at the top of a
        Markdown document without requiring external YAML dependencies.
        """
        normalized = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        if not normalized.startswith("---\n"):
            return {}, normalized

        lines = normalized.splitlines()
        closing_idx: int | None = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                closing_idx = idx
                break

        if closing_idx is None:
            return {}, normalized

        meta_lines = lines[1:closing_idx]
        body = "\n".join(lines[closing_idx + 1 :])
        metadata: dict[str, Any] = {}
        current_list_key: str | None = None

        for raw_line in meta_lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if stripped.startswith("- ") and current_list_key is not None:
                item = SecurityDocumentLoader._unquote(stripped[2:].strip())
                if item:
                    metadata.setdefault(current_list_key, []).append(item)
                continue

            current_list_key = None
            if ":" not in raw_line:
                raise DocumentParseError(
                    f"Malformed frontmatter line: {raw_line!r}"
                )

            key, raw_value = raw_line.split(":", maxsplit=1)
            key = key.strip().lower()
            val = raw_value.strip()

            if not key:
                raise DocumentParseError("Empty key in document frontmatter.")

            if not val:
                metadata[key] = []
                current_list_key = key
                continue

            if val.lower() in {"null", "none", "~"}:
                metadata[key] = None
                continue

            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                if not inner:
                    metadata[key] = []
                else:
                    metadata[key] = [
                        SecurityDocumentLoader._unquote(part.strip())
                        for part in inner.split(",")
                        if part.strip()
                    ]
                continue

            metadata[key] = SecurityDocumentLoader._unquote(val)

        # Clean up empty list placeholders for scalar-only fields if unused.
        for key, value in list(metadata.items()):
            if key != "tags" and value == []:
                metadata[key] = None

        return metadata, body

    # ---------------------------------------------------------
    # Metadata Construction & Validation Helpers
    # ---------------------------------------------------------

    def _build_loaded_document(
        self,
        *,
        raw_meta: Mapping[str, Any],
        cleaned_content: str,
        relative_source_path: str,
        file_format: str,
    ) -> LoadedDocument:
        meta = dict(raw_meta)

        category = str(meta.get("category") or "REFERENCE").strip()
        if not category:
            category = "REFERENCE"
        meta["category"] = category

        canonical_category = CATEGORY_ALIASES.get(category.lower(), category.upper())

        if not meta.get("source"):
            meta["source"] = CATEGORY_TO_DEFAULT_SOURCE.get(
                canonical_category,
                "Security Knowledge Base",
            )

        if not meta.get("cwe_id"):
            inferred_cwe = self._infer_cwe(
                str(meta.get("title") or ""),
                relative_source_path,
            )
            if inferred_cwe is not None:
                meta["cwe_id"] = inferred_cwe

        meta["source_path"] = relative_source_path

        if not meta.get("document_id"):
            meta["document_id"] = build_deterministic_document_id(
                source=str(meta["source"]),
                title=str(meta["title"]),
                source_path=relative_source_path,
            )

        try:
            validated_meta = DocumentMetadata.model_validate(meta)
        except (ValueError, MetadataValidationError) as exc:
            raise DocumentParseError(
                f"Invalid metadata in '{relative_source_path}': {exc}"
            ) from exc

        return LoadedDocument(
            metadata=validated_meta,
            content=cleaned_content,
            content_sha256=compute_content_sha256(cleaned_content),
            char_count=len(cleaned_content),
            file_format=file_format,
        )

    @staticmethod
    def _validate_root_directory(knowledge_root: Path | str) -> Path:
        root = Path(knowledge_root)
        if root.is_symlink():
            raise DocumentPathError(
                f"Knowledge root directory cannot be a symlink: {knowledge_root}"
            )
        if not root.exists() or not root.is_dir():
            raise DocumentPathError(
                f"Knowledge root directory does not exist: {knowledge_root}"
            )
        return root.resolve(strict=True)

    def _read_safe_utf8(self, file_path: Path, display_path: str) -> str:
        size = file_path.stat().st_size
        if size > self._max_file_size_bytes:
            raise DocumentParseError(
                f"Knowledge file '{display_path}' ({size} bytes) exceeds limit "
                f"({self._max_file_size_bytes} bytes)."
            )
        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            raise DocumentParseError(
                f"Failed to read knowledge file '{display_path}': {exc}"
            ) from exc

        if b"\x00" in raw_bytes[:8192]:
            raise DocumentParseError(
                f"Binary file is not supported as knowledge text: '{display_path}'."
            )

        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DocumentParseError(
                f"Knowledge file '{display_path}' is not valid UTF-8 text."
            ) from exc

    @staticmethod
    def _infer_path_hints(relative_source_path: str) -> dict[str, Any]:
        hints: dict[str, Any] = {}
        parts = [part.lower() for part in Path(relative_source_path).parts[:-1]]
        for part in parts:
            if part in CATEGORY_ALIASES:
                hints["category"] = CATEGORY_ALIASES[part]
                break
        return hints

    @staticmethod
    def _infer_title(
        *,
        cleaned_body: str,
        file_path: Path,
        is_markdown: bool,
    ) -> str:
        if is_markdown:
            match = MARKDOWN_H1_PATTERN.search(cleaned_body)
            if match:
                return match.group(1).strip()

        words = [
            part for part in re.split(r"[-_]+", file_path.stem) if part
        ]
        if not words:
            return file_path.name
        return " ".join(
            word.upper() if word.lower() in {"owasp", "cwe", "sql", "xss", "ssrf", "csrf", "xxe"}
            else word.capitalize()
            for word in words
        )

    @staticmethod
    def _infer_cwe(*texts: str) -> str | None:
        for text in texts:
            match = CWE_IN_TEXT_PATTERN.search(text)
            if match:
                return normalize_cwe_id(match.group(1))
        return None

    @staticmethod
    def _unquote(value: str) -> str:
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            return value[1:-1].strip()
        return value.strip()

