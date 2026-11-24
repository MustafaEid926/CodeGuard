from collections.abc import Mapping
import hashlib
from pathlib import PurePosixPath
import re
from typing import Any, Final
from urllib.parse import urlparse
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.tools.rag_tool import RetrievedDocument


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_COLLECTION_NAME: Final[str] = "security_knowledge"

INDEXED_PAYLOAD_FIELDS: Final[tuple[str, ...]] = (
    "cwe_id",
    "language",
    "category",
    "source",
    "document_id",
)

ALLOWED_FILTER_FIELDS: Final[frozenset[str]] = frozenset(INDEXED_PAYLOAD_FIELDS)

CATEGORY_ALIASES: Final[dict[str, str]] = {
    "owasp": "OWASP",
    "owasp_top_10": "OWASP",
    "owasp-top-10": "OWASP",
    "cwe": "CWE",
    "mitre_cwe": "CWE",
    "secure_coding": "SECURE_CODING",
    "secure-coding": "SECURE_CODING",
    "secure coding": "SECURE_CODING",
    "language_docs": "LANGUAGE_DOCS",
    "language-docs": "LANGUAGE_DOCS",
    "engineering_reference": "ENGINEERING_REFERENCE",
    "reference": "REFERENCE",
}

CWE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?:CWE-)?(\d{1,6})$",
    re.IGNORECASE,
)
SAFE_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SAFE_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._:/ -]{1,120}$"
)
CONTROL_CHARS_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)
SLUG_NON_ALNUM_PATTERN: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9]+")

POINT_ID_NAMESPACE: Final[uuid.UUID] = uuid.NAMESPACE_URL


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class MetadataValidationError(ValueError):
    """Raised when security knowledge metadata or filters fail validation."""


# ---------------------------------------------------------
# Normalization & Deterministic ID Helpers
# ---------------------------------------------------------


def normalize_cwe_id(value: object) -> str | None:
    """Normalize CWE identifiers into canonical 'CWE-<number>' form."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise MetadataValidationError("cwe_id must be a string.")
    cleaned = value.strip()
    if not cleaned:
        return None
    match = CWE_PATTERN.fullmatch(cleaned)
    if not match:
        raise MetadataValidationError(
            f"Invalid CWE identifier '{value}'. Expected format like 'CWE-89'."
        )
    return f"CWE-{match.group(1)}"


def normalize_category(value: object) -> str:
    """Normalize security knowledge categories while enforcing safe characters."""
    if not isinstance(value, str):
        raise MetadataValidationError("category must be a non-empty string.")
    cleaned = CONTROL_CHARS_PATTERN.sub("", value).strip()
    if not cleaned:
        raise MetadataValidationError("category cannot be empty.")
    alias = CATEGORY_ALIASES.get(cleaned.lower())
    if alias is not None:
        return alias
    if not SAFE_LABEL_PATTERN.fullmatch(cleaned):
        raise MetadataValidationError(f"Invalid category value: '{value}'.")
    return cleaned.upper()


def normalize_language(value: object) -> str | None:
    """Normalize optional programming language identifiers to lowercase."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise MetadataValidationError("language must be a string.")
    cleaned = CONTROL_CHARS_PATTERN.sub("", value).strip().lower()
    if not cleaned:
        return None
    if not SAFE_LABEL_PATTERN.fullmatch(cleaned):
        raise MetadataValidationError(f"Invalid language value: '{value}'.")
    return cleaned


def validate_reference_url(value: object) -> str | None:
    """Ensure optional reference URLs use http or https with a valid host."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise MetadataValidationError("reference_url must be a string.")
    cleaned = CONTROL_CHARS_PATTERN.sub("", value).strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise MetadataValidationError(
            f"reference_url must be a valid http/https URL: '{value}'."
        )
    return cleaned


def validate_relative_source_path(value: object) -> str | None:
    """Ensure optional source_path is a safe relative POSIX path."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise MetadataValidationError("source_path must be a string.")
    raw = value.strip()
    if not raw:
        return None
    if "\x00" in raw:
        raise MetadataValidationError("source_path cannot contain NUL bytes.")
    normalized = raw.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    posix = PurePosixPath(normalized)
    if posix.is_absolute() or ".." in posix.parts or not posix.parts:
        raise MetadataValidationError(
            f"source_path must be a safe relative path: '{value}'."
        )
    return posix.as_posix()


def compute_content_sha256(content: str) -> str:
    """Return the SHA-256 hex digest of UTF-8 text content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def build_deterministic_document_id(
    *,
    source: str,
    title: str,
    source_path: str | None = None,
) -> str:
    """
    Create a stable, URL-safe document_id so re-ingesting the same knowledge
    document updates existing vectors instead of duplicating them.
    """
    base = source_path or f"{source}:{title}"
    slug = SLUG_NON_ALNUM_PATTERN.sub("-", base.lower()).strip("-")[:48] or "doc"
    digest = hashlib.sha256(
        f"{source.strip().lower()}|{title.strip().lower()}|{(source_path or '').strip()}".encode(
            "utf-8"
        )
    ).hexdigest()[:12]
    return f"{slug}-{digest}"


def build_deterministic_chunk_id(
    *,
    document_id: str,
    chunk_index: int,
    content: str,
) -> str:
    """Create a deterministic chunk identifier scoped to document_id and index."""
    if chunk_index < 0:
        raise MetadataValidationError("chunk_index must be >= 0.")
    content_hash = compute_content_sha256(content)[:10]
    return f"{document_id}:chunk-{chunk_index:04d}:{content_hash}"


def generate_point_id(document_id: str, chunk_id: str) -> str:
    """
    Generate a deterministic Qdrant-compatible UUIDv5 point identifier.

    Using UUIDv5 guarantees idempotent upserts across repeated ingestion runs.
    """
    doc = document_id.strip()
    chk = chunk_id.strip()
    if not doc or not chk:
        raise MetadataValidationError(
            "document_id and chunk_id must be non-empty strings."
        )
    return str(uuid.uuid5(POINT_ID_NAMESPACE, f"codeguard:rag:{doc}:{chk}"))


def validate_metadata_filters(
    filters: Mapping[str, Any] | None,
) -> dict[str, str]:
    """
    Validate and normalize metadata filters before forwarding them to Qdrant.

    Rejects unknown keys to prevent unindexed or unintended payload queries.
    """
    if not filters:
        return {}

    normalized: dict[str, str] = {}
    for raw_key, raw_value in filters.items():
        if not isinstance(raw_key, str) or raw_key not in ALLOWED_FILTER_FIELDS:
            raise MetadataValidationError(
                f"Unsupported RAG metadata filter field: '{raw_key}'. "
                f"Allowed fields: {sorted(ALLOWED_FILTER_FIELDS)}."
            )

        if raw_value is None:
            continue

        if raw_key == "cwe_id":
            cwe = normalize_cwe_id(raw_value)
            if cwe is not None:
                normalized["cwe_id"] = cwe
        elif raw_key == "language":
            lang = normalize_language(raw_value)
            if lang is not None:
                normalized["language"] = lang
        elif raw_key == "category":
            normalized["category"] = normalize_category(raw_value)
        elif raw_key == "source":
            if not isinstance(raw_value, str):
                raise MetadataValidationError("source filter must be a string.")
            cleaned_source = CONTROL_CHARS_PATTERN.sub("", raw_value).strip()
            if not cleaned_source:
                continue
            if not SAFE_LABEL_PATTERN.fullmatch(cleaned_source):
                raise MetadataValidationError(
                    f"Invalid source filter value: '{raw_value}'."
                )
            normalized["source"] = cleaned_source
        elif raw_key == "document_id":
            if not isinstance(raw_value, str):
                raise MetadataValidationError("document_id filter must be a string.")
            cleaned_id = raw_value.strip()
            if not cleaned_id:
                continue
            if not SAFE_ID_PATTERN.fullmatch(cleaned_id):
                raise MetadataValidationError(
                    f"Invalid document_id filter value: '{raw_value}'."
                )
            normalized["document_id"] = cleaned_id

    return normalized


# ---------------------------------------------------------
# Structured Metadata & Qdrant Payload Models
# ---------------------------------------------------------


class DocumentMetadata(BaseModel):
    """
    Validated, traceable metadata attached to a security knowledge document
    (Blueprint Sections 11.4 and 12.1).
    """

    model_config = ConfigDict(frozen=True)

    document_id: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=300)
    category: str
    cwe_id: str | None = None
    language: str | None = None
    version: str = Field(default="1.0", min_length=1, max_length=64)
    reference_url: str | None = None
    tags: list[str] = Field(default_factory=list, max_length=25)
    source_path: str | None = None

    @field_validator("document_id", mode="before")
    @classmethod
    def validate_document_id(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("document_id must be a string.")
        cleaned = value.strip()
        if not SAFE_ID_PATTERN.fullmatch(cleaned):
            raise ValueError(
                f"Invalid document_id '{value}'. Use alphanumeric, '.', '_', ':', or '-'."
            )
        return cleaned

    @field_validator("source", mode="before")
    @classmethod
    def validate_source(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("source must be a string.")
        cleaned = CONTROL_CHARS_PATTERN.sub("", value).strip()
        if not cleaned or not SAFE_LABEL_PATTERN.fullmatch(cleaned):
            raise ValueError(f"Invalid source value: '{value}'.")
        return cleaned

    @field_validator("title", "version", mode="before")
    @classmethod
    def validate_clean_text(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("Field must be a string.")
        cleaned = CONTROL_CHARS_PATTERN.sub("", value).strip()
        if not cleaned:
            raise ValueError("Field cannot be empty.")
        return cleaned

    @field_validator("category", mode="before")
    @classmethod
    def validate_category(cls, value: object) -> str:
        return normalize_category(value)

    @field_validator("cwe_id", mode="before")
    @classmethod
    def validate_cwe_id(cls, value: object) -> str | None:
        return normalize_cwe_id(value)

    @field_validator("language", mode="before")
    @classmethod
    def validate_language(cls, value: object) -> str | None:
        return normalize_language(value)

    @field_validator("reference_url", mode="before")
    @classmethod
    def validate_url(cls, value: object) -> str | None:
        return validate_reference_url(value)

    @field_validator("source_path", mode="before")
    @classmethod
    def validate_source_path(cls, value: object) -> str | None:
        return validate_relative_source_path(value)

    @field_validator("tags", mode="before")
    @classmethod
    def normalize_tags(cls, value: object) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("tags must be a list of strings.")
        deduped: list[str] = []
        seen: set[str] = set()
        for entry in value:
            if not isinstance(entry, str):
                continue
            cleaned = CONTROL_CHARS_PATTERN.sub("", entry).strip().lower()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                deduped.append(cleaned[:64])
        return deduped


class ChunkPayload(BaseModel):
    """
    Validated Qdrant point payload representing a single security knowledge
    chunk (Blueprint Section 11.4).
    """

    model_config = ConfigDict(frozen=True)

    document_id: str = Field(min_length=1, max_length=128)
    chunk_id: str = Field(min_length=1, max_length=180)
    chunk_index: int = Field(ge=0)
    total_chunks: int = Field(ge=1)
    source: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=300)
    category: str
    cwe_id: str | None = None
    language: str | None = None
    content: str = Field(min_length=1)
    version: str = Field(default="1.0", min_length=1, max_length=64)
    reference_url: str | None = None
    tags: list[str] = Field(default_factory=list)
    source_path: str | None = None
    section_heading: str | None = None
    content_sha256: str = ""

    @field_validator("content", mode="before")
    @classmethod
    def clean_content(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("content must be a string.")
        cleaned = CONTROL_CHARS_PATTERN.sub("", value).strip()
        if not cleaned:
            raise ValueError("Chunk content cannot be empty.")
        return cleaned

    @field_validator("category", mode="before")
    @classmethod
    def validate_category(cls, value: object) -> str:
        return normalize_category(value)

    @field_validator("cwe_id", mode="before")
    @classmethod
    def validate_cwe_id(cls, value: object) -> str | None:
        return normalize_cwe_id(value)

    @field_validator("language", mode="before")
    @classmethod
    def validate_language(cls, value: object) -> str | None:
        return normalize_language(value)

    @field_validator("reference_url", mode="before")
    @classmethod
    def validate_url(cls, value: object) -> str | None:
        return validate_reference_url(value)

    @field_validator("source_path", mode="before")
    @classmethod
    def validate_source_path(cls, value: object) -> str | None:
        return validate_relative_source_path(value)

    @model_validator(mode="after")
    def validate_chunk_bounds_and_hash(self) -> "ChunkPayload":
        if self.chunk_index >= self.total_chunks:
            raise ValueError(
                f"chunk_index ({self.chunk_index}) must be < total_chunks ({self.total_chunks})."
            )
        expected_hash = compute_content_sha256(self.content)
        if not self.content_sha256:
            object.__setattr__(self, "content_sha256", expected_hash)
        elif self.content_sha256 != expected_hash:
            raise ValueError("content_sha256 does not match chunk content.")
        return self

    @property
    def point_id(self) -> str:
        """Return the deterministic Qdrant UUIDv5 point identifier."""
        return generate_point_id(self.document_id, self.chunk_id)

    def to_qdrant_payload(self) -> dict[str, Any]:
        """Serialize into a flat JSON-compatible Qdrant payload dictionary."""
        return self.model_dump()

    def to_retrieved_document(self, *, score: float) -> RetrievedDocument:
        """Convert this stored chunk payload into RAGTool's RetrievedDocument."""
        return RetrievedDocument(
            document_id=self.document_id,
            chunk_id=self.chunk_id,
            source=self.source,
            title=self.title,
            category=self.category,
            cwe_id=self.cwe_id,
            language=self.language,
            content=self.content,
            version=self.version,
            score=score,
            reference_url=self.reference_url,
        )

    @classmethod
    def from_metadata(
        cls,
        *,
        metadata: DocumentMetadata,
        content: str,
        chunk_index: int,
        total_chunks: int,
        chunk_id: str | None = None,
        section_heading: str | None = None,
    ) -> "ChunkPayload":
        """Build a validated ChunkPayload from DocumentMetadata and chunk text."""
        cleaned_content = CONTROL_CHARS_PATTERN.sub("", content).strip()
        resolved_chunk_id = chunk_id or build_deterministic_chunk_id(
            document_id=metadata.document_id,
            chunk_index=chunk_index,
            content=cleaned_content,
        )
        return cls(
            document_id=metadata.document_id,
            chunk_id=resolved_chunk_id,
            chunk_index=chunk_index,
            total_chunks=total_chunks,
            source=metadata.source,
            title=metadata.title,
            category=metadata.category,
            cwe_id=metadata.cwe_id,
            language=metadata.language,
            content=cleaned_content,
            version=metadata.version,
            reference_url=metadata.reference_url,
            tags=list(metadata.tags),
            source_path=metadata.source_path,
            section_heading=(
                section_heading.strip()
                if isinstance(section_heading, str) and section_heading.strip()
                else None
            ),
        )

