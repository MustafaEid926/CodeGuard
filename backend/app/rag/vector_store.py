from collections.abc import Mapping, Sequence
import math
import os
from pathlib import Path
import re
from typing import Any, Final, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings
from app.rag.metadata import (
    ChunkPayload,
    DEFAULT_COLLECTION_NAME,
    INDEXED_PAYLOAD_FIELDS,
    MetadataValidationError,
    validate_metadata_filters,
)
from app.tools.rag_tool import RetrievedDocument


# ---------------------------------------------------------
# Types & Constants
# ---------------------------------------------------------

DistanceMetric = Literal["cosine", "dot", "euclid"]

DEFAULT_QDRANT_URL: Final[str] = "http://localhost:6333"
DEFAULT_TIMEOUT_SECONDS: Final[float] = 30.0
DEFAULT_UPSERT_BATCH_SIZE: Final[int] = 100
MAX_SEARCH_TOP_K: Final[int] = 100

COLLECTION_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9_-]{1,128}$"
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class VectorStoreError(Exception):
    """Base exception for Qdrant vector store operations."""


class VectorStoreConfigurationError(VectorStoreError):
    """Raised when QdrantVectorStore is misconfigured or missing qdrant-client."""


class VectorStoreValidationError(VectorStoreError):
    """Raised when collection names, vectors, chunks, or filters are invalid."""


class VectorStoreConnectionError(VectorStoreError):
    """Raised when the Qdrant server cannot be reached or initialized."""


class VectorStoreOperationError(VectorStoreError):
    """Raised when a Qdrant collection, upsert, search, or delete call fails."""


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class VectorSearchMatch(BaseModel):
    """A single similarity search hit returned from Qdrant."""

    model_config = ConfigDict(frozen=True)

    point_id: str
    score: float
    payload: ChunkPayload

    def to_retrieved_document(self) -> RetrievedDocument:
        """Convert this Qdrant match into RAGTool's RetrievedDocument."""
        return self.payload.to_retrieved_document(score=self.score)


class CollectionSummary(BaseModel):
    """Summary metadata describing a Qdrant collection."""

    model_config = ConfigDict(frozen=True)

    collection_name: str
    exists: bool
    vector_size: int | None = None
    distance: str | None = None
    points_count: int = Field(default=0, ge=0)


class UpsertResult(BaseModel):
    """Summary returned after upserting knowledge chunks into Qdrant."""

    model_config = ConfigDict(frozen=True)

    collection_name: str
    upserted_count: int = Field(ge=0)
    batches: int = Field(ge=0)


# ---------------------------------------------------------
# Qdrant Vector Store
# ---------------------------------------------------------


class QdrantVectorStore:
    """
    Qdrant vector database adapter for CodeGuard's RAG layer
    (Blueprint Sections 6.3, 11.4, 12.2, 12.3).

    Architectural & security guarantees:
    - Exclusively manages vector collections and chunk payloads (never
      operational application records).
    - Validates collection names, vector dimensions, finite float values,
      and allowlisted payload filter fields before every Qdrant request.
    - Enforces consistent vector dimensions between ingestion and retrieval.
    - Supports Docker/remote Qdrant URLs as default, plus in-memory and local
      storage modes for isolated tests.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        collection_name: str = DEFAULT_COLLECTION_NAME,
        url: str | None = None,
        api_key: str | None = None,
        local_path: Path | str | None = None,
        in_memory: bool = False,
        client: Any | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        upsert_batch_size: int = DEFAULT_UPSERT_BATCH_SIZE,
    ) -> None:
        self._collection_name = self._validate_collection_name(collection_name)

        if timeout_seconds <= 0 or not math.isfinite(timeout_seconds):
            raise VectorStoreConfigurationError(
                "timeout_seconds must be a finite number > 0."
            )
        if upsert_batch_size <= 0:
            raise VectorStoreConfigurationError(
                "upsert_batch_size must be a positive integer."
            )
        if in_memory and local_path is not None:
            raise VectorStoreConfigurationError(
                "Specify either in_memory=True or local_path, not both."
            )

        self._settings = settings or get_settings()
        self._client = client
        self._in_memory = in_memory
        self._local_path = self._resolve_local_path(local_path)
        self._url = self._resolve_url(url)
        self._api_key = self._resolve_api_key(api_key)
        self._timeout_seconds = timeout_seconds
        self._upsert_batch_size = upsert_batch_size
        self._is_local_mode = bool(
            in_memory or (self._local_path is not None and client is None)
        )

    @property
    def collection_name(self) -> str:
        return self._collection_name

    @property
    def url(self) -> str:
        return self._url

    # ---------------------------------------------------------
    # Lifecycle & Health
    # ---------------------------------------------------------

    def health_check(self) -> bool:
        """Verify connectivity with the configured Qdrant backend."""
        client = self._get_client()
        try:
            client.get_collections()
            return True
        except Exception as exc:
            raise VectorStoreConnectionError(
                f"Qdrant health check failed: {exc}"
            ) from exc

    def close(self) -> None:
        """Close the underlying Qdrant client if initialized."""
        if self._client is not None and hasattr(self._client, "close"):
            try:
                self._client.close()
            finally:
                self._client = None

    # ---------------------------------------------------------
    # Collection Management
    # ---------------------------------------------------------

    def collection_exists(
        self,
        collection_name: str | None = None,
    ) -> bool:
        """Return True if the target Qdrant collection exists."""
        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        client = self._get_client()
        try:
            if hasattr(client, "collection_exists"):
                return bool(client.collection_exists(collection_name=target))
            collections = client.get_collections()
            return any(c.name == target for c in getattr(collections, "collections", []))
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Failed to check existence of Qdrant collection '{target}': {exc}"
            ) from exc

    def ensure_collection(
        self,
        vector_size: int,
        *,
        distance: DistanceMetric = "cosine",
        collection_name: str | None = None,
        create_payload_indexes: bool = True,
    ) -> CollectionSummary:
        """
        Ensure the collection exists with matching vector dimensions and
        keyword payload indexes for metadata filtering.
        """
        if not isinstance(vector_size, int) or vector_size <= 0:
            raise VectorStoreValidationError(
                "vector_size must be a positive integer."
            )

        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        models = self._import_qdrant_models()
        qdrant_distance = self._map_distance(distance, models)
        client = self._get_client()

        if self.collection_exists(target):
            summary = self.get_collection_summary(target)
            if summary.vector_size is not None and summary.vector_size != vector_size:
                raise VectorStoreValidationError(
                    f"Existing Qdrant collection '{target}' has vector_size="
                    f"{summary.vector_size}, which conflicts with requested "
                    f"vector_size={vector_size}."
                )
            if create_payload_indexes and not self._is_local_mode:
                self._ensure_payload_indexes(client, target, models)
            return summary

        try:
            client.create_collection(
                collection_name=target,
                vectors_config=models.VectorParams(
                    size=vector_size,
                    distance=qdrant_distance,
                ),
            )
            if create_payload_indexes and not self._is_local_mode:
                self._ensure_payload_indexes(client, target, models)
        except VectorStoreError:
            raise
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Failed to create Qdrant collection '{target}': {exc}"
            ) from exc

        return self.get_collection_summary(target)

    def get_collection_summary(
        self,
        collection_name: str | None = None,
    ) -> CollectionSummary:
        """Retrieve vector configuration and point count for a collection."""
        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        if not self.collection_exists(target):
            return CollectionSummary(
                collection_name=target,
                exists=False,
                vector_size=None,
                distance=None,
                points_count=0,
            )

        client = self._get_client()
        try:
            info = client.get_collection(collection_name=target)
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Failed to inspect Qdrant collection '{target}': {exc}"
            ) from exc

        vector_size: int | None = None
        distance_name: str | None = None

        vectors_cfg = getattr(
            getattr(getattr(info, "config", None), "params", None),
            "vectors",
            None,
        )
        if vectors_cfg is not None:
            if hasattr(vectors_cfg, "size"):
                vector_size = int(vectors_cfg.size)
            if hasattr(vectors_cfg, "distance") and vectors_cfg.distance is not None:
                raw_dist = getattr(vectors_cfg.distance, "value", vectors_cfg.distance)
                distance_name = str(raw_dist).lower()

        points_count = int(getattr(info, "points_count", 0) or 0)

        return CollectionSummary(
            collection_name=target,
            exists=True,
            vector_size=vector_size,
            distance=distance_name,
            points_count=points_count,
        )

    def delete_collection(
        self,
        collection_name: str | None = None,
    ) -> bool:
        """Delete a Qdrant collection if it exists."""
        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        if not self.collection_exists(target):
            return False

        client = self._get_client()
        try:
            result = client.delete_collection(collection_name=target)
            return bool(result)
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Failed to delete Qdrant collection '{target}': {exc}"
            ) from exc

    # ---------------------------------------------------------
    # Upsert, Search & Delete Operations
    # ---------------------------------------------------------

    def upsert_chunks(
        self,
        chunks: Sequence[ChunkPayload],
        vectors: Sequence[Sequence[float]],
        *,
        collection_name: str | None = None,
        wait: bool = True,
    ) -> UpsertResult:
        """
        Idempotently upsert validated ChunkPayload records and their embedding
        vectors into Qdrant in batches using deterministic UUIDv5 point IDs.
        """
        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        if len(chunks) != len(vectors):
            raise VectorStoreValidationError(
                f"Chunks count ({len(chunks)}) does not match vectors count ({len(vectors)})."
            )
        if not chunks:
            return UpsertResult(
                collection_name=target,
                upserted_count=0,
                batches=0,
            )

        validated_vectors = self._validate_vector_batch(vectors)
        models = self._import_qdrant_models()
        client = self._get_client()

        points = [
            models.PointStruct(
                id=chunk.point_id,
                vector=vec,
                payload=chunk.to_qdrant_payload(),
            )
            for chunk, vec in zip(chunks, validated_vectors, strict=True)
        ]

        batches = 0
        try:
            for start in range(0, len(points), self._upsert_batch_size):
                batch = points[start : start + self._upsert_batch_size]
                client.upsert(
                    collection_name=target,
                    points=batch,
                    wait=wait,
                )
                batches += 1
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Failed to upsert {len(points)} point(s) into '{target}': {exc}"
            ) from exc

        return UpsertResult(
            collection_name=target,
            upserted_count=len(points),
            batches=batches,
        )

    def search(
        self,
        query_vector: Sequence[float],
        *,
        top_k: int = 5,
        filters: Mapping[str, Any] | None = None,
        score_threshold: float | None = None,
        collection_name: str | None = None,
    ) -> list[VectorSearchMatch]:
        """
        Perform semantic vector search with optional validated metadata filters.
        """
        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        if not isinstance(top_k, int) or not (1 <= top_k <= MAX_SEARCH_TOP_K):
            raise VectorStoreValidationError(
                f"top_k must be an integer between 1 and {MAX_SEARCH_TOP_K}."
            )
        if score_threshold is not None and (
            isinstance(score_threshold, bool)
            or not isinstance(score_threshold, (int, float))
            or not math.isfinite(score_threshold)
        ):
            raise VectorStoreValidationError(
                "score_threshold must be a finite number or None."
            )

        validated_vector = self._validate_single_vector(query_vector)
        normalized_filters = self._validate_filters(filters)

        models = self._import_qdrant_models()
        qdrant_filter = self._build_qdrant_filter(normalized_filters, models)
        client = self._get_client()

        try:
            if hasattr(client, "query_points"):
                response = client.query_points(
                    collection_name=target,
                    query=validated_vector,
                    query_filter=qdrant_filter,
                    limit=top_k,
                    score_threshold=(
                        float(score_threshold) if score_threshold is not None else None
                    ),
                    with_payload=True,
                )
                raw_hits = list(getattr(response, "points", response) or [])
            else:
                raw_hits = list(
                    client.search(
                        collection_name=target,
                        query_vector=validated_vector,
                        query_filter=qdrant_filter,
                        limit=top_k,
                        score_threshold=(
                            float(score_threshold)
                            if score_threshold is not None
                            else None
                        ),
                        with_payload=True,
                    )
                    or []
                )
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Qdrant similarity search failed on '{target}': {exc}"
            ) from exc

        matches: list[VectorSearchMatch] = []
        for hit in raw_hits:
            payload_dict = getattr(hit, "payload", None)
            if not isinstance(payload_dict, Mapping):
                continue
            try:
                chunk_payload = ChunkPayload.model_validate(dict(payload_dict))
            except Exception:
                continue

            raw_score = float(getattr(hit, "score", 0.0))
            if not math.isfinite(raw_score):
                continue

            matches.append(
                VectorSearchMatch(
                    point_id=str(getattr(hit, "id", chunk_payload.point_id)),
                    score=round(raw_score, 6),
                    payload=chunk_payload,
                )
            )

        return matches

    def delete_by_document_id(
        self,
        document_id: str,
        *,
        collection_name: str | None = None,
        wait: bool = True,
    ) -> None:
        """
        Delete all vector points belonging to a specific document_id
        (useful when replacing or removing an updated knowledge document).
        """
        target = self._validate_collection_name(
            collection_name or self._collection_name
        )
        normalized = self._validate_filters({"document_id": document_id})
        if "document_id" not in normalized:
            raise VectorStoreValidationError("document_id cannot be empty.")

        models = self._import_qdrant_models()
        qdrant_filter = self._build_qdrant_filter(normalized, models)
        assert qdrant_filter is not None
        client = self._get_client()

        try:
            client.delete(
                collection_name=target,
                points_selector=models.FilterSelector(filter=qdrant_filter),
                wait=wait,
            )
        except Exception as exc:
            raise VectorStoreOperationError(
                f"Failed to delete points for document_id '{document_id}' "
                f"from '{target}': {exc}"
            ) from exc

    # ---------------------------------------------------------
    # Client Initialization & Configuration Helpers
    # ---------------------------------------------------------

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client

        try:
            from qdrant_client import QdrantClient
        except ImportError as exc:
            raise VectorStoreConfigurationError(
                "The 'qdrant-client' package is required for QdrantVectorStore. "
                "Install it with: pip install qdrant-client"
            ) from exc

        try:
            if self._in_memory:
                self._client = QdrantClient(location=":memory:")
            elif self._local_path is not None:
                self._local_path.mkdir(parents=True, exist_ok=True)
                self._client = QdrantClient(path=str(self._local_path))
            else:
                self._client = QdrantClient(
                    url=self._url,
                    api_key=self._api_key,
                    timeout=self._timeout_seconds,
                )
        except Exception as exc:
            raise VectorStoreConnectionError(
                f"Failed to initialize Qdrant client: {exc}"
            ) from exc

        return self._client

    def _resolve_local_path(self, explicit_path: Path | str | None) -> Path | None:
        if explicit_path is not None:
            return Path(explicit_path).resolve()

        settings_path = getattr(self._settings, "qdrant_local_path", None)
        if settings_path is not None:
            return Path(settings_path).resolve()

        env_path = os.environ.get("QDRANT_LOCAL_PATH", "").strip()
        if env_path:
            return Path(env_path).resolve()

        return None

    def _resolve_url(self, explicit_url: str | None) -> str:
        raw = (
            explicit_url
            or getattr(self._settings, "qdrant_url", None)
            or os.environ.get("QDRANT_URL")
            or DEFAULT_QDRANT_URL
        ).strip()

        parsed = urlparse(raw)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise VectorStoreConfigurationError(
                f"Invalid QDRANT_URL '{raw}'. Expected http(s)://host:port."
            )
        return raw.rstrip("/")

    def _resolve_api_key(self, explicit_api_key: str | None) -> str | None:
        if explicit_api_key is not None:
            cleaned = explicit_api_key.strip()
            return cleaned or None

        settings_key = getattr(self._settings, "qdrant_api_key", None)
        if settings_key is not None:
            secret = (
                settings_key.get_secret_value()
                if hasattr(settings_key, "get_secret_value")
                else str(settings_key)
            ).strip()
            if secret:
                return secret

        env_key = os.environ.get("QDRANT_API_KEY", "").strip()
        return env_key or None

    # ---------------------------------------------------------
    # Validation & Qdrant Model Helpers
    # ---------------------------------------------------------

    @staticmethod
    def _import_qdrant_models() -> Any:
        try:
            from qdrant_client import models
        except ImportError as exc:
            raise VectorStoreConfigurationError(
                "The 'qdrant-client' package is required for QdrantVectorStore. "
                "Install it with: pip install qdrant-client"
            ) from exc
        return models

    @staticmethod
    def _validate_collection_name(collection_name: str) -> str:
        if not isinstance(collection_name, str):
            raise VectorStoreValidationError("collection_name must be a string.")
        cleaned = collection_name.strip()
        if not COLLECTION_NAME_PATTERN.fullmatch(cleaned):
            raise VectorStoreValidationError(
                f"Invalid Qdrant collection name: '{collection_name}'."
            )
        return cleaned

    @staticmethod
    def _validate_single_vector(vector: Sequence[float]) -> list[float]:
        if isinstance(vector, (str, bytes)) or not isinstance(vector, Sequence):
            raise VectorStoreValidationError("Vector must be a sequence of floats.")
        if len(vector) == 0:
            raise VectorStoreValidationError("Vector cannot be empty.")

        cleaned: list[float] = []
        for value in vector:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise VectorStoreValidationError("Vector elements must be numeric.")
            fval = float(value)
            if not math.isfinite(fval):
                raise VectorStoreValidationError(
                    "Vector elements must be finite floats."
                )
            cleaned.append(fval)
        return cleaned

    @classmethod
    def _validate_vector_batch(
        cls,
        vectors: Sequence[Sequence[float]],
    ) -> list[list[float]]:
        validated = [cls._validate_single_vector(v) for v in vectors]
        expected_dim = len(validated[0])
        for idx, vec in enumerate(validated[1:], start=1):
            if len(vec) != expected_dim:
                raise VectorStoreValidationError(
                    f"Inconsistent vector dimension at index {idx}: "
                    f"expected {expected_dim}, got {len(vec)}."
                )
        return validated

    @staticmethod
    def _validate_filters(filters: Mapping[str, Any] | None) -> dict[str, str]:
        try:
            return validate_metadata_filters(filters)
        except MetadataValidationError as exc:
            raise VectorStoreValidationError(str(exc)) from exc

    @staticmethod
    def _build_qdrant_filter(
        filters: dict[str, str],
        models: Any,
    ) -> Any | None:
        if not filters:
            return None
        conditions = [
            models.FieldCondition(
                key=field_name,
                match=models.MatchValue(value=field_value),
            )
            for field_name, field_value in sorted(filters.items())
        ]
        return models.Filter(must=conditions)

    @staticmethod
    def _map_distance(distance: DistanceMetric, models: Any) -> Any:
        mapping = {
            "cosine": models.Distance.COSINE,
            "dot": models.Distance.DOT,
            "euclid": models.Distance.EUCLID,
        }
        if distance not in mapping:
            raise VectorStoreValidationError(
                f"Unsupported distance metric '{distance}'. "
                f"Supported: {sorted(mapping)}."
            )
        return mapping[distance]

    @staticmethod
    def _ensure_payload_indexes(
        client: Any,
        collection_name: str,
        models: Any,
    ) -> None:
        for field_name in INDEXED_PAYLOAD_FIELDS:
            try:
                client.create_payload_index(
                    collection_name=collection_name,
                    field_name=field_name,
                    field_schema=models.PayloadSchemaType.KEYWORD,
                )
            except NotImplementedError:
                break
            