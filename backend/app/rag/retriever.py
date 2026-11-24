from collections.abc import Mapping
import math
from typing import Any, Final

from app.core.config import Settings, get_settings
from app.rag.embeddings import (
    CohereEmbeddingProvider,
    EmbeddingError,
    EmbeddingProvider,
)
from app.rag.metadata import (
    DEFAULT_COLLECTION_NAME,
    MetadataValidationError,
    validate_metadata_filters,
)
from app.rag.vector_store import (
    QdrantVectorStore,
    VectorStoreError,
)
from app.tools.rag_tool import (
    DEFAULT_TOP_K,
    MAX_TOP_K,
    RetrievedDocument,
    SecurityKnowledgeRetriever,
)


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_SCORE_THRESHOLD: Final[float | None] = None


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class RetrieverError(Exception):
    """Base exception for RAG semantic retrieval operations."""


class RetrieverConfigurationError(RetrieverError):
    """Raised when QdrantSecurityRetriever is initialized with invalid settings."""


class RetrieverValidationError(RetrieverError):
    """Raised when search query, collection name, top_k, or filters are invalid."""


class RetrieverCollectionNotFoundError(RetrieverError):
    """Raised when the target Qdrant collection does not exist yet."""


class RetrieverExecutionError(RetrieverError):
    """Raised when query embedding or Qdrant similarity search fails."""


# ---------------------------------------------------------
# Qdrant Security Knowledge Retriever
# ---------------------------------------------------------


class QdrantSecurityRetriever:
    """
    Concrete Qdrant + Cohere retriever implementing RAGTool's
    SecurityKnowledgeRetriever protocol (Blueprint Sections 6.3 and 12.3).

    Execution pipeline:
    1. Validate query, collection_name, top_k, and metadata filters before
       making any external embedding or vector-store calls.
    2. Embed the query via EmbeddingProvider.embed_query() (using Cohere's
       'search_query' input_type).
    3. Execute filtered cosine similarity search in QdrantVectorStore.
    4. Convert validated ChunkPayload matches into RetrievedDocument models.
    """

    def __init__(
        self,
        *,
        embedding_provider: EmbeddingProvider | None = None,
        vector_store: QdrantVectorStore | None = None,
        settings: Settings | None = None,
        default_collection_name: str = DEFAULT_COLLECTION_NAME,
        default_score_threshold: float | None = DEFAULT_SCORE_THRESHOLD,
        ignore_missing_collection: bool = False,
    ) -> None:
        if default_score_threshold is not None and (
            isinstance(default_score_threshold, bool)
            or not isinstance(default_score_threshold, (int, float))
            or not math.isfinite(default_score_threshold)
        ):
            raise RetrieverConfigurationError(
                "default_score_threshold must be a finite float or None."
            )

        self._settings = settings or get_settings()
        self._embedding_provider: EmbeddingProvider = (
            embedding_provider
            if embedding_provider is not None
            else CohereEmbeddingProvider(settings=self._settings)
        )
        self._vector_store: QdrantVectorStore = (
            vector_store
            if vector_store is not None
            else QdrantVectorStore(
                settings=self._settings,
                collection_name=default_collection_name,
            )
        )
        self._default_score_threshold = (
            float(default_score_threshold)
            if default_score_threshold is not None
            else None
        )
        self._ignore_missing_collection = ignore_missing_collection

    @property
    def embedding_provider(self) -> EmbeddingProvider:
        return self._embedding_provider

    @property
    def vector_store(self) -> QdrantVectorStore:
        return self._vector_store

    # ---------------------------------------------------------
    # SecurityKnowledgeRetriever Protocol Implementation
    # ---------------------------------------------------------

    def search(
        self,
        *,
        query: str,
        collection_name: str = DEFAULT_COLLECTION_NAME,
        top_k: int = DEFAULT_TOP_K,
        filters: Mapping[str, Any] | None = None,
        score_threshold: float | None = None,
    ) -> list[RetrievedDocument]:
        """
        Embed query text and retrieve matching security knowledge chunks
        from Qdrant.
        """
        cleaned_query = self._validate_query(query)
        validated_top_k = self._validate_top_k(top_k)
        validated_filters = self._validate_filters(filters)
        effective_threshold = self._resolve_score_threshold(score_threshold)

        try:
            exists = self._vector_store.collection_exists(collection_name)
        except VectorStoreError as exc:
            raise RetrieverExecutionError(
                f"Failed to verify Qdrant collection '{collection_name}': {exc}"
            ) from exc

        if not exists:
            if self._ignore_missing_collection:
                return []
            raise RetrieverCollectionNotFoundError(
                f"Qdrant collection '{collection_name}' does not exist. "
                "Run the security knowledge ingestion pipeline first."
            )

        try:
            query_vector = self._embedding_provider.embed_query(cleaned_query)
        except EmbeddingError as exc:
            raise RetrieverExecutionError(
                f"Failed to embed retrieval query: {exc}"
            ) from exc

        try:
            matches = self._vector_store.search(
                query_vector=query_vector,
                top_k=validated_top_k,
                filters=validated_filters,
                score_threshold=effective_threshold,
                collection_name=collection_name,
            )
        except VectorStoreError as exc:
            raise RetrieverExecutionError(
                f"Vector similarity search failed on '{collection_name}': {exc}"
            ) from exc

        return [match.to_retrieved_document() for match in matches]

    # ---------------------------------------------------------
    # Validation Helpers
    # ---------------------------------------------------------

    @staticmethod
    def _validate_query(query: str) -> str:
        if not isinstance(query, str) or not query.strip():
            raise RetrieverValidationError("Search query cannot be empty.")
        return query.strip()

    @staticmethod
    def _validate_top_k(top_k: int) -> int:
        if (
            isinstance(top_k, bool)
            or not isinstance(top_k, int)
            or not (1 <= top_k <= MAX_TOP_K)
        ):
            raise RetrieverValidationError(
                f"top_k must be an integer between 1 and {MAX_TOP_K}."
            )
        return top_k

    @staticmethod
    def _validate_filters(filters: Mapping[str, Any] | None) -> dict[str, str]:
        try:
            return validate_metadata_filters(filters)
        except MetadataValidationError as exc:
            raise RetrieverValidationError(str(exc)) from exc

    def _resolve_score_threshold(
        self,
        explicit_threshold: float | None,
    ) -> float | None:
        threshold = (
            explicit_threshold
            if explicit_threshold is not None
            else self._default_score_threshold
        )
        if threshold is None:
            return None
        if (
            isinstance(threshold, bool)
            or not isinstance(threshold, (int, float))
            or not math.isfinite(threshold)
        ):
            raise RetrieverValidationError(
                "score_threshold must be a finite float or None."
            )
        return float(threshold)


# ---------------------------------------------------------
# Factory Helper
# ---------------------------------------------------------


def create_security_knowledge_retriever(
    *,
    settings: Settings | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    vector_store: QdrantVectorStore | None = None,
    collection_name: str = DEFAULT_COLLECTION_NAME,
    default_score_threshold: float | None = DEFAULT_SCORE_THRESHOLD,
    ignore_missing_collection: bool = False,
) -> QdrantSecurityRetriever:
    """
    Construct a configured QdrantSecurityRetriever ready for injection into
    RAGTool(retriever=...).
    """
    return QdrantSecurityRetriever(
        settings=settings,
        embedding_provider=embedding_provider,
        vector_store=vector_store,
        default_collection_name=collection_name,
        default_score_threshold=default_score_threshold,
        ignore_missing_collection=ignore_missing_collection,
    )

