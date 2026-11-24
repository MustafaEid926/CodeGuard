from collections.abc import Sequence
import math
import os
from typing import Any, Final, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings


# ---------------------------------------------------------
# Types & Constants
# ---------------------------------------------------------

CohereInputType = Literal["search_document", "search_query"]

DEFAULT_COHERE_EMBEDDING_MODEL: Final[str] = "embed-english-v3.0"
DEFAULT_COHERE_BATCH_SIZE: Final[int] = 96
MAX_COHERE_BATCH_SIZE: Final[int] = 96
DEFAULT_COHERE_TRUNCATE: Final[str] = "END"

KNOWN_COHERE_MODEL_DIMENSIONS: Final[dict[str, int]] = {
    "embed-english-v3.0": 1024,
    "embed-multilingual-v3.0": 1024,
    "embed-english-light-v3.0": 384,
    "embed-multilingual-light-v3.0": 384,
    "embed-v4.0": 1536,
}


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class EmbeddingError(Exception):
    """Base exception for RAG embedding operations."""


class EmbeddingConfigurationError(EmbeddingError):
    """Raised when the embedding provider is missing credentials or misconfigured."""


class EmbeddingValidationError(EmbeddingError):
    """Raised when input texts or returned embedding vectors violate constraints."""


class EmbeddingExecutionError(EmbeddingError):
    """Raised when the underlying embedding provider API call fails."""


# ---------------------------------------------------------
# Metadata & Provider Contract
# ---------------------------------------------------------


class EmbeddingModelSpec(BaseModel):
    """
    Identifies the active embedding model and vector dimension so ingestion
    and retrieval remain strictly consistent (Blueprint Section 12.3).
    """

    model_config = ConfigDict(frozen=True)

    provider: str = Field(min_length=1)
    model_name: str = Field(min_length=1)
    dimensions: int = Field(gt=0)


@runtime_checkable
class EmbeddingProvider(Protocol):
    """
    Abstract contract for document and query embedding generation used by
    the RAG ingestion and retrieval pipelines.
    """

    @property
    def model_name(self) -> str: ...

    @property
    def dimensions(self) -> int: ...

    def get_spec(self) -> EmbeddingModelSpec: ...

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        """Generate embedding vectors for knowledge base document chunks."""
        ...

    def embed_query(self, query: str) -> list[float]:
        """Generate an embedding vector for a retrieval search query."""
        ...


# ---------------------------------------------------------
# Cohere Embedding Provider
# ---------------------------------------------------------


class CohereEmbeddingProvider:
    """
    Controlled Cohere embedding provider for CodeGuard's RAG system.

    Design & safety guarantees:
    - Uses explicit Cohere input_type differentiation ('search_document' for
      ingestion chunks vs 'search_query' for retrieval queries).
    - Automatically batches requests to respect Cohere's 96-text batch limit.
    - Enforces consistent vector dimensionality and finite float values on
      every returned vector so Qdrant ingestion and search never drift.
    - Supports lazy SDK initialization and client injection for isolated tests.
    - Never logs or exposes API keys.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        model_name: str | None = None,
        api_key: str | None = None,
        client: Any | None = None,
        batch_size: int = DEFAULT_COHERE_BATCH_SIZE,
        expected_dimensions: int | None = None,
        truncate: str = DEFAULT_COHERE_TRUNCATE,
    ) -> None:
        if not (1 <= batch_size <= MAX_COHERE_BATCH_SIZE):
            raise EmbeddingConfigurationError(
                f"batch_size must be between 1 and {MAX_COHERE_BATCH_SIZE}."
            )
        if expected_dimensions is not None and expected_dimensions <= 0:
            raise EmbeddingConfigurationError(
                "expected_dimensions must be a positive integer."
            )

        self._settings = settings or get_settings()
        resolved_model = (
            (model_name or self._settings.embedding_model or DEFAULT_COHERE_EMBEDDING_MODEL)
            .strip()
        )
        if not resolved_model:
            raise EmbeddingConfigurationError("Embedding model_name cannot be empty.")

        self._model_name = resolved_model
        self._explicit_api_key = api_key
        self._client = client
        self._batch_size = batch_size
        self._truncate = truncate

        inferred_dims = KNOWN_COHERE_MODEL_DIMENSIONS.get(resolved_model)
        self._dimensions: int | None = (
            expected_dimensions if expected_dimensions is not None else inferred_dims
        )

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def dimensions(self) -> int:
        if self._dimensions is None:
            raise EmbeddingConfigurationError(
                f"Vector dimensions for custom model '{self._model_name}' are "
                "not known yet. Pass expected_dimensions explicitly or run an "
                "embedding call first."
            )
        return self._dimensions

    def get_spec(self) -> EmbeddingModelSpec:
        """Return the validated provider/model/dimension specification."""
        return EmbeddingModelSpec(
            provider="cohere",
            model_name=self._model_name,
            dimensions=self.dimensions,
        )

    # ---------------------------------------------------------
    # Public Embedding API
    # ---------------------------------------------------------

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        """
        Embed one or more knowledge document chunks using Cohere's
        'search_document' input_type with automatic batching.
        """
        cleaned_texts = self._validate_texts(texts)
        if not cleaned_texts:
            return []

        all_vectors: list[list[float]] = []
        for start in range(0, len(cleaned_texts), self._batch_size):
            batch = cleaned_texts[start : start + self._batch_size]
            batch_vectors = self._embed_batch(
                texts=batch,
                input_type="search_document",
            )
            all_vectors.extend(batch_vectors)

        return all_vectors

    def embed_query(self, query: str) -> list[float]:
        """
        Embed a single retrieval query using Cohere's 'search_query' input_type.
        """
        if not isinstance(query, str) or not query.strip():
            raise EmbeddingValidationError("Query text cannot be empty.")

        vectors = self._embed_batch(
            texts=[query.strip()],
            input_type="search_query",
        )
        return vectors[0]

    # ---------------------------------------------------------
    # Client Initialization & API Invocation
    # ---------------------------------------------------------

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client

        api_key = self._resolve_api_key()
        try:
            import cohere
        except ImportError as exc:
            raise EmbeddingConfigurationError(
                "The 'cohere' Python package is required for Cohere embeddings. "
                "Install it with: pip install cohere"
            ) from exc

        try:
            if hasattr(cohere, "ClientV2"):
                self._client = cohere.ClientV2(api_key=api_key)
            else:
                self._client = cohere.Client(api_key=api_key)
        except Exception as exc:
            raise EmbeddingConfigurationError(
                f"Failed to initialize Cohere client: {exc}"
            ) from exc

        return self._client

    def _resolve_api_key(self) -> str:
        if self._explicit_api_key and self._explicit_api_key.strip():
            return self._explicit_api_key.strip()

        settings_key = getattr(self._settings, "cohere_api_key", None)
        if settings_key is not None:
            secret = (
                settings_key.get_secret_value()
                if hasattr(settings_key, "get_secret_value")
                else str(settings_key)
            ).strip()
            if secret:
                return secret

        env_key = os.environ.get("COHERE_API_KEY", "").strip()
        if env_key:
            return env_key

        raise EmbeddingConfigurationError(
            "COHERE_API_KEY is not configured. Set COHERE_API_KEY in the "
            "backend environment or application settings."
        )

    def _embed_batch(
        self,
        *,
        texts: list[str],
        input_type: CohereInputType,
    ) -> list[list[float]]:
        client = self._get_client()

        try:
            response = client.embed(
                texts=texts,
                model=self._model_name,
                input_type=input_type,
                embedding_types=["float"],
                truncate=self._truncate,
            )
        except Exception as exc:
            raise EmbeddingExecutionError(
                f"Cohere embed API call failed for model '{self._model_name}': {exc}"
            ) from exc

        raw_vectors = self._extract_float_vectors(response)
        return self._validate_vectors(raw_vectors, expected_count=len(texts))

    # ---------------------------------------------------------
    # Response Extraction & Vector Integrity Validation
    # ---------------------------------------------------------

    @staticmethod
    def _extract_float_vectors(response: Any) -> Any:
        """
        Support both Cohere SDK v5 ClientV2 responses (embeddings.float_)
        and legacy / dict-based responses (embeddings as list[list[float]]).
        """
        embeddings = (
            response.get("embeddings")
            if isinstance(response, dict)
            else getattr(response, "embeddings", None)
        )
        if embeddings is None:
            raise EmbeddingValidationError(
                "Cohere response is missing 'embeddings' field."
            )

        if isinstance(embeddings, list):
            return embeddings

        if isinstance(embeddings, dict):
            float_vecs = embeddings.get("float") or embeddings.get("float_")
            if float_vecs is not None:
                return float_vecs

        float_attr = getattr(embeddings, "float_", None)
        if float_attr is not None:
            return float_attr

        float_alt = getattr(embeddings, "float", None)
        if float_alt is not None:
            return float_alt

        raise EmbeddingValidationError(
            "Unable to extract float vectors from Cohere embed response."
        )

    def _validate_vectors(
        self,
        raw_vectors: Any,
        *,
        expected_count: int,
    ) -> list[list[float]]:
        if not isinstance(raw_vectors, Sequence) or isinstance(
            raw_vectors, (str, bytes)
        ):
            raise EmbeddingValidationError(
                "Embedding provider returned a non-sequence embeddings payload."
            )

        if len(raw_vectors) != expected_count:
            raise EmbeddingValidationError(
                f"Embedding count mismatch: expected {expected_count} vector(s), "
                f"received {len(raw_vectors)}."
            )

        validated: list[list[float]] = []
        for idx, raw_vec in enumerate(raw_vectors):
            if not isinstance(raw_vec, Sequence) or isinstance(
                raw_vec, (str, bytes)
            ):
                raise EmbeddingValidationError(
                    f"Embedding at index {idx} is not a numeric sequence."
                )

            if len(raw_vec) == 0:
                raise EmbeddingValidationError(
                    f"Embedding at index {idx} is empty."
                )

            if self._dimensions is None:
                self._dimensions = len(raw_vec)
            elif len(raw_vec) != self._dimensions:
                raise EmbeddingValidationError(
                    f"Embedding dimension mismatch at index {idx}: "
                    f"expected {self._dimensions}, got {len(raw_vec)}."
                )

            cleaned_vec: list[float] = []
            for value in raw_vec:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise EmbeddingValidationError(
                        f"Non-numeric value encountered in embedding at index {idx}."
                    )
                fval = float(value)
                if not math.isfinite(fval):
                    raise EmbeddingValidationError(
                        f"Non-finite float encountered in embedding at index {idx}."
                    )
                cleaned_vec.append(fval)

            validated.append(cleaned_vec)

        return validated

    @staticmethod
    def _validate_texts(texts: Sequence[str]) -> list[str]:
        if isinstance(texts, (str, bytes)):
            raise EmbeddingValidationError(
                "embed_documents expects a sequence of strings, not a single string."
            )
        cleaned: list[str] = []
        for idx, text in enumerate(texts):
            if not isinstance(text, str) or not text.strip():
                raise EmbeddingValidationError(
                    f"Document text at index {idx} cannot be empty."
                )
            cleaned.append(text.strip())
        return cleaned


# ---------------------------------------------------------
# Factory Helper
# ---------------------------------------------------------


def create_embedding_provider(
    settings: Settings | None = None,
    *,
    model_name: str | None = None,
    api_key: str | None = None,
    client: Any | None = None,
    expected_dimensions: int | None = None,
) -> CohereEmbeddingProvider:
    """
    Create the configured CodeGuard RAG embedding provider (Cohere).
    """
    return CohereEmbeddingProvider(
        settings=settings,
        model_name=model_name,
        api_key=api_key,
        client=client,
        expected_dimensions=expected_dimensions,
    )