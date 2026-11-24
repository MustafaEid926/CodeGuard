from types import SimpleNamespace
from typing import Any

import pytest

from app.core.config import Settings
from app.rag.embeddings import (
    CohereEmbeddingProvider,
    DEFAULT_COHERE_EMBEDDING_MODEL,
    EmbeddingConfigurationError,
    EmbeddingExecutionError,
    EmbeddingProvider,
    EmbeddingValidationError,
    create_embedding_provider,
)


class FakeCohereClient:
    """Test double supporting Cohere v5 ClientV2.embed() response structure."""

    def __init__(
        self,
        *,
        dim: int = 4,
        legacy_list_format: bool = False,
        override_vectors: list[list[float]] | None = None,
        error: Exception | None = None,
    ) -> None:
        self._dim = dim
        self._legacy_list_format = legacy_list_format
        self._override_vectors = override_vectors
        self._error = error
        self.calls: list[dict[str, Any]] = []

    def embed(
        self,
        *,
        texts: list[str],
        model: str,
        input_type: str,
        embedding_types: list[str],
        truncate: str,
    ) -> Any:
        self.calls.append(
            {
                "texts": list(texts),
                "model": model,
                "input_type": input_type,
                "embedding_types": list(embedding_types),
                "truncate": truncate,
            }
        )
        if self._error is not None:
            raise self._error

        if self._override_vectors is not None:
            vectors = self._override_vectors
        else:
            vectors = [
                [float(idx + 1) / (pos + 1) for pos in range(self._dim)]
                for idx in range(len(texts))
            ]

        if self._legacy_list_format:
            return SimpleNamespace(embeddings=vectors)

        return SimpleNamespace(embeddings=SimpleNamespace(float_=vectors))


# ---------------------------------------------------------
# Document & Query Embedding Tests
# ---------------------------------------------------------


def test_embed_documents_batches_requests_and_uses_search_document_input_type() -> None:
    client = FakeCohereClient(dim=4)
    provider = CohereEmbeddingProvider(
        model_name="embed-english-v3.0",
        client=client,
        batch_size=2,
        expected_dimensions=4,
    )

    assert isinstance(provider, EmbeddingProvider)

    texts = [
        "Chunk 1: Use parameterized queries.",
        "Chunk 2: Escape HTML output.",
        "Chunk 3: Block private IPs to prevent SSRF.",
        "Chunk 4: Enforce non-root containers.",
        "Chunk 5: Validate archive paths against Zip Slip.",
    ]
    vectors = provider.embed_documents(texts)

    assert len(vectors) == 5
    assert all(len(v) == 4 for v in vectors)
    # 5 texts with batch_size=2 -> 3 API calls (2 + 2 + 1)
    assert len(client.calls) == 3
    assert [len(c["texts"]) for c in client.calls] == [2, 2, 1]
    assert all(c["input_type"] == "search_document" for c in client.calls)
    assert all(c["model"] == "embed-english-v3.0" for c in client.calls)
    assert all(c["embedding_types"] == ["float"] for c in client.calls)


def test_embed_query_uses_search_query_input_type_and_supports_legacy_response() -> None:
    client = FakeCohereClient(dim=4, legacy_list_format=True)
    provider = CohereEmbeddingProvider(
        model_name="embed-english-light-v3.0",
        client=client,
        expected_dimensions=4,
    )

    vector = provider.embed_query("  SQL injection remediation Python  ")

    assert len(vector) == 4
    assert len(client.calls) == 1
    assert client.calls[0]["input_type"] == "search_query"
    assert client.calls[0]["texts"] == ["SQL injection remediation Python"]


def test_known_cohere_model_dimensions_and_spec_from_settings() -> None:
    settings = Settings(
        app_env="testing",
        embedding_model="embed-english-light-v3.0",
    )
    provider = create_embedding_provider(
        settings=settings,
        client=FakeCohereClient(dim=384),
    )

    spec = provider.get_spec()
    assert spec.provider == "cohere"
    assert spec.model_name == "embed-english-light-v3.0"
    assert spec.dimensions == 384

    default_provider = CohereEmbeddingProvider(
        settings=Settings(app_env="testing", embedding_model=None),
        client=FakeCohereClient(dim=1024),
    )
    assert default_provider.model_name == DEFAULT_COHERE_EMBEDDING_MODEL
    assert default_provider.dimensions == 1024


def test_embed_documents_empty_sequence_returns_empty_without_api_call() -> None:
    client = FakeCohereClient(error=AssertionError("API must not be called"))
    provider = CohereEmbeddingProvider(client=client, expected_dimensions=4)

    assert provider.embed_documents([]) == []
    assert client.calls == []


def test_custom_model_learns_dimension_on_first_call_and_enforces_consistency() -> None:
    client = FakeCohereClient(dim=6)
    provider = CohereEmbeddingProvider(
        model_name="custom-cohere-embed",
        client=client,
    )

    with pytest.raises(EmbeddingConfigurationError, match="not known yet"):
        _ = provider.dimensions

    vec = provider.embed_query("test query")
    assert len(vec) == 6
    assert provider.dimensions == 6


# ---------------------------------------------------------
# Validation & Error Handling Tests
# ---------------------------------------------------------


def test_rejects_empty_query_blank_document_and_single_string_input() -> None:
    provider = CohereEmbeddingProvider(
        client=FakeCohereClient(dim=4),
        expected_dimensions=4,
    )

    with pytest.raises(EmbeddingValidationError, match="Query text cannot be empty"):
        provider.embed_query("   ")

    with pytest.raises(EmbeddingValidationError, match="cannot be empty"):
        provider.embed_documents(["valid chunk", "   "])

    with pytest.raises(EmbeddingValidationError, match="sequence of strings"):
        provider.embed_documents("not a list")  # type: ignore[arg-type]


def test_rejects_dimension_mismatch_count_mismatch_and_non_finite_values() -> None:
    # 1) Dimension mismatch
    dim_provider = CohereEmbeddingProvider(
        client=FakeCohereClient(override_vectors=[[0.1, 0.2, 0.3]]),
        expected_dimensions=4,
    )
    with pytest.raises(EmbeddingValidationError, match="dimension mismatch"):
        dim_provider.embed_query("sqli")

    # 2) Count mismatch
    count_provider = CohereEmbeddingProvider(
        client=FakeCohereClient(override_vectors=[[0.1, 0.2, 0.3, 0.4]]),
        expected_dimensions=4,
    )
    with pytest.raises(EmbeddingValidationError, match="count mismatch"):
        count_provider.embed_documents(["doc1", "doc2"])

    # 3) Non-finite float (NaN / Inf)
    nan_provider = CohereEmbeddingProvider(
        client=FakeCohereClient(override_vectors=[[0.1, float("nan"), 0.3, 0.4]]),
        expected_dimensions=4,
    )
    with pytest.raises(EmbeddingValidationError, match="Non-finite"):
        nan_provider.embed_query("sqli")

    # 4) Boolean inside vector
    bool_provider = CohereEmbeddingProvider(
        client=FakeCohereClient(override_vectors=[[True, 0.2, 0.3, 0.4]]),  # type: ignore[list-item]
        expected_dimensions=4,
    )
    with pytest.raises(EmbeddingValidationError, match="Non-numeric"):
        bool_provider.embed_query("sqli")


def test_missing_cohere_api_key_raises_configuration_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("COHERE_API_KEY", raising=False)
    provider = CohereEmbeddingProvider(
        settings=Settings(app_env="testing"),
        client=None,
    )

    with pytest.raises(EmbeddingConfigurationError, match="COHERE_API_KEY"):
        provider.embed_query("test query")


def test_api_failure_wrapped_in_embedding_execution_error() -> None:
    client = FakeCohereClient(error=RuntimeError("429 Too Many Requests"))
    provider = CohereEmbeddingProvider(client=client, expected_dimensions=4)

    with pytest.raises(EmbeddingExecutionError, match="429 Too Many Requests"):
        provider.embed_query("test query")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"batch_size": 0},
        {"batch_size": 97},
        {"expected_dimensions": 0},
    ],
)
def test_invalid_provider_configuration_raises(kwargs: dict[str, Any]) -> None:
    with pytest.raises(EmbeddingConfigurationError):
        CohereEmbeddingProvider(**kwargs)

