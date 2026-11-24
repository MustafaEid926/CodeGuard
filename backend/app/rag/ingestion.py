from collections.abc import Mapping, Sequence
from pathlib import Path
import time
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings
from app.rag.chunking import ChunkingError, DocumentChunker
from app.rag.document_loader import (
    DocumentLoaderError,
    LoadedDocument,
    SecurityDocumentLoader,
)
from app.rag.embeddings import (
    CohereEmbeddingProvider,
    EmbeddingConfigurationError,
    EmbeddingError,
    EmbeddingProvider,
)
from app.rag.metadata import (
    ChunkPayload,
    DEFAULT_COLLECTION_NAME,
    MetadataValidationError,
)
from app.rag.vector_store import (
    DistanceMetric,
    QdrantVectorStore,
    VectorStoreError,
)


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_KNOWLEDGE_DIR: Final[Path] = Path("data/security_knowledge")


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class IngestionError(Exception):
    """Base exception for security knowledge ingestion pipeline operations."""


class IngestionConfigurationError(IngestionError):
    """Raised when the ingestion pipeline is initialized with invalid settings."""


class IngestionValidationError(IngestionError):
    """Raised when ingestion inputs or loaded documents fail validation."""


class IngestionExecutionError(IngestionError):
    """Raised when document loading, chunking, embedding, or Qdrant upsert fails."""


# ---------------------------------------------------------
# Structured Output Models
# ---------------------------------------------------------


class IngestionIssue(BaseModel):
    """Non-fatal diagnostic recorded during a batch ingestion run."""

    model_config = ConfigDict(frozen=True)

    stage: Literal["loading", "chunking", "embedding", "indexing"]
    source_path: str | None = None
    message: str


class IngestionResult(BaseModel):
    """Structured summary returned after executing the RAG ingestion pipeline."""

    model_config = ConfigDict(frozen=True)

    collection_name: str
    source_path: str
    embedding_model: str
    vector_size: int | None = None
    recreated_collection: bool = False
    dry_run: bool = False
    loaded_files_count: int = Field(default=0, ge=0)
    documents_count: int = Field(default=0, ge=0)
    chunks_count: int = Field(default=0, ge=0)
    upserted_count: int = Field(default=0, ge=0)
    upsert_batches: int = Field(default=0, ge=0)
    skipped_files: list[str] = Field(default_factory=list)
    issues: list[IngestionIssue] = Field(default_factory=list)
    duration_seconds: float = Field(ge=0.0)


# ---------------------------------------------------------
# Security Knowledge Ingestion Pipeline
# ---------------------------------------------------------


class SecurityKnowledgeIngestionPipeline:
    """
    End-to-end RAG knowledge ingestion pipeline (Blueprint Section 12.2):

        Knowledge Documents
          -> SecurityDocumentLoader (Load, Extract, Clean, Normalize, Metadata)
          -> DocumentChunker (Structure-aware Chunking + ChunkPayload)
          -> EmbeddingProvider (Cohere 'search_document' Vectors)
          -> QdrantVectorStore (Idempotent UUIDv5 Upsert + Payload Indexing)
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        document_loader: SecurityDocumentLoader | None = None,
        chunker: DocumentChunker | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        vector_store: QdrantVectorStore | None = None,
        collection_name: str = DEFAULT_COLLECTION_NAME,
        distance: DistanceMetric = "cosine",
        default_knowledge_dir: Path | str = DEFAULT_KNOWLEDGE_DIR,
    ) -> None:
        if distance not in {"cosine", "dot", "euclid"}:
            raise IngestionConfigurationError(
                f"Unsupported Qdrant distance metric: '{distance}'."
            )

        self._settings = settings or get_settings()
        self._document_loader = document_loader or SecurityDocumentLoader()
        self._chunker = chunker or DocumentChunker()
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
                collection_name=collection_name,
            )
        )
        self._collection_name = self._vector_store.collection_name
        self._distance: DistanceMetric = distance
        self._default_knowledge_dir = Path(default_knowledge_dir)

    @property
    def collection_name(self) -> str:
        return self._collection_name

    @property
    def vector_store(self) -> QdrantVectorStore:
        return self._vector_store

    @property
    def embedding_provider(self) -> EmbeddingProvider:
        return self._embedding_provider

    # ---------------------------------------------------------
    # Public Ingestion Entry Points
    # ---------------------------------------------------------

    def ingest_directory(
        self,
        knowledge_dir: Path | str | None = None,
        *,
        default_metadata: Mapping[str, Any] | None = None,
        recreate_collection: bool = False,
        replace_existing_documents: bool = False,
        dry_run: bool = False,
        fail_fast: bool = False,
    ) -> IngestionResult:
        """
        Load, chunk, embed, and index all supported security knowledge files
        inside knowledge_dir into Qdrant.
        """
        started_at = time.monotonic()
        target_dir = (
            Path(knowledge_dir)
            if knowledge_dir is not None
            else self._default_knowledge_dir
        )

        try:
            load_result = self._document_loader.load_directory(
                target_dir,
                default_metadata=default_metadata,
                fail_fast=fail_fast,
            )
        except DocumentLoaderError as exc:
            raise IngestionExecutionError(
                f"Failed to load security knowledge directory '{target_dir}': {exc}"
            ) from exc

        issues = [
            IngestionIssue(
                stage="loading",
                source_path=err.file_path,
                message=err.message,
            )
            for err in load_result.errors
        ]

        return self._run_pipeline_on_loaded_documents(
            documents=load_result.documents,
            source_path=load_result.root_path,
            loaded_files_count=load_result.loaded_files_count,
            skipped_files=load_result.skipped_files,
            initial_issues=issues,
            recreate_collection=recreate_collection,
            replace_existing_documents=replace_existing_documents,
            dry_run=dry_run,
            started_at=started_at,
        )

    def ingest_file(
        self,
        file_path: Path | str,
        *,
        knowledge_root: Path | str | None = None,
        default_metadata: Mapping[str, Any] | None = None,
        recreate_collection: bool = False,
        replace_existing_document: bool = True,
        dry_run: bool = False,
    ) -> IngestionResult:
        """
        Load, chunk, embed, and index a single supported security knowledge file.
        """
        started_at = time.monotonic()
        target_file = Path(file_path)

        try:
            documents = self._document_loader.load_file(
                target_file,
                knowledge_root=knowledge_root,
                default_metadata=default_metadata,
            )
        except DocumentLoaderError as exc:
            raise IngestionExecutionError(
                f"Failed to load security knowledge file '{target_file}': {exc}"
            ) from exc

        return self._run_pipeline_on_loaded_documents(
            documents=documents,
            source_path=str(target_file.resolve()),
            loaded_files_count=1,
            skipped_files=[],
            initial_issues=[],
            recreate_collection=recreate_collection,
            replace_existing_documents=replace_existing_document,
            dry_run=dry_run,
            started_at=started_at,
        )

    def ingest_documents(
        self,
        documents: Sequence[LoadedDocument],
        *,
        source_label: str = "in_memory_documents",
        recreate_collection: bool = False,
        replace_existing_documents: bool = False,
        dry_run: bool = False,
    ) -> IngestionResult:
        """
        Chunk, embed, and index an already-loaded sequence of LoadedDocument items.
        """
        started_at = time.monotonic()
        validated_docs: list[LoadedDocument] = []
        for idx, doc in enumerate(documents):
            if not isinstance(doc, LoadedDocument):
                raise IngestionValidationError(
                    f"Item at index {idx} must be a LoadedDocument instance."
                )
            validated_docs.append(doc)

        return self._run_pipeline_on_loaded_documents(
            documents=validated_docs,
            source_path=source_label,
            loaded_files_count=len(validated_docs),
            skipped_files=[],
            initial_issues=[],
            recreate_collection=recreate_collection,
            replace_existing_documents=replace_existing_documents,
            dry_run=dry_run,
            started_at=started_at,
        )

    # ---------------------------------------------------------
    # Core Pipeline Execution
    # ---------------------------------------------------------

    def _run_pipeline_on_loaded_documents(
        self,
        *,
        documents: Sequence[LoadedDocument],
        source_path: str,
        loaded_files_count: int,
        skipped_files: list[str],
        initial_issues: list[IngestionIssue],
        recreate_collection: bool,
        replace_existing_documents: bool,
        dry_run: bool,
        started_at: float,
    ) -> IngestionResult:
        issues = list(initial_issues)

        try:
            chunking_result = self._chunker.chunk_documents(documents)
        except (ChunkingError, MetadataValidationError) as exc:
            raise IngestionExecutionError(
                f"Document chunking failed during ingestion: {exc}"
            ) from exc

        chunks: list[ChunkPayload] = chunking_result.chunks
        known_dimensions = self._peek_embedding_dimensions()

        if dry_run or not chunks:
            if not dry_run and recreate_collection and known_dimensions is not None:
                self._recreate_and_ensure_collection(known_dimensions)
            duration = round(time.monotonic() - started_at, 3)
            return IngestionResult(
                collection_name=self._collection_name,
                source_path=source_path,
                embedding_model=self._embedding_provider.model_name,
                vector_size=known_dimensions,
                recreated_collection=bool(recreate_collection and not dry_run),
                dry_run=dry_run,
                loaded_files_count=loaded_files_count,
                documents_count=len(documents),
                chunks_count=len(chunks),
                upserted_count=0,
                upsert_batches=0,
                skipped_files=skipped_files,
                issues=issues,
                duration_seconds=duration,
            )

        # Generate document chunk embeddings ('search_document' input_type).
        try:
            vectors = self._embedding_provider.embed_documents(
                [chunk.content for chunk in chunks]
            )
        except EmbeddingError as exc:
            raise IngestionExecutionError(
                f"Embedding generation failed during ingestion: {exc}"
            ) from exc

        if not vectors or not vectors[0]:
            raise IngestionExecutionError(
                "Embedding provider returned empty vectors for non-empty chunks."
            )

        vector_size = len(vectors[0])

        try:
            if recreate_collection:
                self._recreate_and_ensure_collection(vector_size)
            else:
                self._vector_store.ensure_collection(
                    vector_size=vector_size,
                    distance=self._distance,
                    collection_name=self._collection_name,
                )

            if replace_existing_documents and not recreate_collection:
                unique_doc_ids = list(
                    dict.fromkeys(chunk.document_id for chunk in chunks)
                )
                for doc_id in unique_doc_ids:
                    self._vector_store.delete_by_document_id(
                        doc_id,
                        collection_name=self._collection_name,
                    )

            upsert_result = self._vector_store.upsert_chunks(
                chunks=chunks,
                vectors=vectors,
                collection_name=self._collection_name,
            )
        except VectorStoreError as exc:
            raise IngestionExecutionError(
                f"Qdrant indexing failed during ingestion: {exc}"
            ) from exc

        duration = round(time.monotonic() - started_at, 3)
        return IngestionResult(
            collection_name=self._collection_name,
            source_path=source_path,
            embedding_model=self._embedding_provider.model_name,
            vector_size=vector_size,
            recreated_collection=recreate_collection,
            dry_run=False,
            loaded_files_count=loaded_files_count,
            documents_count=len(documents),
            chunks_count=len(chunks),
            upserted_count=upsert_result.upserted_count,
            upsert_batches=upsert_result.batches,
            skipped_files=skipped_files,
            issues=issues,
            duration_seconds=duration,
        )

    def _recreate_and_ensure_collection(self, vector_size: int) -> None:
        self._vector_store.delete_collection(self._collection_name)
        self._vector_store.ensure_collection(
            vector_size=vector_size,
            distance=self._distance,
            collection_name=self._collection_name,
        )

    def _peek_embedding_dimensions(self) -> int | None:
        try:
            return self._embedding_provider.dimensions
        except EmbeddingConfigurationError:
            return None


# ---------------------------------------------------------
# Factory Helper
# ---------------------------------------------------------


def create_ingestion_pipeline(
    *,
    settings: Settings | None = None,
    document_loader: SecurityDocumentLoader | None = None,
    chunker: DocumentChunker | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    vector_store: QdrantVectorStore | None = None,
    collection_name: str = DEFAULT_COLLECTION_NAME,
    distance: DistanceMetric = "cosine",
    default_knowledge_dir: Path | str = DEFAULT_KNOWLEDGE_DIR,
) -> SecurityKnowledgeIngestionPipeline:
    """Construct a configured SecurityKnowledgeIngestionPipeline instance."""
    return SecurityKnowledgeIngestionPipeline(
        settings=settings,
        document_loader=document_loader,
        chunker=chunker,
        embedding_provider=embedding_provider,
        vector_store=vector_store,
        collection_name=collection_name,
        distance=distance,
        default_knowledge_dir=default_knowledge_dir,
    )
