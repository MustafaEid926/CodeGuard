from collections.abc import Sequence
import re
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from app.rag.document_loader import LoadedDocument
from app.rag.metadata import ChunkPayload


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

DEFAULT_CHUNK_SIZE: Final[int] = 1_000
DEFAULT_CHUNK_OVERLAP: Final[int] = 150
DEFAULT_MIN_CHUNK_CHARS: Final[int] = 50
MIN_ALLOWED_CHUNK_SIZE: Final[int] = 100

MARKDOWN_HEADING_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(#{1,6})\s+(.+?)\s*#*\s*$"
)
CODE_FENCE_OPEN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[ \t]*(`{3,}|~{3,})"
)


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------


class ChunkingError(Exception):
    """Base exception for security knowledge document chunking."""


class ChunkingConfigurationError(ChunkingError):
    """Raised when DocumentChunker is configured with invalid parameters."""


# ---------------------------------------------------------
# Structured Output Model
# ---------------------------------------------------------


class ChunkingResult(BaseModel):
    """Batch summary returned from chunking security knowledge documents."""

    model_config = ConfigDict(frozen=True)

    chunks: list[ChunkPayload]
    total_documents: int = Field(ge=0)
    total_chunks: int = Field(ge=0)
    avg_chunk_chars: float = Field(default=0.0, ge=0.0)


# ---------------------------------------------------------
# Document Chunker
# ---------------------------------------------------------


class DocumentChunker:
    """
    Structure-aware chunker for CodeGuard security knowledge documents
    (Blueprint Section 12.2).

    Design guarantees:
    - Respects Markdown heading hierarchy and stores it in section_heading.
    - Tracks fenced code blocks so '#' comments inside code are never
      misclassified as headings and secure coding examples stay intact
      whenever they fit within chunk_size.
    - Enforces chunk_size strictly with deterministic, boundary-aware overlap.
    - Emits validated ChunkPayload instances ready for embedding and Qdrant upsert.
    """

    def __init__(
        self,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        chunk_overlap: int = DEFAULT_CHUNK_OVERLAP,
        min_chunk_chars: int = DEFAULT_MIN_CHUNK_CHARS,
    ) -> None:
        if chunk_size < MIN_ALLOWED_CHUNK_SIZE:
            raise ChunkingConfigurationError(
                f"chunk_size must be >= {MIN_ALLOWED_CHUNK_SIZE}."
            )
        if chunk_overlap < 0 or chunk_overlap >= chunk_size:
            raise ChunkingConfigurationError(
                "chunk_overlap must be >= 0 and strictly less than chunk_size."
            )
        if min_chunk_chars < 1 or min_chunk_chars > chunk_size:
            raise ChunkingConfigurationError(
                "min_chunk_chars must be between 1 and chunk_size."
            )

        self._chunk_size = chunk_size
        self._chunk_overlap = chunk_overlap
        self._min_chunk_chars = min_chunk_chars

    @property
    def chunk_size(self) -> int:
        return self._chunk_size

    @property
    def chunk_overlap(self) -> int:
        return self._chunk_overlap

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def chunk_document(self, document: LoadedDocument) -> list[ChunkPayload]:
        """
        Split a single LoadedDocument into deterministic, retrieval-friendly
        ChunkPayload objects.
        """
        sections = self._split_into_sections(
            document.content,
            parse_markdown=(document.file_format == "markdown"),
        )

        raw_chunks: list[tuple[str | None, str]] = []
        for heading, section_body in sections:
            units = self._split_section_into_units(section_body)
            bounded_units: list[str] = []
            for unit in units:
                if len(unit) <= self._chunk_size:
                    bounded_units.append(unit)
                else:
                    bounded_units.extend(self._split_oversized_unit(unit))

            packed = self._pack_units_with_overlap(bounded_units)
            for chunk_text in packed:
                cleaned = chunk_text.strip()
                if cleaned:
                    raw_chunks.append((heading, cleaned))

        # Defensive fallback: guarantee any valid document produces at least 1 chunk.
        if not raw_chunks:
            fallback_slices = self._split_oversized_unit(document.content.strip())
            raw_chunks = [(None, piece) for piece in fallback_slices if piece.strip()]

        total_chunks = len(raw_chunks)
        payloads: list[ChunkPayload] = []
        for idx, (heading, chunk_text) in enumerate(raw_chunks):
            payloads.append(
                ChunkPayload.from_metadata(
                    metadata=document.metadata,
                    content=chunk_text,
                    chunk_index=idx,
                    total_chunks=total_chunks,
                    section_heading=heading,
                )
            )

        return payloads

    def chunk_documents(
        self,
        documents: Sequence[LoadedDocument],
    ) -> ChunkingResult:
        """Chunk a batch of LoadedDocument objects in deterministic order."""
        all_chunks: list[ChunkPayload] = []
        for doc in documents:
            all_chunks.extend(self.chunk_document(doc))

        total_chunks = len(all_chunks)
        avg_chars = (
            round(sum(len(c.content) for c in all_chunks) / total_chunks, 2)
            if total_chunks > 0
            else 0.0
        )

        return ChunkingResult(
            chunks=all_chunks,
            total_documents=len(documents),
            total_chunks=total_chunks,
            avg_chunk_chars=avg_chars,
        )

    # ---------------------------------------------------------
    # Section & Atomic Unit Extraction
    # ---------------------------------------------------------

    @staticmethod
    def _split_into_sections(
        text: str,
        *,
        parse_markdown: bool,
    ) -> list[tuple[str | None, str]]:
        """
        Split text by Markdown headings while ignoring '#' lines inside
        fenced code blocks.
        """
        if not parse_markdown:
            cleaned = text.strip()
            return [(None, cleaned)] if cleaned else []

        sections: list[tuple[str | None, str]] = []
        heading_stack: list[tuple[int, str]] = []
        current_heading: str | None = None
        buffer: list[str] = []

        in_fence = False
        fence_char = ""
        fence_len = 0

        for line in text.splitlines():
            # Track fenced code block open/close transitions.
            if not in_fence:
                open_match = CODE_FENCE_OPEN_PATTERN.match(line)
                if open_match:
                    marker = open_match.group(1)
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
                    buffer.append(line)
                    continue
            else:
                buffer.append(line)
                stripped = line.strip()
                if (
                    len(stripped) >= fence_len
                    and set(stripped) == {fence_char}
                ):
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                continue

            heading_match = MARKDOWN_HEADING_PATTERN.match(line.strip())
            if heading_match:
                body = "\n".join(buffer).strip()
                if body:
                    sections.append((current_heading, body))
                buffer = []

                level = len(heading_match.group(1))
                title = heading_match.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                heading_stack.append((level, title))
                current_heading = " > ".join(item[1] for item in heading_stack)
                continue

            buffer.append(line)

        trailing_body = "\n".join(buffer).strip()
        if trailing_body:
            sections.append((current_heading, trailing_body))

        # Handle heading-only markdown documents without losing content.
        if not sections and current_heading is not None:
            sections.append((current_heading, current_heading))

        return sections

    @staticmethod
    def _split_section_into_units(section_text: str) -> list[str]:
        """
        Break a section into atomic units:
        - Fenced code blocks remain intact as single units.
        - Prose blocks split on blank lines (paragraphs).
        """
        units: list[str] = []
        paragraph_lines: list[str] = []
        code_lines: list[str] = []

        in_fence = False
        fence_char = ""
        fence_len = 0

        def flush_paragraph() -> None:
            nonlocal paragraph_lines
            joined = "\n".join(paragraph_lines).strip()
            if joined:
                units.append(joined)
            paragraph_lines = []

        for line in section_text.splitlines():
            if not in_fence:
                open_match = CODE_FENCE_OPEN_PATTERN.match(line)
                if open_match:
                    flush_paragraph()
                    marker = open_match.group(1)
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
                    code_lines = [line]
                    continue

                if not line.strip():
                    flush_paragraph()
                else:
                    paragraph_lines.append(line)
            else:
                code_lines.append(line)
                stripped = line.strip()
                if (
                    len(stripped) >= fence_len
                    and set(stripped) == {fence_char}
                ):
                    units.append("\n".join(code_lines).strip())
                    code_lines = []
                    in_fence = False
                    fence_char = ""
                    fence_len = 0

        flush_paragraph()
        if code_lines:
            units.append("\n".join(code_lines).strip())

        return units

    # ---------------------------------------------------------
    # Packing & Oversized Unit Splitting
    # ---------------------------------------------------------

    def _pack_units_with_overlap(self, units: list[str]) -> list[str]:
        """
        Pack bounded units into chunks <= chunk_size with trailing overlap.
        """
        if not units:
            return []

        chunks: list[str] = []
        current_parts: list[str] = []
        current_len = 0

        for unit in units:
            sep_len = 2 if current_parts else 0
            if current_parts and current_len + sep_len + len(unit) > self._chunk_size:
                flushed = "\n\n".join(current_parts)
                chunks.append(flushed)

                overlap = self._extract_overlap(flushed)
                if overlap and len(overlap) + 2 + len(unit) <= self._chunk_size:
                    current_parts = [overlap, unit]
                    current_len = len(overlap) + 2 + len(unit)
                else:
                    current_parts = [unit]
                    current_len = len(unit)
            else:
                current_parts.append(unit)
                current_len += sep_len + len(unit)

        if current_parts:
            tail = "\n\n".join(current_parts)
            if (
                chunks
                and len(tail) < self._min_chunk_chars
                and len(chunks[-1]) + 2 + len(tail) <= self._chunk_size
            ):
                chunks[-1] = f"{chunks[-1]}\n\n{tail}"
            else:
                chunks.append(tail)

        return chunks

    def _split_oversized_unit(self, unit: str) -> list[str]:
        """
        Split a single unit larger than chunk_size on line boundaries first,
        falling back to word/character slicing with guaranteed forward progress.
        """
        if len(unit) <= self._chunk_size:
            return [unit]

        lines = unit.splitlines()
        if len(lines) > 1:
            line_chunks: list[str] = []
            current_lines: list[str] = []
            current_len = 0

            for line in lines:
                if len(line) > self._chunk_size:
                    if current_lines:
                        line_chunks.append("\n".join(current_lines).strip())
                        current_lines = []
                        current_len = 0
                    line_chunks.extend(self._slice_long_text(line))
                    continue

                sep_len = 1 if current_lines else 0
                if current_lines and current_len + sep_len + len(line) > self._chunk_size:
                    flushed = "\n".join(current_lines).strip()
                    if flushed:
                        line_chunks.append(flushed)

                    overlap = self._extract_overlap(flushed)
                    if overlap and len(overlap) + 1 + len(line) <= self._chunk_size:
                        current_lines = [overlap, line]
                        current_len = len(overlap) + 1 + len(line)
                    else:
                        current_lines = [line]
                        current_len = len(line)
                else:
                    current_lines.append(line)
                    current_len += sep_len + len(line)

            if current_lines:
                tail = "\n".join(current_lines).strip()
                if tail:
                    line_chunks.append(tail)

            return [c for c in line_chunks if c]

        return self._slice_long_text(unit)

    def _slice_long_text(self, text: str) -> list[str]:
        """
        Slice a single oversized line into chunks <= chunk_size, preferring
        whitespace boundaries while guaranteeing forward progress.
        """
        pieces: list[str] = []
        start = 0
        total_len = len(text)

        while start < total_len:
            end = min(start + self._chunk_size, total_len)
            if end < total_len:
                split_at = text.rfind(" ", start + (self._chunk_size // 2), end)
                if split_at > start:
                    end = split_at

            piece = text[start:end].strip()
            if piece:
                pieces.append(piece)

            if end >= total_len:
                break

            next_start = max(start + 1, end - self._chunk_overlap)
            if (
                next_start < end
                and next_start > start
                and not text[next_start - 1].isspace()
            ):
                space_after = text.find(" ", next_start, end)
                if space_after != -1 and space_after + 1 < end:
                    next_start = space_after + 1

            start = next_start

        return pieces

    def _extract_overlap(self, chunk_text: str) -> str:
        """
        Extract up to chunk_overlap trailing characters from chunk_text,
        snapping to a newline or word boundary when available.
        """
        if self._chunk_overlap == 0 or not chunk_text:
            return ""
        if len(chunk_text) <= self._chunk_overlap:
            return chunk_text

        raw_tail = chunk_text[-self._chunk_overlap :]
        newline_pos = raw_tail.find("\n")
        if 0 <= newline_pos < len(raw_tail) - 1:
            candidate = raw_tail[newline_pos + 1 :].strip()
            if candidate:
                return candidate

        space_pos = raw_tail.find(" ")
        if 0 <= space_pos < len(raw_tail) - 1:
            candidate = raw_tail[space_pos + 1 :].strip()
            if candidate:
                return candidate

        return raw_tail.strip()
    