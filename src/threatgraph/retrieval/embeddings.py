"""Incremental local embedding pipeline (sentence-transformers/all-MiniLM-L6-v2, 384-d).

Design points:
- `build_entity_text` + `compute_text_hash` are pure functions, testable without torch.
- `text_hash` includes `model_name` so changing models or entity descriptions triggers
  re-embedding automatically, while unchanged entities are skipped (idempotent & fast).
- `LocalEmbedder` implements `Embedder` lazily so core CLI/tests work even without
  the optional `embeddings` extra installed.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Protocol

from threatgraph.progress import make_progress

DEFAULT_EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
DEFAULT_EMBEDDING_DIM = 384


class BatchEmbedder(Protocol):
    def embed_query(self, text: str) -> list[float]: ...
    def embed_batch(self, texts: tuple[str, ...]) -> tuple[list[float], ...]: ...


class EmbeddingStore(Protocol):
    def fetch_entities_for_embedding(self) -> tuple[tuple[str, str, str | None], ...]:
        """Return `(entity_id, text_to_embed, existing_text_hash)` for all active entities."""
        ...

    def upsert_embeddings(
        self,
        rows: tuple[tuple[str, list[float], str, str], ...],
    ) -> int:
        """Write `(entity_id, embedding, text_hash, model_name)` in batches."""
        ...


@dataclass(frozen=True)
class EmbeddingReport:
    model_name: str
    total_entities: int
    embedded_count: int
    skipped_unchanged: int
    elapsed_seconds: float


def build_entity_text(
    name: str,
    entity_type: str,
    aliases: tuple[str, ...],
    description: str,
) -> str:
    """Format canonical text to embed (excludes raw URLs/refs to avoid noise)."""
    other_aliases = [a for a in aliases if a.lower() != name.lower()]
    alias_part = f" Also known as: {', '.join(other_aliases[:15])}." if other_aliases else ""
    desc_part = f" {description.strip()}" if description.strip() else ""
    return f"{name} ({entity_type}).{alias_part}{desc_part}".strip()


def compute_text_hash(text: str, model_name: str = DEFAULT_EMBEDDING_MODEL) -> str:
    """Hash `(model_name, text)` so model upgrades or text edits invalidate old vectors."""
    payload = f"{model_name}\n{text}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


class LocalEmbedder:
    """Lazy wrapper around `SentenceTransformer` implementing `Embedder` + `BatchEmbedder`."""

    def __init__(self, model_name: str = DEFAULT_EMBEDDING_MODEL) -> None:
        self.model_name = model_name
        self._model: Any = None

    def _get_model(self) -> Any:
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name)
        return self._model

    def embed_query(self, text: str) -> list[float]:
        vec = self._get_model().encode([text], normalize_embeddings=True)[0]
        return [float(x) for x in vec.tolist()]

    def embed_batch(self, texts: tuple[str, ...]) -> tuple[list[float], ...]:
        if not texts:
            return ()
        vecs = self._get_model().encode(
            list(texts),
            batch_size=64,
            show_progress_bar=False,
            normalize_embeddings=True,
        )
        return tuple([float(x) for x in row.tolist()] for row in vecs)


def try_default_embedder(model_name: str = DEFAULT_EMBEDDING_MODEL) -> LocalEmbedder | None:
    """Return `LocalEmbedder` if `sentence-transformers` is installed, else `None`."""
    try:
        import importlib.util

        if importlib.util.find_spec("sentence_transformers") is None:
            return None
    except Exception:
        return None
    return LocalEmbedder(model_name=model_name)


def run_embedding_pipeline(
    store: EmbeddingStore,
    embedder: BatchEmbedder,
    *,
    model_name: str = DEFAULT_EMBEDDING_MODEL,
    batch_size: int = 256,
) -> EmbeddingReport:
    """Incrementally embed only entities whose `(model_name, text)` hash changed."""
    t0 = time.perf_counter()
    candidates = store.fetch_entities_for_embedding()

    to_embed: list[tuple[str, str, str]] = []
    skipped = 0
    for entity_id, text, existing_hash in candidates:
        new_hash = compute_text_hash(text, model_name=model_name)
        if existing_hash == new_hash:
            skipped += 1
            continue
        to_embed.append((entity_id, text, new_hash))

    embedded = 0
    if to_embed:
        with make_progress() as progress:
            task = progress.add_task("Computing embeddings", total=len(to_embed))
            for i in range(0, len(to_embed), batch_size):
                chunk = to_embed[i : i + batch_size]
                texts = tuple(item[1] for item in chunk)
                vectors = embedder.embed_batch(texts)
                rows = tuple(
                    (entity_id, vec, text_hash, model_name)
                    for (entity_id, _, text_hash), vec in zip(chunk, vectors, strict=True)
                )
                embedded += store.upsert_embeddings(rows)
                progress.advance(task, len(chunk))

    return EmbeddingReport(
        model_name=model_name,
        total_entities=len(candidates),
        embedded_count=embedded,
        skipped_unchanged=skipped,
        elapsed_seconds=round(time.perf_counter() - t0, 3),
    )
