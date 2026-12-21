from threatgraph.retrieval.embeddings import (
    build_entity_text,
    compute_text_hash,
    run_embedding_pipeline,
)


class FakeBatchEmbedder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    def embed_query(self, text: str) -> list[float]:
        return [1.0, 0.0, 0.0]

    def embed_batch(self, texts: tuple[str, ...]) -> tuple[list[float], ...]:
        self.calls.append(texts)
        return tuple([1.0, 0.0, 0.0] for _ in texts)


class FakeEmbeddingStore:
    def __init__(self) -> None:
        self.hashes: dict[str, str | None] = {"e1": None, "e2": None}
        self.vectors: dict[str, list[float]] = {}

    def fetch_entities_for_embedding(self) -> tuple[tuple[str, str, str | None], ...]:
        return (
            ("e1", "APT28 (IntrusionSet). Russian group.", self.hashes["e1"]),
            ("e2", "Zebrocy (Malware). Backdoor.", self.hashes["e2"]),
        )

    def upsert_embeddings(self, rows: tuple[tuple[str, list[float], str, str], ...]) -> int:
        for eid, vec, th, _ in rows:
            self.vectors[eid] = vec
            self.hashes[eid] = th
        return len(rows)


def test_build_entity_text_and_hash_invalidation() -> None:
    t1 = build_entity_text("APT28", "IntrusionSet", ("APT28", "Fancy Bear"), "Espionage group.")
    assert t1 == "APT28 (IntrusionSet). Also known as: Fancy Bear. Espionage group."
    assert compute_text_hash(t1, "m1") != compute_text_hash(t1, "m2")


def test_embedding_pipeline_is_incremental() -> None:
    store = FakeEmbeddingStore()
    embedder = FakeBatchEmbedder()

    r1 = run_embedding_pipeline(store, embedder, model_name="test-model")
    assert r1.total_entities == 2
    assert r1.embedded_count == 2
    assert r1.skipped_unchanged == 0
    assert len(embedder.calls) == 1

    # Second run skips everything when text & model haven't changed.
    r2 = run_embedding_pipeline(store, embedder, model_name="test-model")
    assert r2.embedded_count == 0
    assert r2.skipped_unchanged == 2
    assert len(embedder.calls) == 1

    # Model change invalidates hashes and re-embeds.
    r3 = run_embedding_pipeline(store, embedder, model_name="test-model-v2")
    assert r3.embedded_count == 2
    assert r3.skipped_unchanged == 0
