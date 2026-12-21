"""Pure Reciprocal Rank Fusion (RRF) for hybrid search.

Combines ranked candidate lists from heterogeneous retrieval channels
(exact alias, Lucene BM25 full-text, HNSW vector cosine) without needing
incompatible raw scores to be calibrated onto the same scale:

    score(id) = sum_c  weight_c / (k + rank_c(id))   where rank is 1-based.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from threatgraph.domain.responses import EntitySummary


@dataclass(frozen=True)
class RankedChannel:
    name: str
    items: tuple[EntitySummary, ...]
    weight: float = 1.0


def reciprocal_rank_fusion(
    channels: tuple[RankedChannel, ...],
    *,
    k: int = 60,
    limit: int = 10,
) -> tuple[EntitySummary, ...]:
    """Fuse multiple ranked entity lists into one deterministic top-`limit` ranking."""
    scores: dict[str, float] = defaultdict(float)
    best_item: dict[str, EntitySummary] = {}

    for channel in channels:
        seen_in_channel: set[str] = set()
        rank = 0
        for item in channel.items:
            if item.id in seen_in_channel:
                continue
            seen_in_channel.add(item.id)
            rank += 1
            scores[item.id] += channel.weight / (k + rank)
            if item.id not in best_item:
                best_item[item.id] = item

    # Deterministic tie-break by entity ID so eval results never flicker.
    ordered_ids = sorted(scores, key=lambda eid: (-scores[eid], eid))[:limit]
    return tuple(
        best_item[eid].model_copy(update={"score": round(scores[eid], 5)}) for eid in ordered_ids
    )
