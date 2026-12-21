"""Tests for OpenCTI polynomial indicator decay & auto-revocation (Phase 5)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from threatgraph.domain.models import EntityType
from threatgraph.domain.opencti import (
    BUILT_IN_DECAY_RULE_DOMAIN_NAME,
    BUILT_IN_DECAY_RULE_FILE_ARTEFACT,
    BUILT_IN_DECAY_RULE_IP_URL,
    DECAY_FACTOR,
    FALLBACK_DECAY_RULE,
    INDICATOR_DEFAULT_SCORE,
    OpenCTIType,
    compute_indicator_decay,
    compute_score_from_expected_time,
    compute_time_from_expected_score,
    select_decay_rule,
)
from threatgraph.ingestion.sources.circl_misp import parse_misp_event


def test_select_decay_rule_matches_opencti_built_ins() -> None:
    assert select_decay_rule(OpenCTIType.IPV4_ADDR.value) == BUILT_IN_DECAY_RULE_IP_URL
    assert select_decay_rule(OpenCTIType.IPV6_ADDR.value) == BUILT_IN_DECAY_RULE_IP_URL
    assert select_decay_rule(OpenCTIType.URL.value) == BUILT_IN_DECAY_RULE_IP_URL
    assert select_decay_rule(OpenCTIType.DOMAIN_NAME.value) == BUILT_IN_DECAY_RULE_DOMAIN_NAME
    assert select_decay_rule(OpenCTIType.STIX_FILE.value) == BUILT_IN_DECAY_RULE_FILE_ARTEFACT
    assert select_decay_rule("Unknown") == FALLBACK_DECAY_RULE


def test_polynomial_decay_math_matches_opencti_inversion() -> None:
    assert DECAY_FACTOR == 3.0
    assert INDICATOR_DEFAULT_SCORE == 50
    rule = BUILT_IN_DECAY_RULE_IP_URL
    days = compute_time_from_expected_score(100, rule.decay_revoke_score, rule)
    score_at_revoke = compute_score_from_expected_time(100, days, rule)
    assert abs(score_at_revoke - rule.decay_revoke_score) < 1e-6
    assert compute_score_from_expected_time(100, rule.decay_lifetime + 1, rule) == 0.0
    assert compute_score_from_expected_time(100, 0, rule) == 100.0


def test_compute_indicator_decay_sets_valid_until_and_revokes_past_threshold() -> None:
    valid_from = datetime(2026, 1, 1, tzinfo=UTC)
    fresh = compute_indicator_decay(
        "2026-01-01T00:00:00.000Z",
        main_observable_type=OpenCTIType.IPV4_ADDR.value,
        initial_score=50,
        reference_date=valid_from + timedelta(days=1),
    )
    assert fresh.revoked is False
    assert 20 < fresh.score <= 50
    assert fresh.valid_until > "2026-01-01T00:00:00.000Z"

    stale = compute_indicator_decay(
        "2026-01-01T00:00:00.000Z",
        main_observable_type=OpenCTIType.IPV4_ADDR.value,
        initial_score=50,
        reference_date=valid_from + timedelta(days=60),
    )
    assert stale.score == 0
    assert stale.revoked is True


def test_circl_misp_applies_opencti_decay_and_auto_revokes_old_ip_indicators() -> None:
    event = {
        "Event": {
            "uuid": "evt-5",
            "info": "OSINT - Old IP IOC",
            "date": "2020-01-01",
            "Attribute": [
                {"uuid": "ind-old", "type": "ip-dst", "value": "198.51.100.99", "to_ids": True}
            ],
        }
    }
    entities, _ = parse_misp_event(event)
    ind = next(e for e in entities if e.entity_type is EntityType.INDICATOR)
    assert ind.valid_until is not None
    assert ind.revoked is True
    assert ind.x_opencti_score == 0
