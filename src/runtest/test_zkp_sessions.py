"""Tests for verifier-issued one-use session challenges."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from src.registry.zkp_sessions import SessionChallengeStore, SessionLimitExceeded


def test_issued_challenge_has_fixed_length_binding_and_expiry(tmp_path) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=30)

    grant = store.issue(context_binding=b"c" * 32, now=1_000)

    assert len(grant.challenge) == 32
    assert grant.issued_at == 1_000
    assert grant.expires_at == 1_030
    assert grant.to_dict() == {
        "challenge": grant.challenge.hex(),
        "issued_at": 1_000,
        "expires_at": 1_030,
    }


def test_failed_proof_does_not_spend_challenge_but_valid_proof_is_one_use(
    tmp_path,
) -> None:
    path = tmp_path / "sessions.sqlite3"
    binding = b"p" * 32
    grant = SessionChallengeStore(path, ttl_seconds=60).issue(
        context_binding=binding,
        now=100,
    )
    store = SessionChallengeStore(path, ttl_seconds=60)

    assert not store.verify_and_consume(
        grant.challenge,
        context_binding=binding,
        verify=lambda _challenge, _binding: False,
        now=101,
    )
    assert store.verify_and_consume(
        grant.challenge,
        context_binding=binding,
        verify=lambda received_challenge, received_binding: (
            received_challenge == grant.challenge and received_binding == binding
        ),
        now=102,
    )

    restarted_store = SessionChallengeStore(path, ttl_seconds=60)
    assert not restarted_store.verify_and_consume(
        grant.challenge,
        context_binding=binding,
        verify=lambda _challenge, _binding: True,
        now=103,
    )


def test_challenge_expires_at_boundary_without_running_verifier(tmp_path) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=10)
    grant = store.issue(context_binding=b"b" * 32, now=20)
    verifier_calls = []

    accepted = store.verify_and_consume(
        grant.challenge,
        context_binding=b"b" * 32,
        verify=lambda _challenge, _binding: verifier_calls.append(True) or True,
        now=grant.expires_at,
    )

    assert not accepted
    assert verifier_calls == []


def test_challenge_that_expires_during_verification_is_not_consumed(
    tmp_path,
    monkeypatch,
) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=10)
    grant = store.issue(context_binding=b"e" * 32, now=20)
    times = iter((29, 30))
    monkeypatch.setattr("src.registry.zkp_sessions.time.time", lambda: next(times))

    accepted = store.verify_and_consume(
        grant.challenge,
        context_binding=b"e" * 32,
        verify=lambda _challenge, _binding: True,
    )

    assert not accepted


def test_wrong_context_binding_does_not_consume_challenge(tmp_path) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=30)
    grant = store.issue(context_binding=b"a" * 32, now=500)

    assert not store.verify_and_consume(
        grant.challenge,
        context_binding=b"x" * 32,
        verify=lambda _challenge, _binding: True,
        now=501,
    )
    assert store.verify_and_consume(
        grant.challenge,
        context_binding=b"a" * 32,
        verify=lambda _challenge, _binding: True,
        now=502,
    )


def test_unknown_and_malformed_challenges_fail_closed(tmp_path) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=30)
    verifier_calls = []

    for challenge in (b"u" * 32, b"short"):
        assert not store.verify_and_consume(
            challenge,
            context_binding=b"b" * 32,
            verify=lambda _challenge, _binding: verifier_calls.append(True) or True,
            now=100,
        )

    assert verifier_calls == []


def test_concurrent_verification_consumes_challenge_at_most_once(tmp_path) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=30)
    binding = b"r" * 32
    grant = store.issue(context_binding=binding, now=100)

    def verify_once(_: int) -> bool:
        return store.verify_and_consume(
            grant.challenge,
            context_binding=binding,
            verify=lambda _challenge, _binding: True,
            now=101,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(verify_once, range(16)))

    assert sum(results) == 1


def test_store_requires_durable_path_and_positive_integer_ttl(tmp_path) -> None:
    with pytest.raises(ValueError, match="durable SQLite path"):
        SessionChallengeStore(":memory:")
    with pytest.raises(TypeError, match="ttl_seconds must be an integer"):
        SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=True)
    with pytest.raises(ValueError, match="positive integer"):
        SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=0)


def test_only_a_literal_true_verdict_consumes_the_challenge(tmp_path) -> None:
    import numpy as np

    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=60)
    binding = b"t" * 32
    grant = store.issue(context_binding=binding, now=10)
    for verdict in (1, "yes", np.True_, [True], None):
        assert not store.verify_and_consume(
            grant.challenge, context_binding=binding, verify=lambda *_: verdict, now=11
        )
    assert store.is_active(grant.challenge, context_binding=binding, now=11)


def test_verifier_exception_propagates_and_leaves_the_challenge_live(tmp_path) -> None:
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=60)
    binding = b"e" * 32
    grant = store.issue(context_binding=binding, now=10)

    def broken(_challenge: bytes, _binding: bytes) -> bool:
        raise RuntimeError("verifier crashed")

    with pytest.raises(RuntimeError):
        store.verify_and_consume(grant.challenge, context_binding=binding, verify=broken, now=11)
    assert store.verify_and_consume(
        grant.challenge, context_binding=binding, verify=lambda *_: True, now=12
    )
    with pytest.raises(TypeError):
        store.verify_and_consume(grant.challenge, context_binding=binding, verify=None)  # type: ignore[arg-type]


def test_random_unissued_challenges_are_never_accepted(tmp_path) -> None:
    import random

    rng = random.Random(0x5EED0051)
    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=60)
    binding = b"r" * 32
    grant = store.issue(context_binding=binding, now=10)
    for _ in range(100):
        guess = rng.randbytes(32)
        assert guess == grant.challenge or not store.verify_and_consume(
            guess, context_binding=binding, verify=lambda *_: True, now=11
        )
    for malformed_binding in (b"r" * 31, "r" * 32, None):
        assert not store.is_active(grant.challenge, context_binding=malformed_binding, now=11)
        assert not store.consume(grant.challenge, context_binding=malformed_binding, now=11)
    with pytest.raises(ValueError):
        store.issue(context_binding=b"r" * 31)
    with pytest.raises(TypeError):
        store.issue(context_binding="r" * 32)  # type: ignore[arg-type]


def test_expired_rows_are_purged_and_stay_unusable(tmp_path) -> None:
    import sqlite3

    store = SessionChallengeStore(tmp_path / "sessions.sqlite3", ttl_seconds=5)
    binding = b"x" * 32
    old = store.issue(context_binding=binding, now=100)
    store.issue(context_binding=binding, now=200)  # purges rows expired by t = 200
    with sqlite3.connect(store.database_path) as connection:
        rows = connection.execute("SELECT COUNT(*) FROM zkp_session_challenges").fetchone()[0]
    assert rows == 1
    assert not store.verify_and_consume(
        old.challenge, context_binding=binding, verify=lambda *_: True, now=101
    )
    with pytest.raises(ValueError):
        store.issue(context_binding=binding, now=-1)
    with pytest.raises(TypeError):
        store.issue(context_binding=binding, now=1.5)  # type: ignore[arg-type]


def test_live_session_cap_refuses_until_rows_expire(tmp_path) -> None:
    store = SessionChallengeStore(
        tmp_path / "sessions.sqlite3", ttl_seconds=10, max_live_sessions=3
    )
    binding = b"c" * 32
    grants = [store.issue(context_binding=binding, now=100) for _ in range(3)]
    with pytest.raises(SessionLimitExceeded, match="limit is 3"):
        store.issue(context_binding=binding, now=105)
    # A consumed challenge keeps its row as the replay tombstone, so it still counts.
    assert store.verify_and_consume(
        grants[0].challenge, context_binding=binding, verify=lambda *_: True, now=105
    )
    with pytest.raises(SessionLimitExceeded):
        store.issue(context_binding=binding, now=105)
    # Expired rows are purged before counting.
    assert store.issue(context_binding=binding, now=110).issued_at == 110


def test_live_session_cap_must_be_a_positive_integer(tmp_path) -> None:
    for bad in (0, -1):
        with pytest.raises(ValueError):
            SessionChallengeStore(tmp_path / "sessions.sqlite3", max_live_sessions=bad)
    for bad in (True, 2.0):
        with pytest.raises(TypeError):
            SessionChallengeStore(tmp_path / "sessions.sqlite3", max_live_sessions=bad)  # type: ignore[arg-type]
