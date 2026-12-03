"""Numeric limits every registered parameter set must stay inside.

Each test collects the parameter sets from the module namespace, so a new set
is checked without editing this file.  A set that breaks a limit then fails
here instead of at prove or verify time.
"""

from __future__ import annotations

import pytest

from src.lattice_zk import bdlop, codec, fast_ring, params
from src.lattice_zk import binary_proof as bp
from src.lattice_zk import payload_range_proof as pr

STATEMENT = b"numeric-margins"


def _sets(module, kind):
    found = [value for value in vars(module).values() if isinstance(value, kind)]
    unique = {value.name: value for value in found}
    assert unique, f"no {kind.__name__} found in {module.__name__}"
    return sorted(unique.values(), key=lambda value: value.name)


def _production(sets):
    return [value for value in sets if "toy" not in value.name]


BDLOP_SETS = _sets(params, params.BdlopParams)
BINARY_SETS = _sets(bp, bp.BinaryParams)
RANGE_SETS = _sets(pr, pr.PayloadRangeParams)


def _widest_terms(value) -> int:
    """Upper bound on the terms of one fast_ring sum: every polynomial of the response, times N."""
    if isinstance(value, bp.BinaryParams):
        return (value.base.width + value.aux_width) * value.degree
    layout = value.layout(value.max_payload_bytes)
    return (value.base.width + layout.aux_width) * value.base.degree


def test_float64_term_limit_is_exact() -> None:
    limb = (1 << fast_ring.LIMB_BITS) - 1
    # The middle limb adds two products per term; the sum must stay an exact float64 integer.
    assert 2 * fast_ring.MAX_TERMS * limb * limb <= 1 << 53
    assert 2 * (fast_ring.MAX_TERMS + 1) * limb * limb > 1 << 53
    assert fast_ring.MAX_TERMS == 4_194_560


@pytest.mark.parametrize("value", BINARY_SETS + RANGE_SETS, ids=lambda value: value.name)
def test_every_set_fits_the_float64_term_limit(value) -> None:
    assert _widest_terms(value) <= fast_ring.MAX_TERMS


def _record_terms(monkeypatch) -> list[int]:
    seen: list[int] = []
    check = fast_ring._check_terms

    def recording(count: int) -> None:
        seen.append(count)
        check(count)

    monkeypatch.setattr(fast_ring, "_check_terms", recording)
    return seen


def test_term_bound_covers_the_binary_proof(monkeypatch) -> None:
    value = bp.BINARY_TOY
    message = bp.encode_bits(value, bytes(range(value.message_bytes)))
    randomness = bp.sample_randomness(value, b"\x02" * 32)
    commitment = bp.commit(value, message, randomness)
    seen = _record_terms(monkeypatch)
    proof = bp.prove(value, STATEMENT, commitment, message, randomness)
    assert bp.verify(value, STATEMENT, commitment, proof)
    assert seen and max(seen) <= _widest_terms(value)


def test_term_bound_covers_the_range_proof(monkeypatch) -> None:
    value = pr.PAYLOAD_RANGE_TOY
    payload = bytes(range(value.max_payload_bytes))
    randomness = bdlop.sample_randomness(value.base, b"\x03" * 32)
    commitment = bdlop.commit(value.base, codec.encode_payload(value.base, payload), randomness)
    seen = _record_terms(monkeypatch)
    proof = pr.prove(value, STATEMENT, commitment, payload, randomness)
    assert pr.verify(value, STATEMENT, commitment, len(payload), proof)
    assert seen and max(seen) <= _widest_terms(value)


@pytest.mark.parametrize("value", _production(BDLOP_SETS), ids=lambda value: value.name)
def test_production_challenge_space_reaches_2_256(value) -> None:
    assert value.challenge_space_bits >= params.MIN_CHALLENGE_SPACE_BITS
    value.require_production_strength()


@pytest.mark.parametrize(
    "value", _production(BINARY_SETS + RANGE_SETS), ids=lambda value: value.name
)
def test_production_proofs_reach_128_bit_soundness(value) -> None:
    assert value.soundness_bits >= bp.MIN_SOUNDNESS_BITS
    value.require_production_strength()


def test_toy_sets_are_refused_as_production() -> None:
    for value in [params.TOY, bp.BINARY_TOY, pr.PAYLOAD_RANGE_TOY]:
        with pytest.raises(ValueError):
            value.require_production_strength()
