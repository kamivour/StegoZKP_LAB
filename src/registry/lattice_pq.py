"""ML-DSA-65 signatures for the relation registry and epoch beacons.

Uses the ``pqcrypto`` ML-DSA-65 binding.  The earlier sidecar receipts, the
ML-KEM wrapper and the SIS proof prototype moved to
``src/legacy/lattice_receipts.py``.
"""

from __future__ import annotations

from pqcrypto.sign import ml_dsa_65

LATTICE_SIGNATURE_ALGORITHM = "ML-DSA-65"


class LatticeSigner:
    """Strict ML-DSA-65 key handling and detached signatures."""

    @staticmethod
    def generate_keypair() -> tuple[bytes, bytes]:
        public_key, private_key = ml_dsa_65.keygen()
        return bytes(public_key), bytes(private_key)

    @staticmethod
    def sign(private_key: bytes, data: bytes) -> bytes:
        if not isinstance(private_key, bytes) or len(private_key) != ml_dsa_65.SECRET_KEY_SIZE:
            raise ValueError(f"ML-DSA-65 private key must be {ml_dsa_65.SECRET_KEY_SIZE} bytes")
        if not isinstance(data, bytes):
            raise TypeError("signed data must be bytes")
        return bytes(ml_dsa_65.sign(private_key, data))

    @staticmethod
    def verify(public_key: bytes, data: bytes, signature: bytes) -> bool:
        if not isinstance(public_key, bytes) or len(public_key) != ml_dsa_65.PUBLIC_KEY_SIZE:
            raise ValueError(f"ML-DSA-65 public key must be {ml_dsa_65.PUBLIC_KEY_SIZE} bytes")
        if not isinstance(signature, bytes) or len(signature) != ml_dsa_65.SIGNATURE_SIZE:
            return False
        if not isinstance(data, bytes):
            raise TypeError("verified data must be bytes")
        try:
            ml_dsa_65.verify(public_key, data, signature)
        except ValueError:
            return False
        return True
