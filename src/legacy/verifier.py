"""
verifier.py — Public API: Extract and verify the selected attestation/proof backend.

Quick start:
    from src.legacy.verifier import verify, VerifyResult

    result = verify(
        stego_video_path    = "data/output/stego.h264",
        original_video_path = "data/encoded/foreman_cif_q22_g1.h264",
        circuits_dir        = "legacy/circuits/",
        secret_key          = secret_key,
        message_length      = len(original_message),
    )
    if result.valid:
        print(f"Proof valid! Message: {result.message}")
    else:
        print("Proof invalid or extraction failed.")
"""

import logging
import math
import os
import json
from functools import lru_cache
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

from ..core.analysis_cache  import load_or_build_video_analysis
from ..core.pipeline        import extract_bits_direct
from ..core.matrix_embedding import (
    MATRIX_EMBEDDING_STRATEGY,
    bits_to_bytes,
    bytes_to_bits,
    extract_hamming73,
    matrix_carrier_bit_count,
)
from ..core.chaos           import ChaosTransformer
from .zk_proof             import ZKSnarkBridge, unpack, blob_bit_length
from .lattice_receipts              import LatticeReceipt, lattice_reference_bit_length, unpack_lattice_reference
from .manifest             import StegoManifest, compute_file_hash, hash_positions
from .stream_profile       import analyze_stream_profile
from ..exceptions           import UnsupportedStreamError


MAX_MESSAGE_BYTES = 999_999


def _load_sidecar_data(stego_video_path: str) -> tuple[Optional[list[tuple[int, int, int]]], Optional[int], Optional[StegoManifest]]:
    """Load positions, payload bits, and manifest from sidecar files.

    Priority: manifest.json > meta.json + positions.json
    """
    manifest: Optional[StegoManifest] = None
    positions: Optional[list[tuple[int, int, int]]] = None
    payload_bits: Optional[int] = None

    # Try manifest.json first
    manifest_path = f"{stego_video_path}.manifest.json"
    if os.path.isfile(manifest_path):
        try:
            manifest = StegoManifest.load(manifest_path)
            payload_bits = manifest.payload.bits_required
            # Load positions.json separately
            pos_path = f"{stego_video_path}.positions.json"
            if os.path.isfile(pos_path):
                raw = json.loads(open(pos_path, "r", encoding="utf-8").read())
                positions = [tuple(int(v) for v in row) for row in raw]
        except Exception:
            manifest = None

    # Fallback to legacy meta.json + positions.json
    if not manifest:
        pos_path = f"{stego_video_path}.positions.json"
        meta_path = f"{stego_video_path}.meta.json"

        if os.path.isfile(pos_path):
            try:
                raw = json.loads(open(pos_path, "r", encoding="utf-8").read())
                positions = [tuple(int(v) for v in row) for row in raw]
            except Exception:
                positions = None

        if os.path.isfile(meta_path):
            try:
                meta = json.loads(open(meta_path, "r", encoding="utf-8").read())
                payload_bits = int(meta.get("bits_required") or meta.get("bits_embedded") or 0) or None
            except Exception:
                payload_bits = None

    return positions, payload_bits, manifest


@lru_cache(maxsize=4)
def _get_bridge(circuits_dir: str) -> ZKSnarkBridge:
    return ZKSnarkBridge(circuits_dir)


@dataclass
class VerifyResult:
    """Result returned by verify()."""
    valid:          bool            # True if the selected backend verifies successfully
    message:        Optional[bytes] # Extracted message (None if invalid)
    proof_dict:     Optional[dict]  # Raw proof dict (None if unpack failed)
    public_dict:    Optional[list]  # Public signals (None if unpack failed)
    bits_extracted: int             # Number of bits extracted from stego video


def verify(
    stego_video_path:    str,
    original_video_path: str,
    circuits_dir:        str,
    secret_key:          bytes,
    message_length:      int,
    max_modifications_per_block: int = 1,
    chaos_key: Optional[bytes] = None,
    precomputed_positions: Optional[list[tuple[int, int, int]]] = None,
    precomputed_payload_bits: Optional[int] = None,
    use_analysis_cache: bool = True,
    force_analysis_refresh: bool = False,
    analysis_cache_dir: Optional[str] = None,
    proof_backend: str = "lattice",
    lattice_public_key: Optional[bytes] = None,
    embedding_strategy: str = "t1_sign_flip",
) -> VerifyResult:
    """
    Extract the in-video payload and verify the selected backend.

    For the default ``proof_backend="lattice"``, the video contains a
    commitment/reference to an ML-DSA receipt in a sidecar; this is
    authentication, not a zero-knowledge proof. The experimental
    ``lattice_zkp`` backend is disabled.

    Pipeline:
        1. Parse original video  — reconstruct embedding position map
        2. Get safe positions    — same order as used during embed
       2b. [Chaos] Logistic Map shuffle positions (if chaos_key)
        3. Extract bits          — read T1 signs from stego video
       3b. [Chaos] Arnold Cat Map unscramble payload bits (if chaos_key)
        4. Unpack blob           — split into (message, proof_bytes)
        5. Verify selected backend — ML-DSA receipt authentication or legacy Groth16

    Args:
        stego_video_path:    Path to the stego H.264 video.
        original_video_path: Path to the original (pre-embed) H.264 video.
        circuits_dir:        Path to circuits/ directory (ZK build artifacts).
        secret_key:          32-byte secret key used during embedding.
        message_length:      Expected message length in bytes.
        max_modifications_per_block: Must match value used in embed() (default 1).
        chaos_key:           Must match the chaos_key passed to embed() — if embed()
                             was called with chaos_key, pass the same value here.
        precomputed_positions: Optional final embedding positions to use directly.
                             When provided, these must already reflect any chaos
                             shuffle and benchmark-side validation/pruning.
        precomputed_payload_bits: Optional exact number of payload bits to extract.
                              Use with precomputed_positions when the benchmark
                              embedded a chaos-padded payload whose size differs
                              from blob_bit_length(message).
        use_analysis_cache:  Reuse cached cover-video analysis when available.
        force_analysis_refresh: Ignore cached cover analysis and rebuild it.
        analysis_cache_dir:  Optional custom directory for analysis cache files.
        embedding_strategy: Must match embed().  ``cost_guided_hamming_7_3``
                            decodes Hamming syndromes from carrier positions.

    Returns:
        VerifyResult with valid flag, message, and proof details.

    Raises:
        FileNotFoundError: If stego_video_path, original_video_path, or circuits_dir does not exist.
        ValueError: If secret_key is not 32 bytes or message_length is not positive.
    """
    # --- Input validation ---
    if not os.path.isfile(stego_video_path):
        raise FileNotFoundError(f"Stego video not found: {stego_video_path}")
    if not os.path.isfile(original_video_path):
        raise FileNotFoundError(f"Original video not found: {original_video_path}")
    if proof_backend == "groth16" and not os.path.isdir(circuits_dir):
        raise FileNotFoundError(f"circuits_dir not found: {circuits_dir}")
    if proof_backend == "lattice_zkp":
        raise ValueError("lattice_zkp is experimental and disabled: use a reviewed lattice-ZK backend before enabling it")
    if proof_backend not in {"groth16", "lattice"}:
        raise ValueError("proof_backend must be 'lattice' or 'groth16' (legacy)")

    if proof_backend == "groth16" and (not isinstance(secret_key, bytes) or len(secret_key) != 32):
        raise ValueError("secret_key must be exactly 32 bytes")
    if proof_backend == "lattice" and (not isinstance(lattice_public_key, bytes) or len(lattice_public_key) != 1952):
        raise ValueError("lattice_public_key must be an ML-DSA-65 public key (1952 bytes)")

    # A default lattice verification must never consume extraction coordinates
    # from an unauthenticated sidecar.  Callers may explicitly pass positions
    # as their own trusted operating contract; implicit sidecar use requires a
    # signature, stego hash, and positions hash check first.
    if precomputed_positions is None:
        sidecar_positions, sidecar_payload_bits, sidecar_manifest = _load_sidecar_data(stego_video_path)
        if proof_backend == "lattice" and sidecar_positions and sidecar_manifest is not None:
            if sidecar_manifest.proof.proof_system != "ml-dsa-65-attestation":
                raise RuntimeError("stego manifest does not declare the active lattice attestation backend")
            if not sidecar_manifest.verify_signature(lattice_public_key):
                raise RuntimeError("lattice manifest signature verification failed")
            if sidecar_manifest.video.stego_file_hash != compute_file_hash(stego_video_path):
                raise RuntimeError("stego file hash does not match the signed manifest")
            if sidecar_manifest.embedding.positions_count != len(sidecar_positions):
                raise RuntimeError("positions count does not match the signed manifest")
            if sidecar_manifest.embedding.positions_hash != hash_positions(sidecar_positions):
                raise RuntimeError("positions sidecar hash does not match the signed manifest")
        elif proof_backend == "lattice":
            # Ignore unauthenticated compatibility sidecars and derive the
            # position order from the supplied cover instead.
            sidecar_positions = None
            sidecar_payload_bits = None
        if sidecar_positions:
            precomputed_positions = sidecar_positions
            if precomputed_payload_bits is None and sidecar_payload_bits is not None:
                precomputed_payload_bits = sidecar_payload_bits
            if sidecar_manifest is not None:
                signed_strategy = sidecar_manifest.embedding.strategy
                if signed_strategy not in {"t1_sign_flip", MATRIX_EMBEDDING_STRATEGY}:
                    raise ValueError("stego manifest declares an unsupported embedding strategy")
                if embedding_strategy != "t1_sign_flip" and embedding_strategy != signed_strategy:
                    raise ValueError("embedding_strategy does not match stego manifest")
                embedding_strategy = signed_strategy
    if embedding_strategy not in {"t1_sign_flip", MATRIX_EMBEDDING_STRATEGY}:
        raise ValueError("unsupported embedding_strategy")
    if not isinstance(message_length, int) or not 0 < message_length <= MAX_MESSAGE_BYTES:
        raise ValueError(f"message_length must be between 1 and {MAX_MESSAGE_BYTES}")

    cover_profile = analyze_stream_profile(original_video_path)
    if not cover_profile.supported:
        raise UnsupportedStreamError(
            cover_profile.rejection_reason or "unsupported H.264 cover stream",
            profile=cover_profile.profile,
            entropy_mode=cover_profile.entropy_mode,
        )

    # 1. Parse original video + 2. recover safe positions (runtime cacheable)
    (
        coefficients,
        frame_verified_data,
        nC_map,
        nal_length_map,
        t1_override_map,
        safe_positions,
    ) = load_or_build_video_analysis(
        original_video_path,
        use_cache=use_analysis_cache,
        force_refresh=force_analysis_refresh,
        cache_dir=analysis_cache_dir,
    )

    # 2b. Chaos: Logistic Map — apply the same position shuffle as embed()
    chaos: Optional[ChaosTransformer] = None
    original_bit_count = (
        blob_bit_length(b"\x00" * message_length)
        if proof_backend == "groth16"
        else lattice_reference_bit_length(b"\x00" * message_length)
    )
    if precomputed_positions is not None:
        safe_positions = [tuple(int(v) for v in pos) for pos in precomputed_positions]
        if chaos_key is not None:
            chaos = ChaosTransformer(chaos_key)
    elif chaos_key is not None:
        chaos = ChaosTransformer(chaos_key)
        safe_positions = chaos.shuffle_positions(safe_positions)
        logger.info(
            "[Chaos] Logistic Map shuffle applied to %d positions",
            len(safe_positions),
        )

    # 3. Compute how many bits to extract
    if precomputed_payload_bits is not None:
        extract_bit_count = int(precomputed_payload_bits)
    elif chaos is not None:
        # Must extract M² bits (padded) to correctly unscramble
        padded_bits = ChaosTransformer.padded_bit_count(original_bit_count)
        # Round up to byte boundary for extract_bits_direct
        extract_bit_count = math.ceil(padded_bits / 8) * 8
    elif precomputed_positions is not None:
        extract_bit_count = len(safe_positions)
    else:
        extract_bit_count = original_bit_count

    # 3a. Extract bits from stego video
    carrier_bit_count = (
        matrix_carrier_bit_count(extract_bit_count)
        if embedding_strategy == MATRIX_EMBEDDING_STRATEGY
        else extract_bit_count
    )
    extracted_carriers = extract_bits_direct(
        stego_video_path,
        safe_positions,
        frame_verified_data,
        nC_map,
        carrier_bit_count,
        max_modifications_per_block=max_modifications_per_block,
    )
    extracted_blob = (
        bits_to_bytes(extract_hamming73(
            bytes_to_bits(extracted_carriers, carrier_bit_count), extract_bit_count
        ))
        if embedding_strategy == MATRIX_EMBEDDING_STRATEGY
        else extracted_carriers
    )

    # 3b. Chaos: Arnold Cat Map — unscramble extracted bits
    if chaos is not None:
        extracted_blob = chaos.unscramble(extracted_blob, original_bit_count)
        logger.info("[Chaos] Arnold Cat Map inverse applied (k=%d)", chaos.arnold_k)

    # 4. Unpack blob → (message, proof_bytes)
    try:
        if proof_backend == "groth16":
            message, proof_bytes = unpack(extracted_blob)
        else:
            message, proof_bytes = unpack_lattice_reference(extracted_blob)
    except ValueError:
        return VerifyResult(
            valid=False, message=None, proof_dict=None,
            public_dict=None, bits_extracted=len(extracted_blob) * 8,
        )

    if proof_backend == "lattice":
        try:
            receipt = LatticeReceipt.load(f"{stego_video_path}.lattice.json")
            is_valid = receipt.commitment() == proof_bytes and receipt.verify(message, lattice_public_key)
            proof_dict = receipt.to_dict()
        except (OSError, ValueError, KeyError):
            is_valid = False
            proof_dict = None
        return VerifyResult(
            valid=is_valid,
            message=message if is_valid else None,
            proof_dict=proof_dict,
            public_dict={"signature_algorithm": "ML-DSA-65"} if is_valid else None,
            bits_extracted=extract_bit_count,
        )

    # 5. Verify legacy Groth16 proof
    bridge         = _get_bridge(circuits_dir)
    proof_dict     = bridge.bytes_to_proof(proof_bytes)
    public_signals = bridge._build_public_signals(message, secret_key)
    is_valid       = bridge.verify(proof_dict, public_signals)

    return VerifyResult(
        valid=is_valid,
        message=message if is_valid else None,
        proof_dict=proof_dict,
        public_dict=public_signals,
        bits_extracted=extract_bit_count,
    )
