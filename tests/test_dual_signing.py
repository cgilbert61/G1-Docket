"""Post-quantum dual-signing (Ed25519 + FIPS 204 ML-DSA-65) acceptance tests for G1-Docket."""

import base64
import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from dilithium_py.ml_dsa import ML_DSA_65

from prevalidator.enforcer import InMemorySnapshotStore, PrevalidatorEnforcer
from registry.signing import (
    ALG_ED25519,
    ALG_ML_DSA_65,
    SIGNATURE_BASIS_DUAL_INVALID_ED25519,
    SIGNATURE_BASIS_DUAL_INVALID_MLDSA,
    SIGNATURE_BASIS_DUAL_MISSING_MLDSA,
    SIGNATURE_BASIS_DUAL_REQUIRED,
    SIGNATURE_BASIS_DUAL_VERIFIED,
    SIGNATURE_BASIS_SINGLE_VERIFIED,
    SIGNING_PROFILE_DUAL,
    Keyring,
    SignatureVerificationError,
    append_worm_audit_entry,
    build_attestation_statement,
    build_snapshot_statement,
    dsse_pae,
    sign_statement,
    verify_dsse_envelope,
    verify_worm_audit_chain,
)


def test_step0_golden_vector_fips204():
    seed = bytes(range(32))
    pk, sk = ML_DSA_65.key_derive(seed)
    assert len(pk) == 1952
    assert len(sk) == 4032
    assert hashlib.sha256(pk).hexdigest() == "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"

    pae = dsse_pae(
        "application/vnd.g1163rt.dual-signing-vector.v1+json",
        b'{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}',
    )
    sig = ML_DSA_65.sign(sk, pae, ctx=b"", deterministic=True)
    assert len(sig) == 3309
    assert hashlib.sha256(sig).hexdigest() == "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
    assert ML_DSA_65.verify(pk, pae, sig, ctx=b"")
    assert not ML_DSA_65.verify(pk, pae, sig, ctx=b"non-empty")


def _sample_attestation():
    return build_attestation_statement(
        locator="file:///data/finance/q4-ledger.csv",
        content_sha256="a" * 64,
        tier="Confidential",
        owner="alice@corp.local",
    )


def _sample_snapshot():
    now = datetime.now(timezone.utc)
    return build_snapshot_statement(
        snapshot_id="pod-snap-dual0001",
        sequence_number=1,
        publisher_id="docket-publisher",
        entries={
            "file:///data/finance/q4-ledger.csv": {
                "record_id": "pod-rec-dual0001",
                "locator": "file:///data/finance/q4-ledger.csv",
                "content_sha256": "a" * 64,
                "tier": "Confidential",
                "status": "active",
                "ai_eligibility": "strip",
                "minimum_clearance": "Confidential",
                "egress_class": "local_only",
                "record_expires_at": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
            }
        },
        ttl_seconds=3600,
    )


def test_docket_dual_signing_all_acceptance_criteria(tmp_path):
    kr = Keyring(private_key_dir=tmp_path / "priv", public_key_dir=tmp_path / "pub")
    kr.generate_key(algorithm="Ed25519", operator_id="docket-op")
    verifier_kr = Keyring(public_key_dir=tmp_path / "pub", verification_only=True)

    # 1. Attestation record dual-signed at issuance verifies at dual-verified
    env_dual = sign_statement(_sample_attestation(), kr)
    assert len(env_dual["signatures"]) == 2
    assert env_dual["signatures"][0]["alg"] == ALG_ED25519
    assert env_dual["signatures"][1]["alg"] == ALG_ML_DSA_65
    res = verify_dsse_envelope(env_dual, verifier_kr, require_dual=True)
    assert res.verified and res.signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED
    assert res.signing_profile == SIGNING_PROFILE_DUAL

    # 2. Tampering with Ed25519 signature fails
    t_ed = {**env_dual, "signatures": [dict(s) for s in env_dual["signatures"]]}
    raw_ed = bytearray(base64.b64decode(t_ed["signatures"][0]["sig"]))
    raw_ed[0] ^= 0x01
    t_ed["signatures"][0]["sig"] = base64.b64encode(bytes(raw_ed)).decode("ascii")
    with pytest.raises(SignatureVerificationError) as exc_ed:
        verify_dsse_envelope(t_ed, verifier_kr)
    assert exc_ed.value.signature_basis == SIGNATURE_BASIS_DUAL_INVALID_ED25519

    # 3. Tampering with ML-DSA-65 signature fails
    t_pq = {**env_dual, "signatures": [dict(s) for s in env_dual["signatures"]]}
    raw_pq = bytearray(base64.b64decode(t_pq["signatures"][1]["sig"]))
    raw_pq[0] ^= 0x01
    t_pq["signatures"][1]["sig"] = base64.b64encode(bytes(raw_pq)).decode("ascii")
    with pytest.raises(SignatureVerificationError) as exc_pq:
        verify_dsse_envelope(t_pq, verifier_kr)
    assert exc_pq.value.signature_basis == SIGNATURE_BASIS_DUAL_INVALID_MLDSA

    # 4. Claiming dual but missing ML-DSA-65 fails closed
    missing_pq = {**env_dual, "signatures": [env_dual["signatures"][0]]}
    with pytest.raises(SignatureVerificationError) as exc_miss:
        verify_dsse_envelope(missing_pq, verifier_kr)
    assert exc_miss.value.signature_basis == SIGNATURE_BASIS_DUAL_MISSING_MLDSA

    # 5. Legacy single-signed record verifies at single-verified
    env_legacy = sign_statement(_sample_attestation(), kr, dual_sign=False)
    res_legacy = verify_dsse_envelope(env_legacy, verifier_kr, require_dual=False)
    assert res_legacy.verified and res_legacy.signature_basis == SIGNATURE_BASIS_SINGLE_VERIFIED

    # 6. Prevalidator admission policy require_dual=True rejects legacy single-signed snapshots and accepts dual-signed
    snap_legacy = sign_statement(_sample_snapshot(), kr, dual_sign=False)
    snap_dual = sign_statement(_sample_snapshot(), kr, dual_sign=True)

    store_strict = InMemorySnapshotStore(verifier_kr, state_path=tmp_path / "state_strict.json", require_dual=True)
    enforcer = PrevalidatorEnforcer(store_strict, require_dual=True)
    assert enforcer.require_dual is True
    with pytest.raises(SignatureVerificationError) as exc_req:
        store_strict.load_from_envelope(snap_legacy)
    assert exc_req.value.signature_basis == SIGNATURE_BASIS_DUAL_REQUIRED

    store_strict.load_from_envelope(snap_dual)
    assert store_strict.last_signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED

    # 7. Overlapping dual keypair rotation keeps pre-rotation artifacts verifying
    kr.rotate_key(algorithm="Ed25519", operator_id="docket-op")
    res_rot = verify_dsse_envelope(env_dual, verifier_kr, require_dual=True)
    assert res_rot.verified and res_rot.signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED

    # 8. Mixed legacy + dual WORM audit chain verifies end-to-end
    worm_chain: list[dict] = []
    append_worm_audit_entry(worm_chain, "attestation.legacy", {"id": "1"}, kr, dual_sign=False)
    append_worm_audit_entry(worm_chain, "attestation.dual", {"id": "2"}, kr, dual_sign=True)
    bases = verify_worm_audit_chain(worm_chain, verifier_kr, require_dual=False)
    assert bases == [SIGNATURE_BASIS_SINGLE_VERIFIED, SIGNATURE_BASIS_DUAL_VERIFIED]
    with pytest.raises(SignatureVerificationError) as exc_worm:
        verify_worm_audit_chain(worm_chain, verifier_kr, require_dual=True)
    assert exc_worm.value.signature_basis == SIGNATURE_BASIS_DUAL_REQUIRED
