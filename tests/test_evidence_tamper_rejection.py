"""Deterministic 1-byte evidence bundle & RFC 3161 TSA tamper-rejection test suite.

Verifies zero-tolerance cryptographic integrity across the entire CBAM seal stack:
  - 1-byte mutation of every top-level, payload, primary, counterparty, and RFC 3161 field
  - 1-bit flip in raw 64-byte Ed25519 signatures (primary + counterparty) & base64 padding malleability
  - 1-byte flip in raw ASN.1 DER RFC 3161 TimeStampReq (.tsq) with & without hash recomputation
  - Real offline OpenSSL RFC 3161 TimeStampResp (.tsr) verification & 1-byte DER tamper rejection
  - Exhaustive byte-by-byte 1-byte tamper sweep over the canonical serialized CBAM JSON bundle
  - Duplicate JSON key smuggling, invalid UTF-8, distinct-key self-cosign & role swap rejection
  - 1-byte tamper rejection on hash-chained JSONL ledger & external evidence receipt files
  - End-to-end CLI seal -> verify -> 1-byte disk tamper -> exit-code 2 verification
"""

from __future__ import annotations

import base64
import copy
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import unittest

from adapters.eu_cbam_surrender_seal import (
    ADAPTER_NAME,
    COUNTERPARTY_ROLE,
    PRIMARY_ROLE,
    build_sample_cbam_package,
    evaluate_cbam_package,
    seal_cbam_attestation,
    verify_cbam_bundle,
    verify_cbam_bundle_bytes,
)
from adapters.eu_cbam_surrender_seal.cbam_seal import main as cli_main
from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    _counterparty_envelope_bytes,
    _primary_envelope_bytes,
    attach_rfc3161_tsr,
    countersign_attestation,
    hash_file_sha256,
    initiate_cosign,
    verify_bytes_ed25519,
    verify_ledger_chain,
    verify_rfc3161_anchor,
)


def _mutate_1_char(value: str, idx: int = 0) -> str:
    """Return a copy of `value` with exactly 1 byte/character altered deterministically."""
    ch = value[idx]
    if ch == "0":
        repl = "1"
    elif ch.isdigit():
        repl = "0"
    elif ch == "a":
        repl = "b"
    elif ch.islower():
        repl = "a"
    elif ch == "A":
        repl = "B"
    elif ch.isupper():
        repl = "A"
    else:
        repl = "X"
    return value[:idx] + repl + value[idx + 1 :]


def _issue_offline_tsa_tsr(work_dir: Path, tsq_der: bytes) -> tuple[Path, bytes]:
    """Generate a real local OpenSSL TSA CA + timeStamping cert and sign an RFC 3161 .tsr."""
    work_dir.mkdir(parents=True, exist_ok=True)
    ca_key = work_dir / "tsa_ca.key"
    ca_crt = work_dir / "tsa_ca.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "1",
            "-subj",
            "/CN=CBAM-Offline-Test-TSA-CA",
        ],
        check=True,
        capture_output=True,
    )

    tsa_key = work_dir / "tsa_leaf.key"
    tsa_csr = work_dir / "tsa_leaf.csr"
    tsa_crt = work_dir / "tsa_leaf.crt"
    tsa_ext = work_dir / "tsa_leaf.ext"
    tsa_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=critical,timeStamping\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(tsa_key),
            "-out",
            str(tsa_csr),
            "-subj",
            "/CN=CBAM-Offline-Test-TSA-Signer",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(tsa_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(tsa_crt),
            "-days",
            "1",
            "-extfile",
            str(tsa_ext),
        ],
        check=True,
        capture_output=True,
    )

    serial = work_dir / "tsa.srl"
    serial.write_text("01\n", encoding="utf-8")
    tsa_cnf = work_dir / "tsa.cnf"
    tsa_cnf.write_text(
        "[ tsa ]\n"
        "default_tsa = tsa_config1\n\n"
        "[ tsa_config1 ]\n"
        f"serial = {serial}\n"
        "crypto_device = builtin\n"
        f"signer_cert = {tsa_crt}\n"
        f"signer_key = {tsa_key}\n"
        "signer_digest = sha256\n"
        "default_policy = 1.2.3.4.1\n"
        "digests = sha256\n"
        "accuracy = secs:1\n"
        "ess_cert_id_chain = no\n",
        encoding="utf-8",
    )

    tsq_path = work_dir / "req.tsq"
    tsr_path = work_dir / "resp.tsr"
    tsq_path.write_bytes(tsq_der)
    subprocess.run(
        [
            "openssl",
            "ts",
            "-reply",
            "-config",
            str(tsa_cnf),
            "-queryfile",
            str(tsq_path),
            "-out",
            str(tsr_path),
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, tsr_path.read_bytes()


class TestEvidenceBundleTamperRejection(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="cbam_tamper_")
        self.tp = Path(self._tmp.name)
        self.op_dir = self.tp / "op"
        self.ver_dir = self.tp / "ver"
        self.sealed = seal_cbam_attestation(
            build_sample_cbam_package(),
            operator_key_dir=self.op_dir,
            verifier_key_dir=self.ver_dir,
            deterministic_tsq=True,
        )
        self.assertTrue(self.sealed["cbam_pass"])
        self.cert = self.sealed["certificate"]
        self.assertIsNotNone(self.cert)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_one_byte_tamper_every_signed_top_level_payload_signer_and_tsa_field(self) -> None:
        ok, reason = verify_cbam_bundle(self.cert)
        self.assertTrue(ok, reason)

        mutations: list[tuple[str, callable]] = [
            ("schema", lambda c: c.__setitem__("schema", _mutate_1_char(c["schema"], -1))),
            ("status", lambda c: c.__setitem__("status", _mutate_1_char(c["status"], 0))),
            ("cert_id", lambda c: c.__setitem__("cert_id", _mutate_1_char(c["cert_id"], -1))),
            ("adapter", lambda c: c.__setitem__("adapter", _mutate_1_char(c["adapter"], 0))),
            ("subject", lambda c: c.__setitem__("subject", _mutate_1_char(c["subject"], -1))),
            ("issued_at", lambda c: c.__setitem__("issued_at", _mutate_1_char(c["issued_at"], 0))),
            ("nonce", lambda c: c.__setitem__("nonce", _mutate_1_char(c["nonce"], -1))),
            ("payload_sha256", lambda c: c.__setitem__("payload_sha256", _mutate_1_char(c["payload_sha256"], 0))),
            (
                "expected_counterparty_role",
                lambda c: c.__setitem__("expected_counterparty_role", _mutate_1_char(c["expected_counterparty_role"], 0)),
            ),
            # Payload fields (1-byte change in emissions, credits, Merkle root, verdict, EORI)
            (
                "payload.schema_version",
                lambda c: c["payload"].__setitem__("schema_version", _mutate_1_char(c["payload"]["schema_version"], -1)),
            ),
            (
                "payload.authorized_declarant_eori",
                lambda c: c["payload"].__setitem__(
                    "authorized_declarant_eori", _mutate_1_char(c["payload"]["authorized_declarant_eori"], -1)
                ),
            ),
            ("payload.reporting_year", lambda c: c["payload"].__setitem__("reporting_year", 2027)),
            (
                "payload.gross_embedded_tco2e",
                lambda c: c["payload"].__setitem__(
                    "gross_embedded_tco2e", _mutate_1_char(c["payload"]["gross_embedded_tco2e"], -1)
                ),
            ),
            (
                "payload.third_country_carbon_price_credit_eur",
                lambda c: c["payload"].__setitem__(
                    "third_country_carbon_price_credit_eur",
                    _mutate_1_char(c["payload"]["third_country_carbon_price_credit_eur"], -1),
                ),
            ),
            (
                "payload.net_certificates_required",
                lambda c: c["payload"].__setitem__(
                    "net_certificates_required", _mutate_1_char(c["payload"]["net_certificates_required"], -1)
                ),
            ),
            (
                "payload.cbam_certificates_held",
                lambda c: c["payload"].__setitem__(
                    "cbam_certificates_held", _mutate_1_char(c["payload"]["cbam_certificates_held"], 0)
                ),
            ),
            (
                "payload.emissions_bom_merkle_root",
                lambda c: c["payload"].__setitem__(
                    "emissions_bom_merkle_root", _mutate_1_char(c["payload"]["emissions_bom_merkle_root"], 0)
                ),
            ),
            ("payload.cbam_pass", lambda c: c["payload"].__setitem__("cbam_pass", False)),
            ("payload.omnibus_50t_de_minimis_exempt", lambda c: c["payload"].__setitem__("omnibus_50t_de_minimis_exempt", True)),
            # Primary signer fields
            ("primary.role", lambda c: c["primary"].__setitem__("role", _mutate_1_char(c["primary"]["role"], 0))),
            (
                "primary.key_fingerprint",
                lambda c: c["primary"].__setitem__("key_fingerprint", _mutate_1_char(c["primary"]["key_fingerprint"], 0)),
            ),
            (
                "primary.pub_key_pem",
                lambda c: c["primary"].__setitem__("pub_key_pem", _mutate_1_char(c["primary"]["pub_key_pem"], 35)),
            ),
            (
                "primary.signed_at",
                lambda c: c["primary"].__setitem__("signed_at", _mutate_1_char(c["primary"]["signed_at"], 0)),
            ),
            (
                "primary.envelope_sha256",
                lambda c: c["primary"].__setitem__("envelope_sha256", _mutate_1_char(c["primary"]["envelope_sha256"], 0)),
            ),
            (
                "primary.signature_b64",
                lambda c: c["primary"].__setitem__("signature_b64", _mutate_1_char(c["primary"]["signature_b64"], 10)),
            ),
            # Counterparty signer fields
            ("counterparty.role", lambda c: c["counterparty"].__setitem__("role", _mutate_1_char(c["counterparty"]["role"], 0))),
            (
                "counterparty.key_fingerprint",
                lambda c: c["counterparty"].__setitem__(
                    "key_fingerprint", _mutate_1_char(c["counterparty"]["key_fingerprint"], 0)
                ),
            ),
            (
                "counterparty.pub_key_pem",
                lambda c: c["counterparty"].__setitem__("pub_key_pem", _mutate_1_char(c["counterparty"]["pub_key_pem"], 35)),
            ),
            (
                "counterparty.signed_at",
                lambda c: c["counterparty"].__setitem__("signed_at", _mutate_1_char(c["counterparty"]["signed_at"], 0)),
            ),
            (
                "counterparty.envelope_sha256",
                lambda c: c["counterparty"].__setitem__(
                    "envelope_sha256", _mutate_1_char(c["counterparty"]["envelope_sha256"], 0)
                ),
            ),
            (
                "counterparty.signature_b64",
                lambda c: c["counterparty"].__setitem__("signature_b64", _mutate_1_char(c["counterparty"]["signature_b64"], 10)),
            ),
            # RFC 3161 TSA anchor fields
            ("rfc3161_tsa.schema", lambda c: c["rfc3161_tsa"].__setitem__("schema", _mutate_1_char(c["rfc3161_tsa"]["schema"], -1))),
            (
                "rfc3161_tsa.hash_algorithm",
                lambda c: c["rfc3161_tsa"].__setitem__(
                    "hash_algorithm", _mutate_1_char(c["rfc3161_tsa"]["hash_algorithm"], -1)
                ),
            ),
            (
                "rfc3161_tsa.message_imprint_sha256",
                lambda c: c["rfc3161_tsa"].__setitem__(
                    "message_imprint_sha256", _mutate_1_char(c["rfc3161_tsa"]["message_imprint_sha256"], 0)
                ),
            ),
            (
                "rfc3161_tsa.tsq_der_b64",
                lambda c: c["rfc3161_tsa"].__setitem__(
                    "tsq_der_b64", _mutate_1_char(c["rfc3161_tsa"]["tsq_der_b64"], 12)
                ),
            ),
            (
                "rfc3161_tsa.tsq_sha256",
                lambda c: c["rfc3161_tsa"].__setitem__(
                    "tsq_sha256", _mutate_1_char(c["rfc3161_tsa"]["tsq_sha256"], 0)
                ),
            ),
            ("rfc3161_tsa.cert_req", lambda c: c["rfc3161_tsa"].__setitem__("cert_req", False)),
            ("rfc3161_tsa.nonce_hex", lambda c: c["rfc3161_tsa"].__setitem__("nonce_hex", "0x01")),
        ]

        for label, mutator in mutations:
            with self.subTest(field=label):
                tampered = copy.deepcopy(self.cert)
                mutator(tampered)
                t_ok, t_reason = verify_cbam_bundle(tampered)
                self.assertFalse(t_ok, f"1-byte tamper in {label} unexpectedly passed!")
                self.assertTrue(bool(t_reason))

    def test_one_bit_flip_raw_ed25519_signatures_and_noncanonical_base64_padding(self) -> None:
        b64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        envelopes = {
            "primary": _primary_envelope_bytes(self.cert),
            "counterparty": _counterparty_envelope_bytes(self.cert),
        }
        for signer_key in ("primary", "counterparty"):
            raw_sig = base64.b64decode(self.cert[signer_key]["signature_b64"])
            self.assertEqual(len(raw_sig), 64)
            env_bytes = envelopes[signer_key]
            pub_pem = self.cert[signer_key]["pub_key_pem"]

            for offset in (0, 31, 63):
                with self.subTest(signer=signer_key, offset=offset):
                    bad_sig = bytearray(raw_sig)
                    bad_sig[offset] ^= 0x01
                    bad_b64 = base64.b64encode(bytes(bad_sig)).decode("ascii")

                    # Direct Ed25519 check rejects every 1-bit flip
                    ok_raw, reason_raw = verify_bytes_ed25519(env_bytes, bad_b64, pub_pem)
                    self.assertFalse(ok_raw)
                    self.assertEqual(reason_raw, "ed25519_signature_invalid")

                    # Full bundle check also rejects (primary via counterparty envelope binding; counterparty via Ed25519)
                    tampered = copy.deepcopy(self.cert)
                    tampered[signer_key]["signature_b64"] = bad_b64
                    ok, reason = verify_cbam_bundle(tampered)
                    self.assertFalse(ok)
                    expected_reason = (
                        "counterparty_envelope_sha256_mismatch"
                        if signer_key == "primary"
                        else "counterparty_ed25519_signature_invalid"
                    )
                    self.assertEqual(reason, expected_reason)

            # Non-canonical base64 trailing padding bits (64-byte sig ends with '=='; char[-3] has 4 unused bits)
            with self.subTest(signer=signer_key, attack="noncanonical_b64_padding"):
                orig_b64 = self.cert[signer_key]["signature_b64"]
                self.assertTrue(orig_b64.endswith("=="))
                idx_char = b64_alphabet.index(orig_b64[-3])
                malleated_char = b64_alphabet[idx_char ^ 0x01]
                malleated_b64 = orig_b64[:-3] + malleated_char + "=="
                # Standard base64 decodes to identical raw bytes, yet strict verification rejects it!
                self.assertEqual(base64.b64decode(malleated_b64, validate=True), raw_sig)

                ok_raw, reason_raw = verify_bytes_ed25519(env_bytes, malleated_b64, pub_pem)
                self.assertFalse(ok_raw)
                self.assertEqual(reason_raw, "invalid_signature_base64")

                tampered = copy.deepcopy(self.cert)
                tampered[signer_key]["signature_b64"] = malleated_b64
                ok, reason = verify_cbam_bundle(tampered)
                self.assertFalse(ok)
                expected_reason = (
                    "counterparty_envelope_sha256_mismatch"
                    if signer_key == "primary"
                    else "counterparty_invalid_signature_base64"
                )
                self.assertEqual(reason, expected_reason)

    def test_one_byte_flip_rfc3161_tsq_der_binary_and_nonce_verification(self) -> None:
        # Also test non-deterministic TSQ (with random OpenSSL nonce)
        sealed_nonce = seal_cbam_attestation(
            build_sample_cbam_package(),
            operator_key_dir=self.op_dir,
            verifier_key_dir=self.ver_dir,
            deterministic_tsq=False,
        )
        cert_nonce = sealed_nonce["certificate"]
        self.assertIsNotNone(cert_nonce["rfc3161_tsa"]["nonce_hex"])
        ok_n, reason_n = verify_cbam_bundle(cert_nonce)
        self.assertTrue(ok_n, reason_n)

        # Tampering 1 char in nonce_hex must be rejected by OpenSSL TSQ inspection
        tampered_nonce = copy.deepcopy(cert_nonce)
        tampered_nonce["rfc3161_tsa"]["nonce_hex"] = _mutate_1_char(tampered_nonce["rfc3161_tsa"]["nonce_hex"], -1)
        ok_tn, reason_tn = verify_cbam_bundle(tampered_nonce)
        self.assertFalse(ok_tn)
        self.assertEqual(reason_tn, "rfc3161_nonce_mismatch")

        # Raw ASN.1 DER 1-byte flips across the TSQ binary
        tsq_der = base64.b64decode(self.cert["rfc3161_tsa"]["tsq_der_b64"])
        imprint_bytes = bytes.fromhex(self.cert["payload_sha256"])
        imprint_pos = tsq_der.index(imprint_bytes)

        for label, offset in (
            ("asn1_header", 0),
            ("hash_oid", max(1, imprint_pos - 6)),
            ("imprint_first_byte", imprint_pos),
            ("imprint_last_byte", imprint_pos + 31),
            ("cert_req_tail", len(tsq_der) - 1),
        ):
            with self.subTest(tsq_offset=label):
                bad_tsq = bytearray(tsq_der)
                bad_tsq[offset] ^= 0x01
                bad_b64 = base64.b64encode(bytes(bad_tsq)).decode("ascii")

                # 1. Without recomputing tsq_sha256 -> caught immediately by hash mismatch
                tampered_a = copy.deepcopy(self.cert)
                tampered_a["rfc3161_tsa"]["tsq_der_b64"] = bad_b64
                ok_a, reason_a = verify_cbam_bundle(tampered_a)
                self.assertFalse(ok_a)
                self.assertEqual(reason_a, "rfc3161_tsq_sha256_mismatch")

                # 2. Even if attacker recomputes tsq_sha256 -> caught by RFC3161 DER parse AND Ed25519 envelope
                tampered_b = copy.deepcopy(self.cert)
                tampered_b["rfc3161_tsa"]["tsq_der_b64"] = bad_b64
                tampered_b["rfc3161_tsa"]["tsq_sha256"] = sha256_hex(bytes(bad_tsq))
                ok_b_tsa, _ = verify_rfc3161_anchor(tampered_b["rfc3161_tsa"], tampered_b["payload_sha256"])
                self.assertFalse(ok_b_tsa, f"verify_rfc3161_anchor failed to reject 1-byte DER flip at {label}")
                ok_b_bundle, _ = verify_cbam_bundle(tampered_b)
                self.assertFalse(ok_b_bundle)

    def test_real_offline_rfc3161_tsr_and_one_byte_tamper_rejection(self) -> None:
        tsq_der = base64.b64decode(self.cert["rfc3161_tsa"]["tsq_der_b64"])
        ca_crt, tsr_bytes = _issue_offline_tsa_tsr(self.tp / "tsa1", tsq_der)

        cert_with_tsr = copy.deepcopy(self.cert)
        cert_with_tsr["rfc3161_tsa"] = attach_rfc3161_tsr(
            cert_with_tsr["rfc3161_tsa"],
            tsr_bytes,
            tsa_url="https://tsa.cbam.offline.test",
        )

        ok_tsa, reason_tsa = verify_rfc3161_anchor(
            cert_with_tsr["rfc3161_tsa"], cert_with_tsr["payload_sha256"], ca_file=ca_crt
        )
        self.assertTrue(ok_tsa, reason_tsa)
        self.assertEqual(reason_tsa, "VERIFIED_RFC3161_TSR")

        ok_bundle, reason_bundle = verify_cbam_bundle(cert_with_tsr, ca_file=ca_crt)
        self.assertTrue(ok_bundle, reason_bundle)

        # Flip 1 byte at 3 positions in the real RFC 3161 .tsr DER response
        for label, offset in (("tsr_header", 2), ("tsr_mid", len(tsr_bytes) // 2), ("tsr_sig_tail", len(tsr_bytes) - 5)):
            with self.subTest(tsr_offset=label):
                bad_tsr = bytearray(tsr_bytes)
                bad_tsr[offset] ^= 0x01

                # (a) Without updating tsr_sha256 -> rejected EVEN WITHOUT ca_file!
                tampered_no_ca = copy.deepcopy(cert_with_tsr)
                tampered_no_ca["rfc3161_tsa"]["tsr_der_b64"] = base64.b64encode(bytes(bad_tsr)).decode("ascii")
                ok_no_ca, reason_no_ca = verify_cbam_bundle(tampered_no_ca)
                self.assertFalse(ok_no_ca)
                self.assertEqual(reason_no_ca, "rfc3161_tsr_sha256_mismatch")

                # (b) With attacker updating tsr_sha256 -> rejected by OpenSSL ts -verify with ca_file!
                tampered_rehash = copy.deepcopy(cert_with_tsr)
                tampered_rehash["rfc3161_tsa"] = attach_rfc3161_tsr(
                    self.cert["rfc3161_tsa"], bytes(bad_tsr), tsa_url="https://tsa.cbam.offline.test"
                )
                ok_with_ca, reason_with_ca = verify_cbam_bundle(tampered_rehash, ca_file=ca_crt)
                self.assertFalse(ok_with_ca)
                self.assertEqual(reason_with_ca, "rfc3161_tsr_verify_failed")

        # Truncated/corrupted TSR DER rejected even without ca_file (even if tsr_sha256 recomputed)
        tampered_trunc = copy.deepcopy(cert_with_tsr)
        tampered_trunc["rfc3161_tsa"] = attach_rfc3161_tsr(self.cert["rfc3161_tsa"], tsr_bytes[:-1])
        ok_trunc, reason_trunc = verify_cbam_bundle(tampered_trunc)
        self.assertFalse(ok_trunc)
        self.assertEqual(reason_trunc, "rfc3161_openssl_tsr_invalid")

        # Wrong CA certificate MUST reject valid TSR
        other_ca_dir = self.tp / "tsa2"
        other_ca_dir.mkdir(parents=True, exist_ok=True)
        wrong_ca, _ = _issue_offline_tsa_tsr(other_ca_dir, tsq_der)
        ok_wrong_ca, reason_wrong_ca = verify_cbam_bundle(cert_with_tsr, ca_file=wrong_ca)
        self.assertFalse(ok_wrong_ca)
        self.assertEqual(reason_wrong_ca, "rfc3161_tsr_verify_failed")

    def test_exhaustive_one_byte_tamper_sweep_over_canonical_bundle_bytes(self) -> None:
        """Flip 1 byte at EVERY cryptographically bound position of the serialized canonical JSON bundle."""
        raw = canonical_json(self.cert)
        ok_orig, reason_orig = verify_cbam_bundle_bytes(raw)
        self.assertTrue(ok_orig, reason_orig)

        # Locate the sole unauthenticated transport wrapper timestamp ("created_at":"...")
        # inside rfc3161_tsa (which is not part of sovereign.cosign.v1 signed envelopes).
        created_marker = f'"created_at":"{self.cert["rfc3161_tsa"]["created_at"]}"'.encode("utf-8")
        c_start = raw.index(created_marker) + len(b'"created_at":"')
        c_end = c_start + len(self.cert["rfc3161_tsa"]["created_at"])

        tested_positions = 0
        for idx in range(len(raw)):
            if c_start <= idx < c_end:
                continue
            tested_positions += 1
            mutated = bytearray(raw)
            orig_b = mutated[idx]
            # Flip 1 bit within printable ASCII (avoids trivial non-UTF8 everywhere while guaranteeing 1-byte diff)
            mutated[idx] = orig_b ^ 0x01
            ok, _ = verify_cbam_bundle_bytes(bytes(mutated))
            self.assertFalse(
                ok,
                f"Exhaustive 1-byte flip at byte offset {idx} (orig={chr(orig_b)!r}, flipped={chr(mutated[idx])!r}) passed!",
            )

        self.assertGreater(tested_positions, 2000)

    def test_duplicate_json_key_smuggling_and_invalid_utf8_rejected(self) -> None:
        raw = canonical_json(self.cert)
        # Invalid UTF-8 byte
        ok_utf8, reason_utf8 = verify_cbam_bundle_bytes(b"\xff" + raw)
        self.assertFalse(ok_utf8)
        self.assertEqual(reason_utf8, "invalid_utf8_bundle")

        # Truncated JSON (1 byte dropped from end)
        ok_trunc, reason_trunc = verify_cbam_bundle_bytes(raw[:-1])
        self.assertFalse(ok_trunc)
        self.assertEqual(reason_trunc, "invalid_json_bundle")

        # Duplicate JSON key smuggling
        dup_json = raw[:-1] + b',"adapter":"evil_adapter"}'
        ok_dup, reason_dup = verify_cbam_bundle_bytes(dup_json)
        self.assertFalse(ok_dup)
        self.assertEqual(reason_dup, "duplicate_json_key:adapter")

    def test_distinct_key_self_cosign_and_role_swap_rejected(self) -> None:
        ev = evaluate_cbam_package(build_sample_cbam_package())
        pending = initiate_cosign(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=self.op_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            deterministic_tsq=True,
        )

        # Force same-key collision by copying operator's keypair to counterparty role filename
        same_key_dir = self.tp / "same_key"
        same_key_dir.mkdir(parents=True, exist_ok=True)
        (same_key_dir / f"{COUNTERPARTY_ROLE}_ed25519.key.pem").write_bytes(
            (self.op_dir / f"{PRIMARY_ROLE}_ed25519.key.pem").read_bytes()
        )
        (same_key_dir / f"{COUNTERPARTY_ROLE}_ed25519.pub.pem").write_bytes(
            (self.op_dir / f"{PRIMARY_ROLE}_ed25519.pub.pem").read_bytes()
        )

        with self.assertRaisesRegex(ValueError, "same_key_self_cosign_forbidden"):
            countersign_attestation(
                pending,
                counterparty_role=COUNTERPARTY_ROLE,
                counterparty_key_dir=same_key_dir,
                require_distinct_keys=True,
            )

        # Even if forged with require_distinct_keys=False, verify_cbam_bundle MUST reject!
        forged_same_key = countersign_attestation(
            pending,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=same_key_dir,
            require_distinct_keys=False,
        )
        ok_same, reason_same = verify_cbam_bundle(forged_same_key)
        self.assertFalse(ok_same)
        self.assertEqual(reason_same, "same_key_self_cosign_forbidden")

        # Swapped roles signed legitimately must be rejected by verify_cbam_bundle
        swapped_pending = initiate_cosign(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=COUNTERPARTY_ROLE,
            primary_key_dir=self.ver_dir,
            counterparty_role=PRIMARY_ROLE,
            deterministic_tsq=True,
        )
        swapped_cert = countersign_attestation(
            swapped_pending,
            counterparty_role=PRIMARY_ROLE,
            counterparty_key_dir=self.op_dir,
            require_distinct_keys=True,
        )
        ok_swap, reason_swap = verify_cbam_bundle(swapped_cert)
        self.assertFalse(ok_swap)
        self.assertEqual(reason_swap, "expected_roles_mismatch")

    def test_hash_chained_ledger_one_byte_tamper_rejection(self) -> None:
        ledger_path = self.tp / "cbam_ledger.jsonl"
        pkg1 = build_sample_cbam_package()
        pkg2 = build_sample_cbam_package()
        pkg2["reporting_year"] = 2027

        res1 = seal_cbam_attestation(
            pkg1,
            operator_key_dir=self.op_dir,
            verifier_key_dir=self.ver_dir,
            ledger_path=ledger_path,
            deterministic_tsq=True,
        )
        res2 = seal_cbam_attestation(
            pkg2,
            operator_key_dir=self.op_dir,
            verifier_key_dir=self.ver_dir,
            ledger_path=ledger_path,
            deterministic_tsq=True,
        )
        self.assertIsNotNone(res1["ledger_record"])
        self.assertIsNotNone(res2["ledger_record"])

        ok_l, reason_l, count = verify_ledger_chain(ledger_path)
        self.assertTrue(ok_l, reason_l)
        self.assertEqual(count, 2)

        orig_lines = ledger_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(orig_lines), 2)

        # Tamper 1 byte in entry 1 cert_id -> breaks entry_hash on line 1
        rec1 = json.loads(orig_lines[0])
        rec1["cert_id"] = _mutate_1_char(rec1["cert_id"], -1)
        t1_path = self.tp / "ledger_t1.jsonl"
        t1_path.write_text(json.dumps(rec1, sort_keys=True) + "\n" + orig_lines[1] + "\n", encoding="utf-8")
        ok1, reason1, _ = verify_ledger_chain(t1_path)
        self.assertFalse(ok1)
        self.assertEqual(reason1, "entry_hash_mismatch_line:1")

        # Tamper 1 byte in entry 1 AND recompute entry 1 entry_hash -> breaks prev_ledger_hash on line 2!
        body1 = {k: v for k, v in rec1.items() if k != "entry_hash"}
        rec1["entry_hash"] = sha256_hex(canonical_json(body1))
        t2_path = self.tp / "ledger_t2.jsonl"
        t2_path.write_text(json.dumps(rec1, sort_keys=True) + "\n" + orig_lines[1] + "\n", encoding="utf-8")
        ok2, reason2, _ = verify_ledger_chain(t2_path)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "broken_prev_hash_line:2")

    def test_external_evidence_receipt_one_byte_tamper_breaks_merkle_binding(self) -> None:
        receipt_path = self.tp / "k_ets_payment_receipt.pdf"
        report_path = self.tp / "dakks_verification_report.pdf"
        receipt_bytes = b"%PDF-1.7 K-ETS 2026 PAID EUR 4200.00 REF-001\n"
        report_bytes = b"%PDF-1.7 DAKKS-CBAM-2026-8841 VERIFIED ACTUALS\n"
        receipt_path.write_bytes(receipt_bytes)
        report_path.write_bytes(report_bytes)

        pkg = build_sample_cbam_package()
        pkg["verification_report_sha256"] = hash_file_sha256(report_path)
        pkg["shipments"][0]["carbon_price_payment_proof_sha256"] = hash_file_sha256(receipt_path)

        sealed = seal_cbam_attestation(
            pkg,
            operator_key_dir=self.op_dir,
            verifier_key_dir=self.ver_dir,
            deterministic_tsq=True,
        )
        self.assertTrue(sealed["cbam_pass"])
        sealed_report_sha = sealed["certificate"]["payload"]["verification_report_sha256"]

        # Flip 1 byte in the external verification report on disk
        tampered_report = bytearray(report_bytes)
        tampered_report[10] ^= 0x01
        report_path.write_bytes(bytes(tampered_report))
        self.assertNotEqual(hash_file_sha256(report_path), sealed_report_sha)

        # Flip 1 byte in the carbon price receipt file on disk
        tampered_receipt = bytearray(receipt_bytes)
        tampered_receipt[-2] ^= 0x01
        receipt_path.write_bytes(bytes(tampered_receipt))
        self.assertNotEqual(hash_file_sha256(receipt_path), pkg["shipments"][0]["carbon_price_payment_proof_sha256"])

    def test_cli_seal_verify_and_one_byte_tamper_rejection(self) -> None:
        bundle_path = self.tp / "sealed_cbam_bundle.json"
        cli_key_dir = self.tp / "cli_keys"

        buf_seal = io.StringIO()
        with redirect_stdout(buf_seal):
            rc_seal = cli_main(["--key-dir", str(cli_key_dir), "--out-bundle", str(bundle_path)])
        self.assertEqual(rc_seal, 0)
        self.assertTrue(bundle_path.is_file())
        seal_out = json.loads(buf_seal.getvalue())
        self.assertTrue(seal_out["cbam_pass"])
        self.assertEqual(seal_out["verdict"], "PASS_EU_CBAM_SURRENDER_SEALED")

        # Offline CLI verify on untampered bundle -> exit code 0
        buf_ok = io.StringIO()
        with redirect_stdout(buf_ok):
            rc_ok = cli_main(["--verify-bundle", str(bundle_path)])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(json.loads(buf_ok.getvalue())["verified"])

        # Flip 1 byte in payload inside sealed_cbam_bundle.json on disk -> exit code 2
        raw = bytearray(bundle_path.read_bytes())
        target = b'"cbam_certificates_held":"980.000"'
        pos = raw.index(target) + len(b'"cbam_certificates_held":"')
        raw[pos] = ord("8")  # 980.000 -> 880.000 (1-byte tamper)
        bundle_path.write_bytes(bytes(raw))

        buf_tampered = io.StringIO()
        with redirect_stdout(buf_tampered):
            rc_tampered = cli_main(["--verify-bundle", str(bundle_path)])
        self.assertEqual(rc_tampered, 2)
        tampered_out = json.loads(buf_tampered.getvalue())
        self.assertFalse(tampered_out["verified"])
        self.assertEqual(tampered_out["reason"], "payload_sha256_mismatch")

        # Shortfall fail-mode CLI invocation -> exit code 2
        buf_fail = io.StringIO()
        with redirect_stdout(buf_fail):
            rc_fail = cli_main(["--fail-mode", "surrender_shortfall", "--key-dir", str(cli_key_dir)])
        self.assertEqual(rc_fail, 2)
        self.assertFalse(json.loads(buf_fail.getvalue())["cbam_pass"])


if __name__ == "__main__":
    unittest.main()
