# HANDOFF — MAINLINE-M13-CBAM-SEAL-2027

- **Git Branch**: `cloud/mainline-m13-cbam-seal-2027`
- **Repository**: `https://github.com/pjrpjr/cbam-seal-2027-lite.git`
- **Verdict**: `PASS_VERIFIED` (`33/33` tests passing, `0` skipped, `0` ResourceWarnings, `0` external pip deps)

## Files Changed
- `adapters/eu_cbam_surrender_seal/cbam_seal.py` — strict finite `Decimal` parser, 8-digit EU CN-code normalizer/validator (`validate_cn_code`), Annex II indirect-emissions negativity/scope guard, Art. 9 per-shipment carbon-price cap & zero cross-shipment spillover, ISO-2 origin & definitive reporting-year checks, `verify_cbam_bundle_bytes` (duplicate-key & UTF-8 safe), and CLI `--key-dir` / `--out-bundle` / `--verify-bundle` / `--ca-file`.
- `adapters/eu_cbam_surrender_seal/__init__.py` — exported `DE_MINIMIS_EXCLUDED_SECTORS`, `validate_cn_code`, `verify_cbam_bundle_bytes`.
- `sovereign_core/cosign.py` — strict canonical base64 decoding (closes trailing padding-bit malleability), X.690 strict ASN.1 DER validator for RFC 3161 `.tsq` (rejects non-canonical BER `0xfe` boolean), strict key allowlists (`_COSIGN_ALLOWED_KEYS`, `_SIGNER_ALLOWED_KEYS`, `_RFC3161_ALLOWED_KEYS`), `primary.signed_at == issued_at` and RFC 3161 `hash_algorithm`/`cert_req`/`nonce_hex`/`tsr_sha256` verification, and fast pure-Python pre-checks before OpenSSL calls.
- `tests/__init__.py` — test package marker.
- `tests/test_cbam_schema_validation.py` — 12 deterministic tests covering all 6 CBAM sectors, CN-code formatting/mismatches, indirect scope, default SEE, free allocation, Omnibus 50.000t/50.001t de minimis + H2/electricity exclusions, EORI/NAB/quarterly 50% holdings, and BOM Merkle determinism.
- `tests/test_carbon_price_boundaries.py` — 10 deterministic Art. 9 tests covering zero/partial/100%/excess export rebates, negative/NaN/Inf rejection, SHA-256 proof validation, exact liability cap & 1-cent boundaries, zero cross-shipment spillover, and Art. 26 EUR 100/tCO2e shortfall penalties.
- `tests/test_evidence_tamper_rejection.py` — 10 deterministic tamper tests covering every top-level/nested/signer/TSA field, raw 64-byte Ed25519 1-bit flips & base64 padding malleability, `.tsq` DER flips, real offline OpenSSL RFC 3161 `.tsr` verification & 1-byte tamper rejection, exhaustive 2,743-byte canonical bundle sweep, hash-chained ledger & external receipt tampering, and CLI seal/verify/tamper flow.
- `.github/workflows/ci.yml` — runs both `test_standalone.py` and `tests/test_*.py` with `-W error::ResourceWarning`.
- `SOTA_SCOREBOARD.json`, `HANDOFF.md` — done-proof artifacts.

## Exact Passing Test Commands
```bash
python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
python3 -W error::ResourceWarning test_standalone.py -v
```

## Measured Results
- Full suite: `33/33` PASS (`1` standalone + `12` schema + `10` carbon-price + `10` tamper) in ~5.5s, `0` warnings.
- Exhaustive 1-byte canonical bundle tamper sweep: `2,743/2,743` cryptographically bound bytes (`100.0%`) rejected.
- Offline OpenSSL RFC 3161 `.tsr` verification: `VERIFIED_RFC3161_TSR` on valid CA + 100% rejection on 1-byte DER flip or wrong CA.
- End-to-end CLI verification (`receipt_sha256=3da9559dfa582f8c8224f8216b3fb21435482eb4d94e88d402bde39845ba8422`): seal rc=`0`, verify rc=`0`, 1-byte disk tamper verify rc=`2` (`payload_sha256_mismatch`), shortfall rc=`2`.

## Wave+1 Follow-Up (`ambition-90card` Foreman)
1. Cross-verify `cbam-seal` canonical bundles against `pjrpjr/sovereign-verify-mcp` (`sovereign.cosign.v1` wire compatibility preserved).
2. Add Annex I CN sub-heading exclusion table (e.g. `7204` ferrous scrap, excluded `7202` ferro-alloys) and official DG TAXUD CBAM XML declaration export + XSD round-trip test.
3. Add pinned public TSA trust bundle fixture test (DigiCert/FreeTSA) alongside the offline OpenSSL TSA CA test.
