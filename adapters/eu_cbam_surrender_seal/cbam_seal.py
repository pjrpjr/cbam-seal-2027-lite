"""Adapter #12 (Gen-7): EU CBAM Definitive Regime (EU) 2023/956 + Omnibus (EU) 2025/2083 Sealer.

Deterministic pure-stdlib engine covering:
  - September 30, 2027 first annual definitive CBAM declaration & surrender deadline
    for FY2026 imports (moved from May 31 by Omnibus Regulation (EU) 2025/2083)
  - 50 metric-tonne cumulative mass de minimis exemption across iron/steel, aluminium,
    cement, and fertilisers (NEVER exempting hydrogen or electricity)
  - Exact Decimal embedded emissions aggregation (direct + indirect tCO2e), EU ETS free
    allocation benchmark adjustment, and verified third-country carbon price deduction
  - Omnibus 50% quarterly CBAM certificate holding check (down from 80%)
  - Article 26 non-surrender statutory penalty calculator (EUR 100/tCO2e indexed +
    continuing surrender obligation)
  - Installation Operator + EU-Accredited Verifier bilateral distinct-key Ed25519
    co-signing + RFC 3161 TSA anchor + deterministic emissions BOM Merkle root.
"""

from __future__ import annotations

import argparse
from decimal import Decimal, ROUND_HALF_UP
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "eu_cbam_surrender_seal"
SCHEMA_VERSION = "eu.cbam.2025_2083.surrender.v1"
PRIMARY_ROLE = "installation_operator"
COUNTERPARTY_ROLE = "eu_accredited_cbam_verifier"

OMNIBUS_DE_MINIMIS_TONNES = Decimal("50.000")
OMNIBUS_QUARTERLY_HOLDING_PCT = Decimal("50.00")
ART26_PENALTY_EUR_PER_TCO2E = Decimal("100.00")
DE_MINIMIS_EXCLUDED_SECTORS = frozenset({"HYDROGEN", "ELECTRICITY"})

CBAM_SECTORS: dict[str, dict[str, Any]] = {
    "IRON_STEEL": {"cn_prefixes": ("72", "73"), "default_see_tco2e_per_t": Decimal("2.210"), "indirect_in_scope": False},
    "ALUMINIUM": {"cn_prefixes": ("76",), "default_see_tco2e_per_t": Decimal("8.540"), "indirect_in_scope": False},
    "CEMENT": {"cn_prefixes": ("2523",), "default_see_tco2e_per_t": Decimal("0.880"), "indirect_in_scope": True},
    "FERTILISERS": {"cn_prefixes": ("2808", "2814", "3102", "3105"), "default_see_tco2e_per_t": Decimal("2.950"), "indirect_in_scope": True},
    "HYDROGEN": {"cn_prefixes": ("280410",), "default_see_tco2e_per_t": Decimal("10.400"), "indirect_in_scope": False},
    "ELECTRICITY": {"cn_prefixes": ("2716",), "default_see_tco2e_per_t": Decimal("0.450"), "indirect_in_scope": False},
}

_EORI_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{6,15}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ACCRED_RE = re.compile(r"^(DAKKS|COFRAC|ACCREDIA|ENAC|RVA|BELAC|SWEDAC|FINAS|NAB)-[A-Z0-9-]{4,}$", re.IGNORECASE)
_CN_RAW_ALLOWED_RE = re.compile(r"^[0-9][0-9 .\-]*$")
_CN_8DIGIT_RE = re.compile(r"^[0-9]{8}$")
_ISO2_RE = re.compile(r"^[A-Z]{2}$")


def _parse_decimal(val: Any, default: str | None = None) -> tuple[Decimal | None, bool]:
    """Parse a finite Decimal strictly (rejecting bool, NaN, Infinity, and malformed values)."""
    if val is None:
        return (Decimal(default), True) if default is not None else (None, False)
    if isinstance(val, bool):
        return None, False
    try:
        d = Decimal(val.strip()) if isinstance(val, str) else Decimal(str(val))
    except Exception:
        return None, False
    if not d.is_finite():
        return None, False
    return d, True


def _dec(val: Any, default: str = "0") -> Decimal:
    parsed, ok = _parse_decimal(val, default=default)
    return parsed if (ok and parsed is not None) else Decimal(default)


def validate_cn_code(cn_code: Any, sector: str) -> tuple[bool, str, str]:
    """Validate and normalize an 8-digit EU Combined Nomenclature (CN) code for a CBAM sector."""
    norm_sector = str(sector or "").strip().upper()
    if norm_sector not in CBAM_SECTORS:
        return False, "", "UNKNOWN_CBAM_SECTOR"
    if cn_code is None or isinstance(cn_code, bool):
        return False, "", "INVALID_CN_CODE_FORMAT"
    raw = str(cn_code).strip()
    if not _CN_RAW_ALLOWED_RE.match(raw):
        return False, "", "INVALID_CN_CODE_FORMAT"
    digits = re.sub(r"[ .\-]+", "", raw)
    if not _CN_8DIGIT_RE.match(digits):
        return False, "", "INVALID_CN_CODE_FORMAT"
    sec_cfg = CBAM_SECTORS[norm_sector]
    if not any(digits.startswith(pfx) for pfx in sec_cfg["cn_prefixes"]):
        return False, digits, "CN_CODE_SECTOR_MISMATCH"
    return True, digits, "OK"


def _q2(val: Decimal) -> str:
    return str(val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _q3(val: Decimal) -> str:
    return str(val.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP))


def evaluate_cbam_package(package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate EU CBAM FY2026-2027 definitive declaration & surrender package."""
    blockers: list[str] = []
    warnings: list[str] = []

    declarant_eori = str(package.get("authorized_declarant_eori") or "").strip().upper()
    raw_year = package.get("reporting_year", 2026)
    if isinstance(raw_year, bool):
        blockers.append(f"INVALID_REPORTING_YEAR:{raw_year!r}")
        reporting_year = 2026
    else:
        try:
            reporting_year = int(raw_year)
            if str(raw_year).strip() != str(reporting_year) or reporting_year < 2026:
                blockers.append(f"INVALID_REPORTING_YEAR:{raw_year!r}")
                reporting_year = max(reporting_year, 2026)
        except Exception:
            blockers.append(f"INVALID_REPORTING_YEAR:{raw_year!r}")
            reporting_year = 2026
    surrender_deadline = f"{reporting_year + 1}-09-30"

    ets_price_eur, ets_ok = _parse_decimal(package.get("eu_ets_weekly_price_eur"), default="78.50")
    if not ets_ok or ets_price_eur is None or ets_price_eur <= 0:
        blockers.append(f"INVALID_EU_ETS_PRICE:{package.get('eu_ets_weekly_price_eur')!r}")
        ets_price_eur = Decimal("0")

    verifier_id = str(package.get("accredited_verifier_id") or "").strip()
    verifier_report_sha256 = str(package.get("verification_report_sha256") or "").strip().lower()

    certificates_purchased, certs_ok = _parse_decimal(package.get("cbam_certificates_held"), default="0")
    if not certs_ok or certificates_purchased is None or certificates_purchased < 0:
        blockers.append(f"INVALID_CBAM_CERTIFICATES_HELD:{package.get('cbam_certificates_held')!r}")
        certificates_purchased = Decimal("0")

    q_end_holdings = package.get("quarterly_holdings_tco2e") or {}

    if not _EORI_RE.match(declarant_eori):
        blockers.append(f"INVALID_AUTHORIZED_DECLARANT_EORI:{declarant_eori!r}")

    raw_shipments = package.get("shipments")
    if raw_shipments is None:
        shipments: Sequence[Any] = []
    elif isinstance(raw_shipments, (str, bytes, bytearray, Mapping)) or not isinstance(raw_shipments, Sequence):
        blockers.append("INVALID_CBAM_SHIPMENTS_SCHEMA")
        shipments = []
    else:
        shipments = raw_shipments

    if not shipments and "INVALID_CBAM_SHIPMENTS_SCHEMA" not in blockers:
        blockers.append("EMPTY_CBAM_SHIPMENTS")

    total_mass_de_minimis_scope = Decimal("0")
    has_non_exempt_sector = False
    total_direct_tco2e = Decimal("0")
    total_indirect_tco2e = Decimal("0")
    total_free_alloc_deduction_tco2e = Decimal("0")
    total_carbon_price_credit_eur = Decimal("0")
    total_cp_cert_reduction = Decimal("0")
    bom_leaves: list[tuple[str, str]] = []
    evaluated_shipments: list[dict[str, Any]] = []
    seen_shipment_ids: set[str] = set()

    for idx, sh in enumerate(shipments):
        if not isinstance(sh, Mapping):
            blockers.append(f"INVALID_SHIPMENT_ENTRY:{idx}")
            continue

        sid = str(sh.get("shipment_id") or f"SH-{idx+1}").strip()
        if sid in seen_shipment_ids:
            blockers.append(f"DUPLICATE_SHIPMENT_ID:{sid}")
        seen_shipment_ids.add(sid)

        sector = str(sh.get("sector") or "").strip().upper()
        origin_iso = str(sh.get("origin_country") or "").strip().upper()

        if sector not in CBAM_SECTORS:
            blockers.append(f"UNKNOWN_CBAM_SECTOR:{sid}:{sector}")
            continue
        sec_cfg = CBAM_SECTORS[sector]

        cn_ok, cn_code, cn_reason = validate_cn_code(sh.get("cn_code"), sector)
        if not cn_ok:
            if cn_reason == "INVALID_CN_CODE_FORMAT":
                blockers.append(f"INVALID_CN_CODE_FORMAT:{sid}:{sh.get('cn_code')!r}")
            else:
                blockers.append(f"CN_CODE_SECTOR_MISMATCH:{sid}:{cn_code}:{sector}")

        if not _ISO2_RE.match(origin_iso):
            blockers.append(f"INVALID_ORIGIN_COUNTRY:{sid}:{origin_iso!r}")

        mass_t, mass_ok = _parse_decimal(sh.get("net_mass_tonnes"), default="0")
        if not mass_ok or mass_t is None or mass_t <= 0:
            blockers.append(f"NON_POSITIVE_MASS:{sid}")
            continue

        raw_use_actuals = sh.get("use_verified_actual_emissions", True)
        if not isinstance(raw_use_actuals, bool):
            blockers.append(f"INVALID_USE_ACTUALS_FLAG:{sid}:{raw_use_actuals!r}")
            use_actuals = True
        else:
            use_actuals = raw_use_actuals

        if sector in DE_MINIMIS_EXCLUDED_SECTORS:
            has_non_exempt_sector = True
        else:
            total_mass_de_minimis_scope += mass_t

        if use_actuals:
            see_direct, direct_ok = _parse_decimal(sh.get("specific_direct_emissions_tco2e_per_t"), default="0")
            if not direct_ok or see_direct is None or see_direct <= 0:
                blockers.append(f"MISSING_ACTUAL_DIRECT_EMISSIONS:{sid}")
                see_direct = Decimal("0")
            see_indirect_parsed, indirect_ok = _parse_decimal(
                sh.get("specific_indirect_emissions_tco2e_per_t"), default="0"
            )
            if not indirect_ok or see_indirect_parsed is None or see_indirect_parsed < 0:
                blockers.append(f"INVALID_INDIRECT_EMISSIONS:{sid}")
                see_indirect = Decimal("0")
            elif sec_cfg["indirect_in_scope"]:
                see_indirect = see_indirect_parsed
            else:
                see_indirect = Decimal("0")
                if see_indirect_parsed > 0:
                    warnings.append(f"INDIRECT_EMISSIONS_OUT_OF_SCOPE_IGNORED:{sid}:{sector}")
        else:
            see_direct = sec_cfg["default_see_tco2e_per_t"]
            see_indirect = Decimal("0")
            warnings.append(f"DEFAULT_VALUE_MARKUP_APPLIED:{sid}:{sector}")

        direct_t = mass_t * see_direct
        indirect_t = mass_t * see_indirect
        free_alloc_t, free_ok = _parse_decimal(sh.get("eu_ets_free_allocation_deduction_tco2e"), default="0")
        if not free_ok or free_alloc_t is None or free_alloc_t < 0 or free_alloc_t > (direct_t + indirect_t):
            blockers.append(f"INVALID_FREE_ALLOCATION_DEDUCTION:{sid}")
            free_alloc_t = Decimal("0")

        # Third-country carbon price deduction (Art. 9): requires non-negative amounts,
        # verified SHA-256 payment proof, net of export rebates, and capped at this shipment's
        # remaining net embedded emissions liability (no refunds or cross-shipment spillover).
        cp_paid_eur, cp_paid_ok = _parse_decimal(sh.get("third_country_carbon_price_paid_eur"), default="0")
        cp_rebate_eur, cp_rebate_ok = _parse_decimal(sh.get("third_country_export_rebate_eur"), default="0")
        cp_proof_hash = str(sh.get("carbon_price_payment_proof_sha256") or "").strip().lower()
        if (
            not cp_paid_ok
            or cp_paid_eur is None
            or cp_paid_eur < 0
            or not cp_rebate_ok
            or cp_rebate_eur is None
            or cp_rebate_eur < 0
        ):
            blockers.append(f"INVALID_THIRD_COUNTRY_CARBON_PRICE:{sid}")
            effective_cp_eur = Decimal("0")
        else:
            if cp_rebate_eur > cp_paid_eur:
                warnings.append(f"EXPORT_REBATE_EXCEEDS_CARBON_PRICE:{sid}")
            effective_cp_eur = max(Decimal("0"), cp_paid_eur - cp_rebate_eur)
            if effective_cp_eur > 0 and not _HEX64_RE.match(cp_proof_hash):
                blockers.append(f"UNVERIFIED_THIRD_COUNTRY_CARBON_PRICE:{sid}:missing_sha256_proof")
                effective_cp_eur = Decimal("0")

        shipment_net_before_cp = max(Decimal("0"), direct_t + indirect_t - free_alloc_t)
        if ets_price_eur > 0 and effective_cp_eur > 0:
            max_shipment_cp_eur = shipment_net_before_cp * ets_price_eur
            if effective_cp_eur > max_shipment_cp_eur:
                warnings.append(f"CARBON_PRICE_CREDIT_CAPPED_AT_SHIPMENT_LIABILITY:{sid}")
                applied_cp_eur = max_shipment_cp_eur
                shipment_cp_cert_reduction = shipment_net_before_cp
            else:
                applied_cp_eur = effective_cp_eur
                shipment_cp_cert_reduction = effective_cp_eur / ets_price_eur
        else:
            applied_cp_eur = Decimal("0")
            shipment_cp_cert_reduction = Decimal("0")

        total_direct_tco2e += direct_t
        total_indirect_tco2e += indirect_t
        total_free_alloc_deduction_tco2e += free_alloc_t
        total_carbon_price_credit_eur += applied_cp_eur
        total_cp_cert_reduction += shipment_cp_cert_reduction

        row_obj = {
            "shipment_id": sid,
            "sector": sector,
            "cn_code": cn_code,
            "origin_country": origin_iso,
            "net_mass_tonnes": _q3(mass_t),
            "use_verified_actual_emissions": use_actuals,
            "direct_tco2e": _q3(direct_t),
            "indirect_tco2e": _q3(indirect_t),
            "free_allocation_deduction_tco2e": _q3(free_alloc_t),
            "effective_carbon_price_eur": _q2(applied_cp_eur),
        }
        evaluated_shipments.append(row_obj)
        bom_leaves.append((f"cbam:{sid}:{cn_code}", sha256_hex(canonical_json(row_obj))))

    de_minimis_exempt = (
        bool(evaluated_shipments)
        and (not has_non_exempt_sector)
        and (total_mass_de_minimis_scope <= OMNIBUS_DE_MINIMIS_TONNES)
    )

    gross_embedded_tco2e = total_direct_tco2e + total_indirect_tco2e
    net_surrender_required = Decimal("0") if de_minimis_exempt else max(
        Decimal("0"), gross_embedded_tco2e - total_free_alloc_deduction_tco2e - total_cp_cert_reduction
    )
    surrender_shortfall = max(Decimal("0"), net_surrender_required - certificates_purchased)
    art26_penalty_exposure_eur = surrender_shortfall * ART26_PENALTY_EUR_PER_TCO2E

    if not de_minimis_exempt:
        if not _ACCRED_RE.match(verifier_id):
            blockers.append(f"INVALID_EU_ACCREDITED_VERIFIER_ID:{verifier_id!r}")
        if not _HEX64_RE.match(verifier_report_sha256):
            blockers.append("MISSING_VERIFICATION_REPORT_SHA256")
        if surrender_shortfall > Decimal("0.001"):
            blockers.append(
                f"CBAM_SURRENDER_SHORTFALL:{_q3(surrender_shortfall)}_tCO2e|ART26_PENALTY_EUR_{_q2(art26_penalty_exposure_eur)}"
            )
        # Check Omnibus 50% quarterly holding rule if quarterly data provided
        if isinstance(q_end_holdings, Mapping) and q_end_holdings:
            for q_label, q_info in q_end_holdings.items():
                if not isinstance(q_info, Mapping):
                    blockers.append(f"INVALID_QUARTERLY_HOLDING:{q_label}")
                    continue
                cum_emb, cum_ok = _parse_decimal(q_info.get("cumulative_net_tco2e"), default="0")
                held, held_ok = _parse_decimal(q_info.get("certificates_held"), default="0")
                if not cum_ok or cum_emb is None or cum_emb < 0 or not held_ok or held is None or held < 0:
                    blockers.append(f"INVALID_QUARTERLY_HOLDING:{q_label}")
                    continue
                required_50 = cum_emb * (OMNIBUS_QUARTERLY_HOLDING_PCT / Decimal("100"))
                if held < required_50:
                    blockers.append(f"QUARTERLY_50PCT_HOLDING_BREACH:{q_label}:held={_q2(held)}<req={_q2(required_50)}")

    emissions_bom_merkle_root = merkle_root_hex(bom_leaves)
    cbam_pass = len(blockers) == 0

    payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "Regulation (EU) 2023/956 as amended by Omnibus (EU) 2025/2083",
        "authorized_declarant_eori": declarant_eori,
        "reporting_year": reporting_year,
        "statutory_surrender_deadline_utc": f"{surrender_deadline}T23:59:59Z",
        "omnibus_50t_de_minimis_exempt": de_minimis_exempt,
        "de_minimis_scope_mass_tonnes": _q3(total_mass_de_minimis_scope),
        "shipments_count": len(evaluated_shipments),
        "gross_embedded_tco2e": _q3(gross_embedded_tco2e),
        "free_allocation_deduction_tco2e": _q3(total_free_alloc_deduction_tco2e),
        "third_country_carbon_price_credit_eur": _q2(total_carbon_price_credit_eur),
        "eu_ets_reference_price_eur": _q2(ets_price_eur),
        "net_certificates_required": _q3(net_surrender_required),
        "cbam_certificates_held": _q3(certificates_purchased),
        "surrender_shortfall_tco2e": _q3(surrender_shortfall),
        "art26_penalty_exposure_eur": _q2(art26_penalty_exposure_eur),
        "accredited_verifier_id": verifier_id,
        "verification_report_sha256": verifier_report_sha256,
        "emissions_bom_merkle_root": emissions_bom_merkle_root,
        "retention_years": 4,
        "cbam_pass": cbam_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"eori:{declarant_eori}|fy:{reporting_year}|deadline:{surrender_deadline}",
        "cbam_pass": cbam_pass,
        "verdict": "PASS_EU_CBAM_SURRENDER_SEALED" if cbam_pass else "BLOCK_EU_CBAM_NONCOMPLIANT",
        "exit_code": 0 if cbam_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "shipments": evaluated_shipments,
        "payload": payload,
    }


def seal_cbam_attestation(
    package: Mapping[str, Any],
    *,
    operator_key_dir: Path = DEFAULT_KEY_DIR / "cbam_operator",
    verifier_key_dir: Path = DEFAULT_KEY_DIR / "cbam_verifier",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate EU CBAM definitive package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_cbam_package(package)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if ev["cbam_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=operator_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=verifier_key_dir,
            nonce=nonce or f"CBAM-{ev['payload']['authorized_declarant_eori']}-{ev['payload']['reporting_year']}",
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "emissions_bom_merkle_root": ev["payload"]["emissions_bom_merkle_root"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="EU CBAM 2027 Definitive Declaration & Certificate Surrender Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Deadline", p["statutory_surrender_deadline_utc"][:10]),
            ("Net Certs Req", f"{p['net_certificates_required']} tCO2e"),
            ("Certs Held", f"{p['cbam_certificates_held']} tCO2e"),
            ("Art. 26 Exposure", f"EUR {p['art26_penalty_exposure_eur']}"),
        ],
        sections=[
            (
                "Omnibus (EU) 2025/2083 & Emissions Summary",
                f"- Authorized Declarant EORI: `{p['authorized_declarant_eori']}`\n"
                f"- 50t Mass De Minimis Exempt: `{p['omnibus_50t_de_minimis_exempt']}` ({p['de_minimis_scope_mass_tonnes']} t)\n"
                f"- Gross Embedded Emissions: `{p['gross_embedded_tco2e']} tCO2e`\n"
                f"- Emissions BOM Merkle Root: `{p['emissions_bom_merkle_root']}`",
            ),
            (
                "Blockers & Warnings",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — verified for Sept 30, 2027 definitive CBAM surrender.",
            ),
        ],
        badge_text="EU CBAM (EU) 2023/956 + OMNIBUS (EU) 2025/2083 · DUAL-KEY ED25519",
        status_tone="ok" if ev["cbam_pass"] else "fail",
    )

    return {
        "cbam_pass": ev["cbam_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate_json_key:{k}")
        obj[k] = v
    return obj


def verify_cbam_bundle(cert: Mapping[str, Any], *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify bilateral Operator + EU-Accredited Verifier Ed25519 + RFC 3161 bundle."""
    if not isinstance(cert, Mapping):
        return False, "invalid_cbam_bundle_type"
    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason
    if cert.get("adapter") != ADAPTER_NAME:
        return False, "invalid_cbam_adapter"
    payload = cert.get("payload")
    if not isinstance(payload, Mapping):
        return False, "invalid_cbam_payload_state"
    if payload.get("schema_version") != SCHEMA_VERSION or payload.get("cbam_pass") is not True:
        return False, "invalid_cbam_payload_state"
    merkle = str(payload.get("emissions_bom_merkle_root") or "")
    if not _HEX64_RE.match(merkle):
        return False, "invalid_cbam_merkle_root"
    return True, reason


def verify_cbam_bundle_bytes(raw_bytes: bytes, *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify raw serialized UTF-8 JSON bytes of a sealed CBAM evidence bundle."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        return False, "invalid_bundle_bytes_type"
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError:
        return False, "invalid_utf8_bundle"
    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("duplicate_json_key:"):
            return False, msg
        return False, "invalid_json_bundle"
    if not isinstance(parsed, dict):
        return False, "invalid_cbam_bundle_type"
    return verify_cbam_bundle(parsed, ca_file=ca_file)


def build_sample_cbam_package(*, fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic FY2026->Sept 30 2027 EU CBAM steel + aluminium import package."""
    pkg: dict[str, Any] = {
        "authorized_declarant_eori": "DE918273645501",
        "reporting_year": 2026,
        "eu_ets_weekly_price_eur": "78.50",
        "accredited_verifier_id": "DAKKS-CBAM-2026-8841",
        "verification_report_sha256": sha256_hex(b"dakks-cbam-fy2026-verified-installation-report-v1"),
        "cbam_certificates_held": "980.000",
        "quarterly_holdings_tco2e": {
            "2026-Q1": {"cumulative_net_tco2e": "240.00", "certificates_held": "150.00"},
            "2026-Q2": {"cumulative_net_tco2e": "490.00", "certificates_held": "310.00"},
            "2026-Q3": {"cumulative_net_tco2e": "740.00", "certificates_held": "520.00"},
            "2026-Q4": {"cumulative_net_tco2e": "960.00", "certificates_held": "980.00"},
        },
        "shipments": [
            {
                "shipment_id": "RTM-2026-ST-001",
                "sector": "IRON_STEEL",
                "cn_code": "72083900",
                "origin_country": "KR",
                "net_mass_tonnes": "420.000",
                "use_verified_actual_emissions": True,
                "specific_direct_emissions_tco2e_per_t": "1.650",
                "eu_ets_free_allocation_deduction_tco2e": "180.000",
                "third_country_carbon_price_paid_eur": "4200.00",
                "third_country_export_rebate_eur": "0.00",
                "carbon_price_payment_proof_sha256": sha256_hex(b"k-ets-2026-receipt-001"),
            },
            {
                "shipment_id": "RTM-2026-AL-002",
                "sector": "ALUMINIUM",
                "cn_code": "76061299",
                "origin_country": "TR",
                "net_mass_tonnes": "110.000",
                "use_verified_actual_emissions": True,
                "specific_direct_emissions_tco2e_per_t": "5.200",
                "eu_ets_free_allocation_deduction_tco2e": "75.000",
                "third_country_carbon_price_paid_eur": "0.00",
            },
        ],
    }
    if fail_mode == "surrender_shortfall":
        pkg["cbam_certificates_held"] = "400.000"
    elif fail_mode == "unverified_carbon_price":
        pkg["shipments"][0]["carbon_price_payment_proof_sha256"] = ""
    elif fail_mode == "quarterly_50pct_breach":
        pkg["quarterly_holdings_tco2e"]["2026-Q2"]["certificates_held"] = "100.00"
    elif fail_mode == "de_minimis_exempt":
        pkg["shipments"] = [
            dict(
                pkg["shipments"][0],
                net_mass_tonnes="35.000",
                eu_ets_free_allocation_deduction_tco2e="0.000",
            )
        ]
        pkg["cbam_certificates_held"] = "0.000"
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EU CBAM 2027 Definitive Surrender Sealer")
    parser.add_argument("--input", type=Path, help="Path to CBAM JSON package (omit for built-in demo)")
    parser.add_argument("--fail-mode", default=None, help="Optional demo fail mode")
    parser.add_argument("--key-dir", type=Path, default=None, help="Base directory for operator/verifier Ed25519 keys")
    parser.add_argument("--out-bundle", type=Path, default=None, help="Write canonical sealed certificate JSON bundle")
    parser.add_argument("--verify-bundle", type=Path, default=None, help="Offline verify a sealed CBAM JSON bundle")
    parser.add_argument("--ca-file", type=Path, default=None, help="Optional TSA CA PEM file for RFC 3161 TSR verification")
    args = parser.parse_args(argv)

    if args.verify_bundle is not None:
        if not args.verify_bundle.is_file():
            print(json.dumps({"verified": False, "reason": "bundle_not_found"}, indent=2))
            return 2
        ok, reason = verify_cbam_bundle_bytes(args.verify_bundle.read_bytes(), ca_file=args.ca_file)
        print(json.dumps({"verified": ok, "reason": reason}, indent=2))
        return 0 if ok else 2

    pkg = json.loads(args.input.read_text(encoding="utf-8")) if args.input else build_sample_cbam_package(fail_mode=args.fail_mode)
    base_key_dir = args.key_dir if args.key_dir is not None else DEFAULT_KEY_DIR
    res = seal_cbam_attestation(
        pkg,
        operator_key_dir=base_key_dir / "cbam_operator",
        verifier_key_dir=base_key_dir / "cbam_verifier",
        deterministic_tsq=True,
    )
    if args.out_bundle is not None and res["certificate"] is not None:
        args.out_bundle.parent.mkdir(parents=True, exist_ok=True)
        args.out_bundle.write_bytes(canonical_json(res["certificate"]))
    print(json.dumps({"verdict": res["verdict"], "cbam_pass": res["cbam_pass"], "payload": res["evaluation"]["payload"]}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
