"""Deterministic EU CBAM CN-code & embedded-emissions schema validation tests.

Covers Regulation (EU) 2023/956 + Omnibus Regulation (EU) 2025/2083:
  - Strict 8-digit Combined Nomenclature (CN) code validation across all 6 CBAM sectors
  - Direct & indirect embedded emissions scope enforcement (Annex II)
  - Default SEE value fallback, EU ETS free allocation exact boundaries
  - Omnibus 50.000t cumulative de minimis gate (never exempting Hydrogen / Electricity)
  - EORI, ISO-2 origin country, definitive reporting year, NAB verifier, quarterly 50% holdings
  - Deterministic, order-independent emissions BOM Merkle root
"""

from __future__ import annotations

import copy
from decimal import Decimal
import unittest

from adapters.eu_cbam_surrender_seal import (
    CBAM_SECTORS,
    DE_MINIMIS_EXCLUDED_SECTORS,
    OMNIBUS_DE_MINIMIS_TONNES,
    build_sample_cbam_package,
    evaluate_cbam_package,
    validate_cn_code,
)
from sovereign_core.attest import sha256_hex


def _base_single_shipment_pkg(**shipment_overrides) -> dict:
    pkg = build_sample_cbam_package()
    pkg["quarterly_holdings_tco2e"] = {}
    pkg["cbam_certificates_held"] = "5000.000"
    sh = {
        "shipment_id": "SH-SCHEMA-001",
        "sector": "IRON_STEEL",
        "cn_code": "72083900",
        "origin_country": "KR",
        "net_mass_tonnes": "100.000",
        "use_verified_actual_emissions": True,
        "specific_direct_emissions_tco2e_per_t": "1.500",
        "specific_indirect_emissions_tco2e_per_t": "0.000",
        "eu_ets_free_allocation_deduction_tco2e": "0.000",
        "third_country_carbon_price_paid_eur": "0.00",
        "third_country_export_rebate_eur": "0.00",
    }
    sh.update(shipment_overrides)
    pkg["shipments"] = [sh]
    return pkg


class TestCBAMCNCodeAndEmissionsSchema(unittest.TestCase):
    def test_valid_cn_codes_all_six_cbam_sectors_and_formatting(self) -> None:
        sector_samples = [
            ("IRON_STEEL", "72083900", "72083900"),
            ("IRON_STEEL", "7208 39 00", "72083900"),
            ("IRON_STEEL", "7304.19.10", "73041910"),
            ("IRON_STEEL", "7308-90-98", "73089098"),
            ("ALUMINIUM", "76061299", "76061299"),
            ("CEMENT", "2523 29 00", "25232900"),
            ("FERTILISERS", "28080000", "28080000"),
            ("FERTILISERS", "28141000", "28141000"),
            ("FERTILISERS", "31021010", "31021010"),
            ("FERTILISERS", "31052010", "31052010"),
            ("HYDROGEN", "28041000", "28041000"),
            ("ELECTRICITY", "27160000", "27160000"),
        ]
        for sector, raw_cn, expected_cn in sector_samples:
            with self.subTest(sector=sector, raw_cn=raw_cn):
                ok, normalized, reason = validate_cn_code(raw_cn, sector)
                self.assertTrue(ok, (sector, raw_cn, reason))
                self.assertEqual(normalized, expected_cn)
                self.assertEqual(reason, "OK")

                pkg = _base_single_shipment_pkg(sector=sector, cn_code=raw_cn)
                ev = evaluate_cbam_package(pkg)
                self.assertTrue(ev["cbam_pass"], ev["blockers"])
                self.assertEqual(ev["shipments"][0]["cn_code"], expected_cn)

    def test_invalid_cn_code_formats_blocked(self) -> None:
        malformed_codes = [
            "",
            "   ",
            None,
            True,
            "72",
            "7208",
            "720839",
            "7208390",
            "720839001",
            "7208390099",
            "7208ABCD",
            "7208390X",
            "7208/3900",
            "-72083900",
        ]
        for bad_cn in malformed_codes:
            with self.subTest(bad_cn=bad_cn):
                ok, normalized, reason = validate_cn_code(bad_cn, "IRON_STEEL")
                self.assertFalse(ok)
                self.assertEqual(normalized, "")
                self.assertEqual(reason, "INVALID_CN_CODE_FORMAT")

                ev = evaluate_cbam_package(_base_single_shipment_pkg(cn_code=bad_cn))
                self.assertFalse(ev["cbam_pass"])
                self.assertEqual(ev["exit_code"], 2)
                self.assertTrue(
                    any(b.startswith("INVALID_CN_CODE_FORMAT:SH-SCHEMA-001:") for b in ev["blockers"]),
                    ev["blockers"],
                )

    def test_cn_code_sector_cross_mismatches_blocked(self) -> None:
        mismatches = [
            ("IRON_STEEL", "76061299"),    # Aluminium CN declared as Steel
            ("ALUMINIUM", "72083900"),     # Steel CN declared as Aluminium
            ("CEMENT", "25221000"),        # Quicklime, not 2523 cement
            ("FERTILISERS", "31010000"),   # Animal/vegetable fertiliser outside 3102/3105
            ("HYDROGEN", "28042100"),      # Argon, not 280410 hydrogen
            ("ELECTRICITY", "27111100"),   # Natural gas, not 2716 electricity
            ("IRON_STEEL", "87032319"),    # Passenger car (non-CBAM CN)
        ]
        for sector, wrong_cn in mismatches:
            with self.subTest(sector=sector, wrong_cn=wrong_cn):
                ok, normalized, reason = validate_cn_code(wrong_cn, sector)
                self.assertFalse(ok)
                self.assertEqual(normalized, wrong_cn)
                self.assertEqual(reason, "CN_CODE_SECTOR_MISMATCH")

                ev = evaluate_cbam_package(_base_single_shipment_pkg(sector=sector, cn_code=wrong_cn))
                self.assertFalse(ev["cbam_pass"])
                self.assertIn(f"CN_CODE_SECTOR_MISMATCH:SH-SCHEMA-001:{wrong_cn}:{sector}", ev["blockers"])

    def test_unknown_sector_and_malformed_shipments_schema(self) -> None:
        ok, _, reason = validate_cn_code("39011010", "PLASTICS")
        self.assertFalse(ok)
        self.assertEqual(reason, "UNKNOWN_CBAM_SECTOR")

        ev_unknown = evaluate_cbam_package(_base_single_shipment_pkg(sector="PLASTICS", cn_code="39011010"))
        self.assertFalse(ev_unknown["cbam_pass"])
        self.assertIn("UNKNOWN_CBAM_SECTOR:SH-SCHEMA-001:PLASTICS", ev_unknown["blockers"])
        self.assertFalse(ev_unknown["payload"]["omnibus_50t_de_minimis_exempt"])

        pkg_empty = _base_single_shipment_pkg()
        pkg_empty["shipments"] = []
        ev_empty = evaluate_cbam_package(pkg_empty)
        self.assertFalse(ev_empty["cbam_pass"])
        self.assertIn("EMPTY_CBAM_SHIPMENTS", ev_empty["blockers"])
        self.assertFalse(ev_empty["payload"]["omnibus_50t_de_minimis_exempt"])

        for bad_shipments in ("not-a-list", {"shipment_id": "X"}, 123):
            pkg_bad = _base_single_shipment_pkg()
            pkg_bad["shipments"] = bad_shipments
            ev_bad = evaluate_cbam_package(pkg_bad)
            self.assertFalse(ev_bad["cbam_pass"])
            self.assertIn("INVALID_CBAM_SHIPMENTS_SCHEMA", ev_bad["blockers"])

        pkg_bad_entry = _base_single_shipment_pkg()
        pkg_bad_entry["shipments"] = ["not-a-dict"]
        ev_bad_entry = evaluate_cbam_package(pkg_bad_entry)
        self.assertFalse(ev_bad_entry["cbam_pass"])
        self.assertIn("INVALID_SHIPMENT_ENTRY:0", ev_bad_entry["blockers"])

        pkg_dup = _base_single_shipment_pkg()
        pkg_dup["shipments"].append(copy.deepcopy(pkg_dup["shipments"][0]))
        ev_dup = evaluate_cbam_package(pkg_dup)
        self.assertFalse(ev_dup["cbam_pass"])
        self.assertIn("DUPLICATE_SHIPMENT_ID:SH-SCHEMA-001", ev_dup["blockers"])

    def test_indirect_emissions_scope_and_negative_rejection(self) -> None:
        # CEMENT and FERTILISERS include indirect emissions in CBAM scope
        for sector, cn_code in (("CEMENT", "25232900"), ("FERTILISERS", "31021010")):
            pkg = _base_single_shipment_pkg(
                sector=sector,
                cn_code=cn_code,
                net_mass_tonnes="100.000",
                specific_direct_emissions_tco2e_per_t="0.750",
                specific_indirect_emissions_tco2e_per_t="0.125",
            )
            ev = evaluate_cbam_package(pkg)
            self.assertTrue(ev["cbam_pass"], ev["blockers"])
            self.assertEqual(ev["shipments"][0]["direct_tco2e"], "75.000")
            self.assertEqual(ev["shipments"][0]["indirect_tco2e"], "12.500")
            self.assertEqual(ev["payload"]["gross_embedded_tco2e"], "87.500")
            self.assertEqual(ev["payload"]["net_certificates_required"], "87.500")

        # IRON_STEEL, ALUMINIUM, HYDROGEN, ELECTRICITY exclude indirect emissions (Annex II)
        for sector, cn_code in (
            ("IRON_STEEL", "72083900"),
            ("ALUMINIUM", "76061299"),
            ("HYDROGEN", "28041000"),
            ("ELECTRICITY", "27160000"),
        ):
            pkg = _base_single_shipment_pkg(
                sector=sector,
                cn_code=cn_code,
                net_mass_tonnes="100.000",
                specific_direct_emissions_tco2e_per_t="1.500",
                specific_indirect_emissions_tco2e_per_t="0.400",
            )
            ev = evaluate_cbam_package(pkg)
            self.assertTrue(ev["cbam_pass"], ev["blockers"])
            self.assertEqual(ev["shipments"][0]["indirect_tco2e"], "0.000")
            self.assertEqual(ev["payload"]["gross_embedded_tco2e"], "150.000")
            self.assertIn(f"INDIRECT_EMISSIONS_OUT_OF_SCOPE_IGNORED:SH-SCHEMA-001:{sector}", ev["warnings"])

        # Negative, NaN, Infinity, or malformed indirect emissions MUST ALWAYS block
        for bad_ind in ("-0.001", "-5.000", "NaN", "Infinity", "-Infinity", "abc", True):
            for sector, cn_code in (("CEMENT", "25232900"), ("IRON_STEEL", "72083900")):
                with self.subTest(sector=sector, bad_ind=bad_ind):
                    pkg = _base_single_shipment_pkg(
                        sector=sector,
                        cn_code=cn_code,
                        specific_indirect_emissions_tco2e_per_t=bad_ind,
                    )
                    ev = evaluate_cbam_package(pkg)
                    self.assertFalse(ev["cbam_pass"])
                    self.assertIn("INVALID_INDIRECT_EMISSIONS:SH-SCHEMA-001", ev["blockers"])

    def test_default_see_values_all_six_sectors(self) -> None:
        sample_cns = {
            "IRON_STEEL": "72083900",
            "ALUMINIUM": "76061299",
            "CEMENT": "25232900",
            "FERTILISERS": "31021010",
            "HYDROGEN": "28041000",
            "ELECTRICITY": "27160000",
        }
        for sector, cfg in CBAM_SECTORS.items():
            with self.subTest(sector=sector):
                pkg = _base_single_shipment_pkg(
                    sector=sector,
                    cn_code=sample_cns[sector],
                    net_mass_tonnes="100.000",
                    use_verified_actual_emissions=False,
                    specific_direct_emissions_tco2e_per_t="0.000",
                    specific_indirect_emissions_tco2e_per_t="9.999",
                )
                ev = evaluate_cbam_package(pkg)
                self.assertTrue(ev["cbam_pass"], ev["blockers"])
                expected_direct = (Decimal("100.000") * cfg["default_see_tco2e_per_t"]).quantize(Decimal("0.001"))
                self.assertEqual(ev["shipments"][0]["direct_tco2e"], str(expected_direct))
                self.assertEqual(ev["shipments"][0]["indirect_tco2e"], "0.000")
                self.assertIn(f"DEFAULT_VALUE_MARKUP_APPLIED:SH-SCHEMA-001:{sector}", ev["warnings"])

    def test_mass_direct_emissions_and_use_actuals_type_boundaries(self) -> None:
        for bad_mass in ("0", "0.000", "-10.0", "NaN", "Infinity", "abc", True):
            with self.subTest(bad_mass=bad_mass):
                ev = evaluate_cbam_package(_base_single_shipment_pkg(net_mass_tonnes=bad_mass))
                self.assertFalse(ev["cbam_pass"])
                self.assertIn("NON_POSITIVE_MASS:SH-SCHEMA-001", ev["blockers"])

        for bad_direct in ("0", "-1.2", "NaN", "Infinity", "abc", False):
            with self.subTest(bad_direct=bad_direct):
                ev = evaluate_cbam_package(_base_single_shipment_pkg(specific_direct_emissions_tco2e_per_t=bad_direct))
                self.assertFalse(ev["cbam_pass"])
                self.assertIn("MISSING_ACTUAL_DIRECT_EMISSIONS:SH-SCHEMA-001", ev["blockers"])

        # String "false" must NOT silently coerce via Python bool("false") == True
        ev_str_flag = evaluate_cbam_package(_base_single_shipment_pkg(use_verified_actual_emissions="false"))
        self.assertFalse(ev_str_flag["cbam_pass"])
        self.assertTrue(
            any(b.startswith("INVALID_USE_ACTUALS_FLAG:SH-SCHEMA-001:") for b in ev_str_flag["blockers"]),
            ev_str_flag["blockers"],
        )

    def test_free_allocation_deduction_exact_boundaries(self) -> None:
        # 100t * 1.500 = 150.000 tCO2e gross
        pkg_exact = _base_single_shipment_pkg(
            eu_ets_free_allocation_deduction_tco2e="150.000",
        )
        pkg_exact["cbam_certificates_held"] = "0.000"
        ev_exact = evaluate_cbam_package(pkg_exact)
        self.assertTrue(ev_exact["cbam_pass"], ev_exact["blockers"])
        self.assertEqual(ev_exact["payload"]["net_certificates_required"], "0.000")

        # 0.001 over gross must block
        ev_over = evaluate_cbam_package(_base_single_shipment_pkg(eu_ets_free_allocation_deduction_tco2e="150.001"))
        self.assertFalse(ev_over["cbam_pass"])
        self.assertIn("INVALID_FREE_ALLOCATION_DEDUCTION:SH-SCHEMA-001", ev_over["blockers"])

        for bad_free in ("-0.001", "NaN", "Infinity", "abc", True):
            ev_bad = evaluate_cbam_package(_base_single_shipment_pkg(eu_ets_free_allocation_deduction_tco2e=bad_free))
            self.assertFalse(ev_bad["cbam_pass"])
            self.assertIn("INVALID_FREE_ALLOCATION_DEDUCTION:SH-SCHEMA-001", ev_bad["blockers"])

    def test_omnibus_50t_de_minimis_exact_boundaries_and_non_exempt_sectors(self) -> None:
        # Exact 50.000t cumulative across 4 de-minimis-eligible sectors -> EXEMPT
        pkg_50 = build_sample_cbam_package()
        pkg_50["accredited_verifier_id"] = ""
        pkg_50["verification_report_sha256"] = ""
        pkg_50["cbam_certificates_held"] = "0.000"
        pkg_50["quarterly_holdings_tco2e"] = {}
        pkg_50["shipments"] = [
            {"shipment_id": "DM-1", "sector": "IRON_STEEL", "cn_code": "72083900", "origin_country": "KR", "net_mass_tonnes": "20.000", "specific_direct_emissions_tco2e_per_t": "1.600"},
            {"shipment_id": "DM-2", "sector": "ALUMINIUM", "cn_code": "76061299", "origin_country": "TR", "net_mass_tonnes": "10.000", "specific_direct_emissions_tco2e_per_t": "5.000"},
            {"shipment_id": "DM-3", "sector": "CEMENT", "cn_code": "25232900", "origin_country": "MA", "net_mass_tonnes": "10.000", "specific_direct_emissions_tco2e_per_t": "0.800"},
            {"shipment_id": "DM-4", "sector": "FERTILISERS", "cn_code": "31021010", "origin_country": "EG", "net_mass_tonnes": "10.000", "specific_direct_emissions_tco2e_per_t": "2.400"},
        ]
        ev_50 = evaluate_cbam_package(pkg_50)
        self.assertTrue(ev_50["cbam_pass"], ev_50["blockers"])
        self.assertTrue(ev_50["payload"]["omnibus_50t_de_minimis_exempt"])
        self.assertEqual(ev_50["payload"]["de_minimis_scope_mass_tonnes"], str(OMNIBUS_DE_MINIMIS_TONNES))
        self.assertEqual(ev_50["payload"]["net_certificates_required"], "0.000")

        # 50.001t -> NOT exempt (blocks without verifier, report hash, and certs)
        pkg_over = copy.deepcopy(pkg_50)
        pkg_over["shipments"][0]["net_mass_tonnes"] = "20.001"
        ev_over = evaluate_cbam_package(pkg_over)
        self.assertFalse(ev_over["cbam_pass"])
        self.assertFalse(ev_over["payload"]["omnibus_50t_de_minimis_exempt"])
        self.assertEqual(ev_over["payload"]["de_minimis_scope_mass_tonnes"], "50.001")
        self.assertTrue(any(b.startswith("INVALID_EU_ACCREDITED_VERIFIER_ID:") for b in ev_over["blockers"]))
        self.assertIn("MISSING_VERIFICATION_REPORT_SHA256", ev_over["blockers"])
        self.assertTrue(any(b.startswith("CBAM_SURRENDER_SHORTFALL:") for b in ev_over["blockers"]))

        # Hydrogen and Electricity are NEVER de minimis exempt even at 0.001t
        self.assertEqual(DE_MINIMIS_EXCLUDED_SECTORS, frozenset({"HYDROGEN", "ELECTRICITY"}))
        for sector, cn_code in (("HYDROGEN", "28041000"), ("ELECTRICITY", "27160000")):
            pkg_excl = copy.deepcopy(pkg_50)
            pkg_excl["shipments"] = [
                {
                    "shipment_id": f"EXCL-{sector}",
                    "sector": sector,
                    "cn_code": cn_code,
                    "origin_country": "NO",
                    "net_mass_tonnes": "0.001",
                    "specific_direct_emissions_tco2e_per_t": "10.000",
                }
            ]
            ev_excl = evaluate_cbam_package(pkg_excl)
            self.assertFalse(ev_excl["cbam_pass"])
            self.assertFalse(ev_excl["payload"]["omnibus_50t_de_minimis_exempt"])

        # Mixing 49.000t IRON_STEEL + 0.100t HYDROGEN disables de minimis exemption
        pkg_mixed = copy.deepcopy(pkg_50)
        pkg_mixed["shipments"] = [
            {"shipment_id": "MIX-ST", "sector": "IRON_STEEL", "cn_code": "72083900", "origin_country": "KR", "net_mass_tonnes": "49.000", "specific_direct_emissions_tco2e_per_t": "1.500"},
            {"shipment_id": "MIX-H2", "sector": "HYDROGEN", "cn_code": "28041000", "origin_country": "MA", "net_mass_tonnes": "0.100", "specific_direct_emissions_tco2e_per_t": "9.000"},
        ]
        ev_mixed = evaluate_cbam_package(pkg_mixed)
        self.assertFalse(ev_mixed["cbam_pass"])
        self.assertFalse(ev_mixed["payload"]["omnibus_50t_de_minimis_exempt"])

    def test_eori_origin_reporting_year_and_verifier_validation(self) -> None:
        # Invalid EORI
        pkg_eori = _base_single_shipment_pkg()
        pkg_eori["authorized_declarant_eori"] = "INVALID"
        ev_eori = evaluate_cbam_package(pkg_eori)
        self.assertFalse(ev_eori["cbam_pass"])
        self.assertTrue(any(b.startswith("INVALID_AUTHORIZED_DECLARANT_EORI:") for b in ev_eori["blockers"]))

        # Invalid origin country ISO-2
        for bad_iso in ("", "K", "KOR", "12", "K1"):
            ev_iso = evaluate_cbam_package(_base_single_shipment_pkg(origin_country=bad_iso))
            self.assertFalse(ev_iso["cbam_pass"])
            self.assertTrue(any(b.startswith("INVALID_ORIGIN_COUNTRY:SH-SCHEMA-001:") for b in ev_iso["blockers"]))

        # Definitive reporting year >= 2026 & deadline computation
        pkg_2027 = _base_single_shipment_pkg()
        pkg_2027["reporting_year"] = 2027
        ev_2027 = evaluate_cbam_package(pkg_2027)
        self.assertTrue(ev_2027["cbam_pass"], ev_2027["blockers"])
        self.assertEqual(ev_2027["payload"]["statutory_surrender_deadline_utc"], "2028-09-30T23:59:59Z")

        for bad_year in (2025, 2023, "2025", "not-a-year", True, 2026.5):
            pkg_yr = _base_single_shipment_pkg()
            pkg_yr["reporting_year"] = bad_year
            ev_yr = evaluate_cbam_package(pkg_yr)
            self.assertFalse(ev_yr["cbam_pass"])
            self.assertTrue(any(b.startswith("INVALID_REPORTING_YEAR:") for b in ev_yr["blockers"]))

        # All 9 supported EU NAB verifier prefixes pass; invalid prefix fails
        for nab in ("DAKKS", "COFRAC", "ACCREDIA", "ENAC", "RVA", "BELAC", "SWEDAC", "FINAS", "NAB"):
            pkg_v = _base_single_shipment_pkg()
            pkg_v["accredited_verifier_id"] = f"{nab}-CBAM-2026-0001"
            ev_v = evaluate_cbam_package(pkg_v)
            self.assertTrue(ev_v["cbam_pass"], (nab, ev_v["blockers"]))

        pkg_bad_v = _base_single_shipment_pkg()
        pkg_bad_v["accredited_verifier_id"] = "UNACCREDITED-9999"
        pkg_bad_v["verification_report_sha256"] = "deadbeef"
        ev_bad_v = evaluate_cbam_package(pkg_bad_v)
        self.assertFalse(ev_bad_v["cbam_pass"])
        self.assertTrue(any(b.startswith("INVALID_EU_ACCREDITED_VERIFIER_ID:") for b in ev_bad_v["blockers"]))
        self.assertIn("MISSING_VERIFICATION_REPORT_SHA256", ev_bad_v["blockers"])

    def test_quarterly_50pct_holding_exact_boundaries(self) -> None:
        # Exact 50.00% passes
        pkg_ok = _base_single_shipment_pkg()
        pkg_ok["quarterly_holdings_tco2e"] = {
            "2026-Q1": {"cumulative_net_tco2e": "200.00", "certificates_held": "100.00"},
            "2026-Q2": {"cumulative_net_tco2e": "333.33", "certificates_held": "166.665"},
        }
        ev_ok = evaluate_cbam_package(pkg_ok)
        self.assertTrue(ev_ok["cbam_pass"], ev_ok["blockers"])

        # 0.01 below 50% blocks
        pkg_breach = copy.deepcopy(pkg_ok)
        pkg_breach["quarterly_holdings_tco2e"]["2026-Q1"]["certificates_held"] = "99.99"
        ev_breach = evaluate_cbam_package(pkg_breach)
        self.assertFalse(ev_breach["cbam_pass"])
        self.assertIn("QUARTERLY_50PCT_HOLDING_BREACH:2026-Q1:held=99.99<req=100.00", ev_breach["blockers"])

        # NaN, negative, or non-mapping quarterly records MUST block
        for bad_q in (
            {"cumulative_net_tco2e": "NaN", "certificates_held": "100.00"},
            {"cumulative_net_tco2e": "200.00", "certificates_held": "NaN"},
            {"cumulative_net_tco2e": "-10.00", "certificates_held": "100.00"},
            {"cumulative_net_tco2e": "200.00", "certificates_held": "-1.00"},
            "corrupted-quarter",
        ):
            pkg_bad_q = _base_single_shipment_pkg()
            pkg_bad_q["quarterly_holdings_tco2e"] = {"2026-Q3": bad_q}
            ev_bad_q = evaluate_cbam_package(pkg_bad_q)
            self.assertFalse(ev_bad_q["cbam_pass"])
            self.assertIn("INVALID_QUARTERLY_HOLDING:2026-Q3", ev_bad_q["blockers"])

    def test_emissions_bom_merkle_root_deterministic_and_order_independent(self) -> None:
        pkg_a = build_sample_cbam_package()
        pkg_b = copy.deepcopy(pkg_a)
        pkg_b["shipments"] = list(reversed(pkg_b["shipments"]))

        ev_a = evaluate_cbam_package(pkg_a)
        ev_b = evaluate_cbam_package(pkg_b)
        self.assertTrue(ev_a["cbam_pass"] and ev_b["cbam_pass"])
        self.assertEqual(
            ev_a["payload"]["emissions_bom_merkle_root"],
            ev_b["payload"]["emissions_bom_merkle_root"],
        )

        # Tiny 0.001t mass perturbation MUST change Merkle root
        pkg_c = copy.deepcopy(pkg_a)
        pkg_c["shipments"][0]["net_mass_tonnes"] = "420.001"
        ev_c = evaluate_cbam_package(pkg_c)
        self.assertNotEqual(
            ev_a["payload"]["emissions_bom_merkle_root"],
            ev_c["payload"]["emissions_bom_merkle_root"],
        )


if __name__ == "__main__":
    unittest.main()
