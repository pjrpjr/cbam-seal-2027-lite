"""Deterministic EU CBAM Article 9 third-country carbon-price deduction boundary tests.

Validates exact Decimal arithmetic and fail-closed boundary conditions:
  - Zero, partial, and exact 100% export rebate offsets
  - Rebate exceeding paid price clamping to zero (never inflating liability)
  - Negative / NaN / Infinity carbon-price & export-rebate rejection
  - Verified 64-hex SHA-256 payment proof enforcement
  - Exact shipment liability cap (0, -0.01 EUR, exact cap, +0.01 EUR)
  - Zero cross-shipment credit spillover across origins
  - EU ETS weekly reference price & surrender shortfall / Art. 26 penalty boundaries
"""

from __future__ import annotations

import copy
from decimal import Decimal, ROUND_HALF_UP
import unittest

from adapters.eu_cbam_surrender_seal import (
    ART26_PENALTY_EUR_PER_TCO2E,
    build_sample_cbam_package,
    evaluate_cbam_package,
)
from sovereign_core.attest import sha256_hex

VALID_PROOF = sha256_hex(b"verified-third-country-carbon-tax-receipt-2026")


def _single_pkg(
    *,
    mass: str = "100.000",
    see_direct: str = "1.000",
    free_alloc: str = "20.000",
    cp_paid: str = "0.00",
    cp_rebate: str = "0.00",
    cp_proof: str = "",
    ets_price: str = "78.50",
    certs_held: str = "100.000",
) -> dict:
    pkg = build_sample_cbam_package()
    pkg["eu_ets_weekly_price_eur"] = ets_price
    pkg["cbam_certificates_held"] = certs_held
    pkg["quarterly_holdings_tco2e"] = {}
    pkg["shipments"] = [
        {
            "shipment_id": "CP-SH-001",
            "sector": "IRON_STEEL",
            "cn_code": "72083900",
            "origin_country": "KR",
            "net_mass_tonnes": mass,
            "use_verified_actual_emissions": True,
            "specific_direct_emissions_tco2e_per_t": see_direct,
            "eu_ets_free_allocation_deduction_tco2e": free_alloc,
            "third_country_carbon_price_paid_eur": cp_paid,
            "third_country_export_rebate_eur": cp_rebate,
            "carbon_price_payment_proof_sha256": cp_proof,
        }
    ]
    return pkg


class TestCarbonPriceDeductionBoundaries(unittest.TestCase):
    def test_zero_carbon_price_needs_no_proof(self) -> None:
        ev = evaluate_cbam_package(_single_pkg(cp_paid="0.00", cp_rebate="0.00", cp_proof="", certs_held="80.000"))
        self.assertTrue(ev["cbam_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "0.00")
        self.assertEqual(ev["payload"]["net_certificates_required"], "80.000")
        self.assertEqual(ev["payload"]["surrender_shortfall_tco2e"], "0.000")

    def test_valid_carbon_price_exact_decimal_conversion_and_uppercase_proof(self) -> None:
        # Net before CP = 100*1 - 20 = 80.000 tCO2e; CP = 1570.00 EUR / 78.50 = exact 20.000 tCO2e
        ev = evaluate_cbam_package(
            _single_pkg(
                cp_paid="1570.00",
                cp_rebate="0.00",
                cp_proof=VALID_PROOF.upper(),
                certs_held="60.000",
            )
        )
        self.assertTrue(ev["cbam_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "1570.00")
        self.assertEqual(ev["payload"]["net_certificates_required"], "60.000")
        self.assertEqual(ev["payload"]["surrender_shortfall_tco2e"], "0.000")
        self.assertEqual(ev["payload"]["art26_penalty_exposure_eur"], "0.00")

    def test_unverified_carbon_price_proof_variants_blocked_and_credit_zeroed(self) -> None:
        bad_proofs = [
            "",
            "   ",
            VALID_PROOF[:-1],            # 63 hex chars
            VALID_PROOF + "0",           # 65 hex chars
            "g" * 64,                    # non-hex character
            "not-a-sha256-digest",
        ]
        for bad_proof in bad_proofs:
            with self.subTest(bad_proof=bad_proof):
                ev = evaluate_cbam_package(_single_pkg(cp_paid="1570.00", cp_proof=bad_proof, certs_held="80.000"))
                self.assertFalse(ev["cbam_pass"])
                self.assertIn("UNVERIFIED_THIRD_COUNTRY_CARBON_PRICE:CP-SH-001:missing_sha256_proof", ev["blockers"])
                self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "0.00")
                self.assertEqual(ev["shipments"][0]["effective_carbon_price_eur"], "0.00")
                self.assertEqual(ev["payload"]["net_certificates_required"], "80.000")

    def test_partial_export_rebate_reduces_effective_credit_deterministically(self) -> None:
        # paid=2355.00 - rebate=785.00 = effective 1570.00 EUR -> exact 20.000 tCO2e credit -> 60.000 net required
        ev = evaluate_cbam_package(
            _single_pkg(cp_paid="2355.00", cp_rebate="785.00", cp_proof=VALID_PROOF, certs_held="60.000")
        )
        self.assertTrue(ev["cbam_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "1570.00")
        self.assertEqual(ev["payload"]["net_certificates_required"], "60.000")

        # Missing proof when paid > rebate MUST still block
        ev_noproof = evaluate_cbam_package(
            _single_pkg(cp_paid="2355.00", cp_rebate="785.00", cp_proof="", certs_held="80.000")
        )
        self.assertFalse(ev_noproof["cbam_pass"])
        self.assertIn("UNVERIFIED_THIRD_COUNTRY_CARBON_PRICE:CP-SH-001:missing_sha256_proof", ev_noproof["blockers"])

    def test_exact_100pct_export_rebate_zeroes_credit_without_proof(self) -> None:
        ev = evaluate_cbam_package(
            _single_pkg(cp_paid="4200.00", cp_rebate="4200.00", cp_proof="", certs_held="80.000")
        )
        self.assertTrue(ev["cbam_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "0.00")
        self.assertEqual(ev["payload"]["net_certificates_required"], "80.000")
        self.assertEqual(ev["warnings"], [])

    def test_export_rebate_exceeding_paid_clamps_to_zero_with_warning(self) -> None:
        ev = evaluate_cbam_package(
            _single_pkg(cp_paid="1000.00", cp_rebate="1500.00", cp_proof="", certs_held="80.000")
        )
        self.assertTrue(ev["cbam_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "0.00")
        self.assertEqual(ev["payload"]["net_certificates_required"], "80.000")
        self.assertIn("EXPORT_REBATE_EXCEEDS_CARBON_PRICE:CP-SH-001", ev["warnings"])

    def test_negative_and_nonfinite_carbon_price_or_rebate_blocked(self) -> None:
        # Critical regression test: negative export rebate must NEVER fabricate positive credit
        ev_neg_rebate = evaluate_cbam_package(
            _single_pkg(cp_paid="0.00", cp_rebate="-10000.00", cp_proof=VALID_PROOF, certs_held="80.000")
        )
        self.assertFalse(ev_neg_rebate["cbam_pass"])
        self.assertIn("INVALID_THIRD_COUNTRY_CARBON_PRICE:CP-SH-001", ev_neg_rebate["blockers"])
        self.assertEqual(ev_neg_rebate["payload"]["third_country_carbon_price_credit_eur"], "0.00")

        for field in ("third_country_carbon_price_paid_eur", "third_country_export_rebate_eur"):
            for bad_val in ("-0.01", "-500.00", "NaN", "Infinity", "-Infinity", "abc", True):
                with self.subTest(field=field, bad_val=bad_val):
                    pkg = _single_pkg(cp_proof=VALID_PROOF, certs_held="80.000")
                    pkg["shipments"][0][field] = bad_val
                    ev = evaluate_cbam_package(pkg)
                    self.assertFalse(ev["cbam_pass"])
                    self.assertIn("INVALID_THIRD_COUNTRY_CARBON_PRICE:CP-SH-001", ev["blockers"])
                    self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "0.00")

    def test_exact_shipment_liability_cap_and_cent_boundaries(self) -> None:
        # Net before CP = 80.000 tCO2e; ETS price = 78.50 EUR -> exact liability = 6280.00 EUR
        ev_exact = evaluate_cbam_package(
            _single_pkg(cp_paid="6280.00", cp_proof=VALID_PROOF, certs_held="0.000")
        )
        self.assertTrue(ev_exact["cbam_pass"], ev_exact["blockers"])
        self.assertEqual(ev_exact["payload"]["third_country_carbon_price_credit_eur"], "6280.00")
        self.assertEqual(ev_exact["payload"]["net_certificates_required"], "0.000")
        self.assertEqual(ev_exact["warnings"], [])

        # 1 cent over exact liability (6280.01 EUR): capped at 6280.00 EUR with warning, zero refund
        ev_over = evaluate_cbam_package(
            _single_pkg(cp_paid="6280.01", cp_proof=VALID_PROOF, certs_held="0.000")
        )
        self.assertTrue(ev_over["cbam_pass"], ev_over["blockers"])
        self.assertEqual(ev_over["payload"]["third_country_carbon_price_credit_eur"], "6280.00")
        self.assertEqual(ev_over["payload"]["net_certificates_required"], "0.000")
        self.assertIn("CARBON_PRICE_CREDIT_CAPPED_AT_SHIPMENT_LIABILITY:CP-SH-001", ev_over["warnings"])

        # 1 cent under exact liability (6279.99 EUR): residual = 0.01/78.50 = 0.000127... <= 0.001 tolerance
        ev_1c_under = evaluate_cbam_package(
            _single_pkg(cp_paid="6279.99", cp_proof=VALID_PROOF, certs_held="0.000")
        )
        self.assertTrue(ev_1c_under["cbam_pass"], ev_1c_under["blockers"])
        self.assertEqual(ev_1c_under["payload"]["third_country_carbon_price_credit_eur"], "6279.99")

        # 10 cents under exact liability (6279.90 EUR): residual = 0.10/78.50 = 0.0012738... > 0.001 -> BLOCKS
        ev_10c_under = evaluate_cbam_package(
            _single_pkg(cp_paid="6279.90", cp_proof=VALID_PROOF, certs_held="0.000")
        )
        self.assertFalse(ev_10c_under["cbam_pass"])
        self.assertTrue(any(b.startswith("CBAM_SURRENDER_SHORTFALL:") for b in ev_10c_under["blockers"]))
        self.assertEqual(ev_10c_under["payload"]["surrender_shortfall_tco2e"], "0.001")

    def test_no_cross_shipment_carbon_price_credit_spillover(self) -> None:
        # Shipment A (100 tCO2e net, EUR 7,850 max obligation) pays EUR 50,000 carbon tax in KR.
        # Shipment B (100 tCO2e net) pays EUR 0 in TR.
        # Excess EUR 42,150 from Shipment A MUST NOT reduce Shipment B's 100.000 tCO2e obligation.
        pkg = build_sample_cbam_package()
        pkg["eu_ets_weekly_price_eur"] = "78.50"
        pkg["quarterly_holdings_tco2e"] = {}
        pkg["cbam_certificates_held"] = "100.000"
        pkg["shipments"] = [
            {
                "shipment_id": "SPILL-A",
                "sector": "IRON_STEEL",
                "cn_code": "72083900",
                "origin_country": "KR",
                "net_mass_tonnes": "100.000",
                "specific_direct_emissions_tco2e_per_t": "1.000",
                "eu_ets_free_allocation_deduction_tco2e": "0.000",
                "third_country_carbon_price_paid_eur": "50000.00",
                "third_country_export_rebate_eur": "0.00",
                "carbon_price_payment_proof_sha256": VALID_PROOF,
            },
            {
                "shipment_id": "SPILL-B",
                "sector": "IRON_STEEL",
                "cn_code": "73041910",
                "origin_country": "TR",
                "net_mass_tonnes": "100.000",
                "specific_direct_emissions_tco2e_per_t": "1.000",
                "eu_ets_free_allocation_deduction_tco2e": "0.000",
                "third_country_carbon_price_paid_eur": "0.00",
            },
        ]
        ev = evaluate_cbam_package(pkg)
        self.assertTrue(ev["cbam_pass"], ev["blockers"])
        self.assertEqual(ev["shipments"][0]["effective_carbon_price_eur"], "7850.00")
        self.assertEqual(ev["shipments"][1]["effective_carbon_price_eur"], "0.00")
        self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "7850.00")
        self.assertEqual(ev["payload"]["net_certificates_required"], "100.000")
        self.assertIn("CARBON_PRICE_CREDIT_CAPPED_AT_SHIPMENT_LIABILITY:SPILL-A", ev["warnings"])

        # Holding 0 certs MUST fail with full 100.000 tCO2e shortfall and EUR 10,000.00 Art. 26 penalty
        pkg_zero = copy.deepcopy(pkg)
        pkg_zero["cbam_certificates_held"] = "0.000"
        ev_zero = evaluate_cbam_package(pkg_zero)
        self.assertFalse(ev_zero["cbam_pass"])
        self.assertEqual(ev_zero["payload"]["surrender_shortfall_tco2e"], "100.000")
        self.assertEqual(ev_zero["payload"]["art26_penalty_exposure_eur"], "10000.00")

        # Also check 100% free-allocated Shipment A paying carbon tax cannot spill over to Shipment B
        pkg_free = copy.deepcopy(pkg)
        pkg_free["shipments"][0]["eu_ets_free_allocation_deduction_tco2e"] = "100.000"
        pkg_free["shipments"][0]["third_country_carbon_price_paid_eur"] = "500.00"
        ev_free = evaluate_cbam_package(pkg_free)
        self.assertTrue(ev_free["cbam_pass"], ev_free["blockers"])
        self.assertEqual(ev_free["shipments"][0]["effective_carbon_price_eur"], "0.00")
        self.assertEqual(ev_free["payload"]["net_certificates_required"], "100.000")
        self.assertIn("CARBON_PRICE_CREDIT_CAPPED_AT_SHIPMENT_LIABILITY:SPILL-A", ev_free["warnings"])

    def test_eu_ets_price_and_shortfall_art26_penalty_boundaries(self) -> None:
        # Zero, negative, NaN, Infinity, malformed EU ETS reference prices MUST block safely
        for bad_ets in ("0", "0.00", "-78.50", "NaN", "Infinity", "abc", True):
            with self.subTest(bad_ets=bad_ets):
                ev = evaluate_cbam_package(
                    _single_pkg(ets_price=bad_ets, cp_paid="1570.00", cp_proof=VALID_PROOF, certs_held="80.000")
                )
                self.assertFalse(ev["cbam_pass"])
                self.assertTrue(any(b.startswith("INVALID_EU_ETS_PRICE:") for b in ev["blockers"]))
                self.assertEqual(ev["payload"]["third_country_carbon_price_credit_eur"], "0.00")

        # Negative / NaN cbam_certificates_held MUST block
        for bad_held in ("-0.001", "-100", "NaN", "Infinity", "abc", True):
            with self.subTest(bad_held=bad_held):
                ev = evaluate_cbam_package(_single_pkg(certs_held=bad_held))
                self.assertFalse(ev["cbam_pass"])
                self.assertTrue(any(b.startswith("INVALID_CBAM_CERTIFICATES_HELD:") for b in ev["blockers"]))

        # Exact shortfall tolerance boundary (net = 80.000):
        # held = 79.999 -> shortfall = 0.001 <= 0.001 -> PASS
        ev_tol = evaluate_cbam_package(_single_pkg(certs_held="79.999"))
        self.assertTrue(ev_tol["cbam_pass"], ev_tol["blockers"])
        self.assertEqual(ev_tol["payload"]["surrender_shortfall_tco2e"], "0.001")

        # held = 79.9989 -> shortfall = 0.0011 > 0.001 -> BLOCK + exact Art. 26 penalty
        ev_over_tol = evaluate_cbam_package(_single_pkg(certs_held="79.9989"))
        self.assertFalse(ev_over_tol["cbam_pass"])
        expected_pen = (Decimal("0.0011") * ART26_PENALTY_EUR_PER_TCO2E).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        self.assertEqual(ev_over_tol["payload"]["art26_penalty_exposure_eur"], str(expected_pen))
        self.assertIn(f"CBAM_SURRENDER_SHORTFALL:0.001_tCO2e|ART26_PENALTY_EUR_{expected_pen}", ev_over_tol["blockers"])

        # Exact Art. 26 penalty on larger shortfall: 80.000 - 30.255 = 49.745 * 100.00 = EUR 4974.50
        ev_large = evaluate_cbam_package(_single_pkg(certs_held="30.255"))
        self.assertFalse(ev_large["cbam_pass"])
        self.assertEqual(ev_large["payload"]["surrender_shortfall_tco2e"], "49.745")
        self.assertEqual(ev_large["payload"]["art26_penalty_exposure_eur"], "4974.50")


if __name__ == "__main__":
    unittest.main()
