"""Adapter #12 (Gen-7): EU CBAM Definitive Regime 2027 Surrender & Embedded Emissions Sealer.

Statute: Regulation (EU) 2023/956 as amended by Omnibus Simplification Regulation (EU) 2025/2083.
Cliff  : September 30, 2027 first annual definitive CBAM declaration & certificate surrender
         (EUR 100/tCO2e indexed statutory Art. 26 penalty that does NOT extinguish surrender duty).
"""

from .cbam_seal import (
    ADAPTER_NAME,
    ART26_PENALTY_EUR_PER_TCO2E,
    CBAM_SECTORS,
    COUNTERPARTY_ROLE,
    DE_MINIMIS_EXCLUDED_SECTORS,
    OMNIBUS_DE_MINIMIS_TONNES,
    OMNIBUS_QUARTERLY_HOLDING_PCT,
    PRIMARY_ROLE,
    SCHEMA_VERSION,
    build_sample_cbam_package,
    evaluate_cbam_package,
    seal_cbam_attestation,
    validate_cn_code,
    verify_cbam_bundle,
    verify_cbam_bundle_bytes,
)

__all__ = [
    "ADAPTER_NAME",
    "ART26_PENALTY_EUR_PER_TCO2E",
    "CBAM_SECTORS",
    "COUNTERPARTY_ROLE",
    "DE_MINIMIS_EXCLUDED_SECTORS",
    "OMNIBUS_DE_MINIMIS_TONNES",
    "OMNIBUS_QUARTERLY_HOLDING_PCT",
    "PRIMARY_ROLE",
    "SCHEMA_VERSION",
    "build_sample_cbam_package",
    "evaluate_cbam_package",
    "seal_cbam_attestation",
    "validate_cn_code",
    "verify_cbam_bundle",
    "verify_cbam_bundle_bytes",
]
