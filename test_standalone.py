import tempfile, unittest
from pathlib import Path
from adapters.eu_cbam_surrender_seal import build_sample_cbam_package, seal_cbam_attestation, verify_cbam_bundle

class TestCBAMStandalone(unittest.TestCase):
    def test_pass_and_shortfall_block(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ok_res = seal_cbam_attestation(build_sample_cbam_package(), operator_key_dir=tp/"op", verifier_key_dir=tp/"v", deterministic_tsq=True)
            self.assertTrue(ok_res["cbam_pass"])
            v_ok, reason = verify_cbam_bundle(ok_res["certificate"])
            self.assertTrue(v_ok, reason)
            fail_res = seal_cbam_attestation(build_sample_cbam_package(fail_mode="surrender_shortfall"), operator_key_dir=tp/"op", verifier_key_dir=tp/"v", deterministic_tsq=True)
            self.assertFalse(fail_res["cbam_pass"])
            self.assertIsNone(fail_res["certificate"])

if __name__ == "__main__":
    unittest.main()
