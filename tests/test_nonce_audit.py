import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import nonce_audit as na


class TestAddressDecoding(unittest.TestCase):
    def test_genesis_p2pkh(self):
        script, kind = na.address_to_scriptpubkey("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.assertEqual(kind, "p2pkh")
        self.assertTrue(script.startswith("76a91462e907b15c"))

    def test_bech32_p2wpkh(self):
        script, kind = na.address_to_scriptpubkey(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        self.assertEqual(kind, "p2wpkh")
        self.assertTrue(script.startswith("0014751e76e819"))


class TestDupR(unittest.TestCase):
    def test_demo_data_is_critical(self):
        sigs = na.load_sigs(str(pathlib.Path(__file__).parent.parent / "demo_biased.json"))
        dup = na.check_dup_r(sigs)
        self.assertEqual(len(dup), 1)

    def test_clean_sigs_no_hit(self):
        sigs = [{"txid": "a", "r": "0x01", "s": "0x02", "z": "0x03"},
                {"txid": "b", "r": "0x04", "s": "0x05", "z": "0x06"}]
        self.assertEqual(na.check_dup_r(sigs), [])


class TestSelftest(unittest.TestCase):
    def test_builtin_selftest_passes(self):
        self.assertEqual(na.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
