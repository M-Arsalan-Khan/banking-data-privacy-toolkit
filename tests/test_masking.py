"""Run with:  python -m unittest discover -s tests -v"""

import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mask_sensitive_data import mask_csv_file, mask_text  # noqa: E402


class TestMasking(unittest.TestCase):

    def test_cnic_dashed_is_masked_but_last_digits_kept(self):
        masked, counts = mask_text("CNIC 35202-1234567-1")
        self.assertNotIn("35202-1234567-1", masked)
        self.assertNotIn("35202", masked)
        self.assertEqual(counts["cnic_dashed"], 1)

    def test_email_local_part_hidden_domain_kept(self):
        masked, _ = mask_text("mail ahmed.khan@example.com please")
        self.assertIn("a***@example.com", masked)
        self.assertNotIn("ahmed.khan", masked)

    def test_pk_phone_is_masked(self):
        masked, counts = mask_text("call 0300-1234567 now")
        self.assertNotIn("0300-1234567", masked)
        self.assertEqual(counts["phone_pk"], 1)

    def test_iban_is_masked(self):
        masked, counts = mask_text("IBAN PK36SCBL0000001123456702")
        self.assertNotIn("PK36SCBL0000001123456702", masked)
        self.assertEqual(counts["iban_pk"], 1)

    def test_hash_mode_is_consistent_and_hides_original(self):
        masked1, _ = mask_text("35202-1234567-1", mode="hash", salt="test-salt")
        masked2, _ = mask_text("35202-1234567-1", mode="hash", salt="test-salt")
        other, _ = mask_text("35202-9999999-9", mode="hash", salt="test-salt")
        self.assertEqual(masked1, masked2)      # same input -> same hash (can join)
        self.assertNotEqual(masked1, other)     # different input -> different hash
        self.assertNotIn("35202", masked1)      # original never visible

    def test_csv_file_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "in.csv"
            dst = Path(tmp) / "out.csv"
            with open(src, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["cnic", "email"])
                w.writerow(["35202-1234567-1", "customer.one@example.com"])
            counts = mask_csv_file(src, dst, "mask", 4, "demo-salt-change-me")
            text = dst.read_text(encoding="utf-8")
            self.assertNotIn("35202-1234567-1", text)
            self.assertNotIn("customer.one", text)
            self.assertEqual(counts["cnic_dashed"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
