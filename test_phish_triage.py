import os
import unittest
import phish_triage as pt

HERE = os.path.dirname(os.path.abspath(__file__))


def run(name, blocklist=None):
    with open(os.path.join(HERE, "samples", name), "rb") as fh:
        return pt.analyze(fh.read(), blocklist)


class TriageTests(unittest.TestCase):
    def test_phish_scores_high(self):
        r = run("invoice_phish.eml")
        self.assertEqual(r["verdict"], "likely phishing")
        reasons = " ".join(f["reason"] for f in r["findings"])
        self.assertIn("Link text shows", reasons)
        self.assertIn("Double extension", reasons)
        self.assertIn("bit.ly", " ".join(r["urls"]))

    def test_attachment_hashed_not_opened(self):
        r = run("invoice_phish.eml")
        self.assertEqual(len(r["attachments"][0]["sha256"]), 64)

    def test_benign_is_low_risk(self):
        r = run("benign_newsletter.eml")
        self.assertEqual(r["verdict"], "low risk")
        self.assertEqual(r["score"], 0)

    def test_blocklist_adds_points(self):
        base = run("invoice_phish.eml")["score"]
        r = run("invoice_phish.eml", {"198.51.100.7"})
        self.assertTrue(any("blocklist" in f["reason"] for f in r["findings"]))
        self.assertGreaterEqual(min(100, base + 40), r["score"])


if __name__ == "__main__":
    unittest.main()
