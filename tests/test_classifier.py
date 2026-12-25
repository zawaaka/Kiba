import unittest

from backend.classifier import classify


def vt(*names, hits=30):
    return {"found": True, "hits": hits, "total": 70, "names": list(names)}


class ClassifyTest(unittest.TestCase):
    def test_crack_only(self):
        self.assertEqual(classify("none", vt("HackTool.Crack")), "crack")

    def test_named_trojan_is_not_crack(self):
        self.assertEqual(classify("none", vt("Trojan.Win32.Agent", "HackTool.Crack")), "threat")
        self.assertEqual(classify("none", vt("Troj/Agent-ABC", "Riskware")), "threat")

    def test_generic_trojan_with_crack(self):
        self.assertEqual(classify("none", vt("Trojan.Generic", "HackTool.Crack")), "suspicious")

    def test_neshta(self):
        self.assertEqual(classify("none", vt("Win32.Neshta.A", "Riskware")), "threat")


if __name__ == "__main__":
    unittest.main()
