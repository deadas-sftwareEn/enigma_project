import unittest

from enigma import make_machine
from bombe import (
    CribMenu,
    BombeSimulator,
    CandidateChecker,
    _core_tables,
)


class TestBombeExtra(unittest.TestCase):
    def test_invalid_crib_raises(self):
        with self.assertRaises(ValueError):
            BombeSimulator("ABCDEFGH", "")

        with self.assertRaises(ValueError):
            BombeSimulator("ABCDEFGH", "123!!!")

        with self.assertRaises(ValueError):
            CribMenu("QAXD", "AB", 1)

        with self.assertRaises(ValueError):
            CribMenu("QAXD", "AB", 99)

    def test_contradiction_raises(self):
        plain = "WETTERVORHERSAGE"
        cipher = make_machine(
            order=("I", "II", "III"),
            positions="AAA",
        ).process_text(plain)

        sim = BombeSimulator(cipher, plain)
        menu = sim.menu(0)
        test_let = menu.suggested_test_letter()

        wrong_partners = [ch for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if ch != test_let]
        raised_any = False
        for guess in wrong_partners:
            try:
                sim.propagate(menu, ("I", "II", "III"), "AAA", test_let, guess)
            except ValueError:
                raised_any = True
                break

        self.assertTrue(raised_any)

    def test_nonunique_short_crib_candidates(self):
        plain = "HELLOWORLD"
        cipher = make_machine(
            order=("I", "II", "III"),
            positions="ABC",
        ).process_text(plain)

        sim = BombeSimulator(cipher, "E")
        matches = sim.search_no_plugboard(
            orders=[("I", "II", "III")],
            positions=["AAA", "ABC", "DEF", "GHI"],
        )
        self.assertIn((("I", "II", "III"), "ABC", 1), matches)
        self.assertGreaterEqual(len(matches), 1)

    def test_core_table_involution_and_checker(self):
        tables = _core_tables(("I", "II", "III"), "AAA", 4)
        self.assertEqual(len(tables), 5)
        for t in tables:
            self.assertEqual(len(t), 26)
            for x in range(26):
                self.assertEqual(t[t[x]], x)

        plain = "WETTERVORHERSAGE"
        cipher = make_machine(
            order=("I", "II", "III"),
            positions="AAA",
        ).process_text(plain)

        checker = CandidateChecker(cipher, plain, 0)
        res = checker.check(("I", "II", "III"), "AAA", pairs=[])
        self.assertTrue(res["matches_crib"])
        self.assertEqual(res["plaintext"], plain)

        bad_res = checker.check(("I", "II", "III"), "AAB", pairs=[])
        self.assertFalse(bad_res["matches_crib"])


if __name__ == "__main__":
    unittest.main()