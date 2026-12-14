import unittest

from enigma import (
    ALPHABET,
    REFLECTOR_B,
    ROTOR_SPECS,
    EnigmaMachine,
    Plugboard,
    Reflector,
    Rotor,
    make_machine,
)


class TestEnigmaStudent(unittest.TestCase):
    def test_01_public_reference_vectors(self):
        m1 = make_machine(positions="AAA", pairs=(), order=("I", "II", "III"))
        self.assertEqual(m1.process_text("AAAAA"), "BDZGO")

        m2 = make_machine(positions="AAA", pairs=(), order=("I", "II", "III"))
        self.assertEqual(m2.process_text("HELLOWORLD"), "ILBDAAMTAZ")
        self.assertEqual(m2.positions, "AAK")

    def test_02_invalid_plugboard_pairs(self):
        for bad_pairs in [
            ("AA",),
            ("AB", "AC"),
            ("ABC",),
            ("12",),
            ("AB", "CD", "EF", "GH", "IJ", "KL", "MN", "OP", "QR", "ST", "UV"),
        ]:
            with self.subTest(bad_pairs=bad_pairs):
                with self.assertRaises(ValueError):
                    Plugboard(bad_pairs)

    def test_03_rotor_position_validation_and_atomic_reset(self):
        rotor = Rotor("I", *ROTOR_SPECS["I"], position="a")
        self.assertEqual(rotor.position, "A")

        rotor.position = "m"
        self.assertEqual(rotor.position, "M")

        for bad_pos in ("", "AB", "1", "?", None):
            with self.subTest(bad_pos=bad_pos):
                with self.assertRaises(ValueError):
                    rotor.position = bad_pos

        machine = make_machine(positions="ADU")
        with self.assertRaises(ValueError):
            machine.set_positions("A?U")
        self.assertEqual(machine.positions, "ADU")

    def test_04_forward_backward_inversion_and_reflector(self):
        for name, (wiring, notch) in ROTOR_SPECS.items():
            for pos in ("A", "E", "Q", "V", "Z"):
                with self.subTest(rotor=name, pos=pos):
                    rotor = Rotor(name, wiring, notch, position=pos)
                    for x in range(26):
                        self.assertEqual(rotor.backward(rotor.forward(x)), x)

        reflector = Reflector(REFLECTOR_B)
        for x in range(26):
            reflected = reflector.reflect(x)
            self.assertNotEqual(reflected, x)
            self.assertEqual(reflector.reflect(reflected), x)

        with self.assertRaises(ValueError):
            Reflector(ALPHABET)

    def test_05_double_stepping_sequence(self):
        machine = make_machine(positions="ADU", pairs=(), order=("I", "II", "III"))

        machine.encipher_letter("A")
        self.assertEqual(machine.positions, "ADV")

        machine.encipher_letter("A")
        self.assertEqual(machine.positions, "AEW")

        machine.encipher_letter("A")
        self.assertEqual(machine.positions, "BFX")

    def test_06_nonletters_ignored_without_stepping(self):
        clean_machine = make_machine(positions="AAA", pairs=("AB", "CD"))
        noisy_machine = make_machine(positions="AAA", pairs=("AB", "CD"))

        self.assertEqual(
            clean_machine.process_text("ATTACKATDAWN"),
            noisy_machine.process_text("Attack, at dawn! 123"),
        )
        self.assertEqual(clean_machine.positions, noisy_machine.positions)

    def test_07_encryption_decryption_round_trip(self):
        settings = dict(
            positions="MCK",
            pairs=("AB", "CD", "EF"),
            order=("I", "II", "III"),
        )
        plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
        ciphertext = make_machine(**settings).process_text(plaintext)
        decrypted = make_machine(**settings).process_text(ciphertext)

        self.assertEqual(decrypted, "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG")


if __name__ == "__main__":
    unittest.main()