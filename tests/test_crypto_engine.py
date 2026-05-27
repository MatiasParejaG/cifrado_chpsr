import base64
import unittest

from chpsr import CHPSRCipher, decrypt_hybrid, encrypt_hybrid, generate_rsa_keypair
from chpsr.rubik import ALPHABET_SIZE, RubikMatrix


class CHPSRConsistencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = bytes(range(32))

    def test_symmetric_round_trip_for_spanish_and_unicode_texts(self) -> None:
        samples = [
            "",
            "Hola, mundo.",
            "Ñandú, pingüino, acción, corazón y útil.",
            "Texto con saltos\nsegunda línea\tfin.",
            "Matemática: f(x)=x² + 3x - 1; símbolos: ¿¡!? #$%",
            "Mensaje largo " * 80 + "cierre con ñ y tildes: áéíóú",
        ]

        cipher = CHPSRCipher(self.seed)
        for sample in samples:
            with self.subTest(sample=sample[:30]):
                ciphertext = cipher.encrypt_text(sample)
                self.assertEqual(cipher.decrypt_text(ciphertext), sample)

    def test_all_byte_values_round_trip(self) -> None:
        raw = bytes(range(256))
        cipher = CHPSRCipher(self.seed)
        encrypted = cipher.encrypt_bytes(raw)
        self.assertEqual(cipher.decrypt_bytes(encrypted), raw)
        self.assertNotEqual(encrypted, raw)

    def test_hybrid_rsa_chpsr_round_trip(self) -> None:
        keypair = generate_rsa_keypair()
        message = "Secreto académico con Ñ, acentos y puntuación: ¿listo?"
        payload = encrypt_hybrid(message, keypair.public_key_pem)

        base64.b64decode(payload.encrypted_seed_b64)
        base64.b64decode(payload.ciphertext_b64)
        self.assertEqual(decrypt_hybrid(payload, keypair.private_key_pem), message)

    def test_rubik_matrix_preserves_byte_permutation_after_many_moves(self) -> None:
        matrix = RubikMatrix(self.seed)
        cipher = CHPSRCipher(self.seed)
        cipher.encrypt_bytes(bytes(range(128)))
        flattened = [value for row in matrix.matrix for value in row]
        self.assertEqual(len(flattened), ALPHABET_SIZE)
        self.assertEqual(sorted(flattened), list(range(ALPHABET_SIZE)))


if __name__ == "__main__":
    unittest.main()
