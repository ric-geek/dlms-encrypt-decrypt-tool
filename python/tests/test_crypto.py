import unittest
from dlms_crypto_tool.crypto import auth_apdu, decrypt_apdu, decrypt_glo_apdu, encrypt_apdu, encrypt_glo_apdu, verify_auth_apdu
from cryptography.exceptions import InvalidTag


class GreenBookVectors(unittest.TestCase):

    EK = "000102030405060708090A0B0C0D0E0F"
    AK = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"

    def test_table_40_authenticated_encryption(self):

        system_title = "4D4D4D0000BC614E"
        counter = "01234567"
        apdu = "C0010000080000010000FF0200"
        expected = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"

        encrypted = encrypt_apdu(system_title, counter, self.EK, self.AK, apdu)

        self.assertEqual(encrypted.upper(), expected)

        self.assertEqual(decrypt_apdu(system_title, counter, self.EK, self.AK, encrypted).upper(), apdu)

    def test_table_43_hls_gmac_client(self):

        tag = auth_apdu("4D4D4D0000000001", "00000001", self.EK, self.AK, "503677524A323146")

        self.assertEqual(tag.upper(), "1A52FE7DD3E72748973C1E28")

    def test_table_43_hls_gmac_server(self):

        tag = auth_apdu("4D4D4D0000BC614E", "01234567", self.EK, self.AK, "4B35366956616759")

        self.assertEqual(tag.upper(), "FE1466AFB3DBCD4F9389E2B7")

    def test_table_43_hls_gmac_verification(self):

        self.assertTrue(verify_auth_apdu("4D4D4D0000000001", "00000001", self.EK, self.AK, "503677524A323146", "1A52FE7DD3E72748973C1E28"))

        self.assertTrue(verify_auth_apdu("4D4D4D0000BC614E", "01234567", self.EK, self.AK, "4B35366956616759", "FE1466AFB3DBCD4F9389E2B7"))

        self.assertFalse(verify_auth_apdu("4D4D4D0000000001", "00000001", self.EK, self.AK, "503677524A323146", "1A52FE7DD3E72748973C1E20"))

        self.assertFalse(verify_auth_apdu("4D4D4D0000000001", "00000001", self.EK, self.AK, "503677524A323147", "1A52FE7DD3E72748973C1E28"))

        with self.assertRaises(ValueError):

            verify_auth_apdu("4D4D4D0000000001", "00000001", self.EK, self.AK, "503677524A323146", "ABCD")

    def test_table_40_rejects_modified_tag(self):

        system_title = "4D4D4D0000BC614E"
        counter = "01234567"
        apdu = "C0010000080000010000FF0200"

        encrypted = encrypt_apdu(system_title, counter, self.EK, self.AK, apdu)

        # Change the last tag digit while leaving the ciphertext unchanged.
        replacement = "0" if encrypted[-1] != "0" else "1"

        tampered = encrypted[:-1] + replacement

        with self.assertRaises(InvalidTag):

            decrypt_apdu(system_title, counter, self.EK, self.AK, tampered)

    def test_table_40_complete_glo_get_request(self):

        title = "4D4D4D0000BC614E"
        counter = "01234567"
        apdu = "C0010000080000010000FF0200"
        complete = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"

        self.assertEqual(encrypt_glo_apdu(title, counter, self.EK, self.AK, apdu).upper(), complete)
        self.assertEqual(decrypt_glo_apdu(title, self.EK, self.AK, complete), (counter, apdu.lower()))

    def test_glo_rejects_invalid_envelope_and_tag(self):

        title = "4D4D4D0000BC614E"
        complete = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"
        malformed = [
            "C81D" + complete[4:],  # Incorrect body length.
            "C880" + complete[4:],  # Indefinite length is not A-XDR.
            "C8811E" + complete[4:],  # Noncanonical long-form length.
            "C81E20" + complete[6:],  # Unsupported security control.
            "C91E" + complete[4:],  # Outer tag disagrees with authenticated plaintext.
            complete[:-2],  # Truncated tag.
            complete + "00",  # Trailing bytes.
        ]
        for value in malformed:
            with self.subTest(value=value), self.assertRaises(ValueError):
                decrypt_glo_apdu(title, self.EK, self.AK, value)

        with self.assertRaises(InvalidTag):
            decrypt_glo_apdu(title, self.EK, self.AK, complete[:-2] + "00")
        with self.assertRaises(InvalidTag):
            decrypt_glo_apdu(title, self.EK, self.AK, complete[:12] + "66" + complete[14:])
        with self.assertRaises(ValueError):
            encrypt_glo_apdu(title, "01234567", self.EK, self.AK, "D001")

    def test_glo_long_form_axdr_length(self):

        title = "4D4D4D0000BC614E"
        apdu = "C0" + "00" * 127
        complete = encrypt_glo_apdu(title, "01234567", self.EK, self.AK, apdu)
        self.assertTrue(complete.startswith("c881913001234567"))
        self.assertEqual(decrypt_glo_apdu(title, self.EK, self.AK, complete), ("01234567", apdu.lower()))

        larger_apdu = "C4" + "00" * 239
        larger = encrypt_glo_apdu(title, "01234568", self.EK, self.AK, larger_apdu)
        self.assertTrue(larger.startswith("cc8201013001234568"))
        self.assertEqual(decrypt_glo_apdu(title, self.EK, self.AK, larger), ("01234568", larger_apdu.lower()))


if __name__ == "__main__":

    unittest.main()
