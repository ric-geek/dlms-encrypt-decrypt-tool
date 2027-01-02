"""Binary file input and output for APDU commands."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from dlms_crypto_tool.cli import main


class BinaryCliTests(unittest.TestCase):
    TITLE = "4D4D4D0000BC614E"
    COUNTER = "01234567"
    EK = "000102030405060708090A0B0C0D0E0F"
    AK = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"
    APDU = "C0010000080000010000FF0200"
    ENCRYPTED = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"
    GLO_ENCRYPTED = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"
    GLO_AUTHENTICATED = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516"

    def test_binary_apdu_round_trips(self):
        cases = (
            ("encrypt", self.APDU, self.ENCRYPTED, False),
            ("decrypt", self.ENCRYPTED, self.APDU, False),
            ("encrypt-glo", self.APDU, self.GLO_ENCRYPTED, False),
            ("decrypt-glo", self.GLO_ENCRYPTED, self.APDU, True),
            ("authenticate-glo", self.APDU, self.GLO_AUTHENTICATED, False),
            ("verify-glo", self.GLO_AUTHENTICATED, self.APDU, True),
        )
        with tempfile.TemporaryDirectory() as directory:
            infile = Path(directory) / "input.bin"
            outfile = Path(directory) / "output.bin"
            for command, incoming, expected, check_counter in cases:
                with self.subTest(command=command):
                    infile.write_bytes(bytes.fromhex(incoming))
                    arguments = [command, self.TITLE]
                    if command in ("encrypt", "decrypt", "encrypt-glo", "authenticate-glo"):
                        arguments.append(self.COUNTER)
                    arguments.extend((self.EK, self.AK, "--infile-bin", str(infile), "--outfile-bin", str(outfile)))
                    if check_counter:
                        arguments.extend(("--last-counter", "01234566"))
                    self.assertEqual(main(arguments), 0)
                    self.assertEqual(outfile.read_bytes(), bytes.fromhex(expected))

    def test_conflicting_file_options_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "apdu.bin"
            path.write_bytes(bytes.fromhex(self.APDU))
            base = ["encrypt", self.TITLE, self.COUNTER, self.EK, self.AK]
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(base + [self.APDU, "--infile-bin", str(path)]), 1)
                self.assertEqual(main(base + ["--infile", str(path), "--infile-bin", str(path)]), 1)
                self.assertEqual(main(base + [self.APDU, "--outfile", str(path), "--outfile-bin", str(path)]), 1)


if __name__ == "__main__":
    unittest.main()
