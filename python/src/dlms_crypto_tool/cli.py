"""Command-line interface for DLMS Crypto Tool."""

import argparse
import secrets
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from dlms_crypto_tool.crypto import auth_apdu, authenticate_glo_apdu, decrypt_apdu, decrypt_glo_apdu, encrypt_apdu, encrypt_glo_apdu, verify_auth_apdu, verify_glo_apdu

def _add_crypto_arguments(command: argparse.ArgumentParser) -> None:

    command.add_argument("system_title")
    command.add_argument("frame_counter")
    command.add_argument("encryption_key")
    command.add_argument("authentication_key")

def _read_input(value: str | None, infile: Path | None) -> str:

    if infile is not None:

        if value is not None:

            raise ValueError("provide either an APDU or --infile, not both")

        return infile.read_text(encoding="utf-8").strip()

    if value is None:

        raise ValueError("provide an APDU or --infile")

    return value

def main(argv: list[str] | None = None) -> int:

    parser = argparse.ArgumentParser(prog="dlmscli")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("key", help="Generate a random AES-128 key")

    for name in ("encrypt", "decrypt", "encrypt-glo", "authenticate-glo"):

        command = commands.add_parser(name)

        _add_crypto_arguments(command)
        command.add_argument("apdu", nargs="?")
        command.add_argument("--infile", type=Path)
        command.add_argument("--outfile", type=Path)

    for name in ("decrypt-glo", "verify-glo"):
        command = commands.add_parser(name)
        command.add_argument("system_title")
        command.add_argument("encryption_key")
        command.add_argument("authentication_key")
        command.add_argument("apdu", nargs="?")
        command.add_argument("--infile", type=Path)
        command.add_argument("--outfile", type=Path)
        command.add_argument("--last-counter")

    auth = commands.add_parser("auth", help="Compute an HLS-GMAC tag")

    _add_crypto_arguments(auth)

    auth.add_argument("challenge")
    auth.add_argument("--outfile", type=Path)

    verify_auth = commands.add_parser("verify-auth", help="Verify an HLS-GMAC tag")

    _add_crypto_arguments(verify_auth)

    verify_auth.add_argument("challenge")

    verify_auth.add_argument("tag")

    args = parser.parse_args(argv)

    try:

        if args.command == "key":

            result = secrets.token_hex(16)

        elif args.command in ("encrypt", "encrypt-glo", "authenticate-glo"):

            apdu = _read_input(args.apdu, args.infile)

            operation = {"encrypt": encrypt_apdu, "encrypt-glo": encrypt_glo_apdu,
                         "authenticate-glo": authenticate_glo_apdu}[args.command]
            result = operation(args.system_title, args.frame_counter, args.encryption_key, args.authentication_key, apdu)

        elif args.command == "decrypt":

            encrypted = _read_input(args.apdu, args.infile)

            result = decrypt_apdu(args.system_title, args.frame_counter, args.encryption_key, args.authentication_key, encrypted)

        elif args.command in ("decrypt-glo", "verify-glo"):

            encrypted = _read_input(args.apdu, args.infile)

            operation = decrypt_glo_apdu if args.command == "decrypt-glo" else verify_glo_apdu
            _, result = operation(args.system_title, args.encryption_key, args.authentication_key, encrypted, args.last_counter)

        elif args.command == "verify-auth":

            valid = verify_auth_apdu(args.system_title, args.frame_counter, args.encryption_key, args.authentication_key, args.challenge, args.tag)

            print("valid" if valid else "invalid")

            return 0 if valid else 1

        else:

            result = auth_apdu(args.system_title, args.frame_counter, args.encryption_key, args.authentication_key, args.challenge)

        if getattr(args, "outfile", None):

            args.outfile.write_text(result + "\n", encoding="utf-8")

        else:

            print(result)

        return 0

    except InvalidTag:

        print("Error: invalid authentication tag", file=sys.stderr)

        return 1

    except(TypeError, ValueError, OSError) as e:

        print(f"Error: {e}", file=sys.stderr)

        return 1


if __name__ == "__main__":

    raise SystemExit(main())
