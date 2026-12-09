"""DLMS/COSEM cryptographic primitives for security suite 0."""

from string import hexdigits
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TAG_LENGTH = 12


def _decode_hex(value: str, name: str, length: int | None = None) -> bytes:

    if not isinstance(value, str):

        raise TypeError(f"{name} must be a hexadecimal string")

    if len(value) % 2 or any(character not in hexdigits for character in value):

        raise ValueError(f"{name} must contain an even number of hexadecimal digits")

    result = bytes.fromhex(value)

    if length is not None and len(result) != length:

        raise ValueError(f"{name} must contain exactly {length} bytes")

    return result


def _parameters(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str) -> tuple[bytes, bytes, bytes]:

    title = _decode_hex(system_title, name="title", length=8)
    counter = _decode_hex(frame_counter, name="frame_counter", length=4)
    key = _decode_hex(encryption_key, name="encryption_key", length=16)
    auth_key = _decode_hex(authentication_key, name="authentication_key", length=16)

    return title + counter, key, auth_key


def encrypt_apdu(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str, plaintext: str) -> str:

    """Return the ciphertext followed by a 12-byte authentication tag."""
    iv, key, auth_key = _parameters(system_title, frame_counter, encryption_key, authentication_key)

    apdu = _decode_hex(plaintext, "plaintext")

    encryptor = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    encryptor.authenticate_additional_data(b'\x30' + auth_key)
    ciphertext = encryptor.update(apdu) + encryptor.finalize()

    return (ciphertext + encryptor.tag[:TAG_LENGTH]).hex()


def decrypt_apdu(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str, chipertext_with_tag: str) -> str:

    """Verify the tag and return the complete APDU."""
    iv, key, auth_key = _parameters(system_title, frame_counter, encryption_key, authentication_key)

    encrypted = _decode_hex(chipertext_with_tag, "chipertext_with_tag")

    if len(encrypted) < TAG_LENGTH:

        raise ValueError("ciphertext_with_tag must include a 12-byte tag")

    ciphertext, tag = encrypted[:-TAG_LENGTH], encrypted[-TAG_LENGTH:]

    decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag, min_tag_length=TAG_LENGTH)).decryptor()

    decryptor.authenticate_additional_data(b'\x30' + auth_key)

    # finalize() verifies the tag; do not return plaintext before this call.
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return plaintext.hex()


def auth_apdu(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str, challenge: str) -> str:

    """Compute a 12-byte HLS-GMAC tag for a challenge."""
    iv, key, auth_key = _parameters(system_title, frame_counter, encryption_key, authentication_key)

    challenge_bytes = _decode_hex(challenge, "challenge")

    if not 8 <= len(challenge_bytes) <= 64:

        raise ValueError("challenge must contain between 8 and 64 bytes")

    encryptor = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    encryptor.authenticate_additional_data(b"\x10" + auth_key + challenge_bytes)
    encryptor.finalize()

    return encryptor.tag[:TAG_LENGTH].hex()


def verify_auth_apdu(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str, challenge: str, tag: str) -> bool:

    """Verify a 12-byte HLS-GMAC tag for a challenge."""
    iv, key, auth_key = _parameters(system_title, frame_counter, encryption_key, authentication_key)
    challenge_bytes = _decode_hex(challenge, "challenge")

    if not 8 <= len(challenge_bytes) <= 64:

        raise ValueError("challenge must contain between 8 and 64 bytes")

    tag_bytes = _decode_hex(tag, "tag", TAG_LENGTH)
    decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag_bytes, min_tag_length=TAG_LENGTH)).decryptor()
    decryptor.authenticate_additional_data(b"\x10" + auth_key + challenge_bytes)

    try:

        decryptor.finalize()

    except InvalidTag:

        return False

    return True
