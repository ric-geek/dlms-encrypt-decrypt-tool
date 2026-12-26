"""DLMS/COSEM cryptographic primitives for security suite 0."""

from string import hexdigits
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TAG_LENGTH = 12
GLO_TAGS = {0xC0: 0xC8, 0xC1: 0xC9, 0xC2: 0xCA, 0xC3: 0xCB,
            0xC4: 0xCC, 0xC5: 0xCD, 0xC7: 0xCF}
PLAIN_TAGS = {ciphered: plain for plain, ciphered in GLO_TAGS.items()}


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


def _encode_axdr_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    if length > 0xFFFFFFFF:
        raise ValueError("ciphered APDU is too long")
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _decode_axdr_length(data: bytes) -> tuple[int, int]:
    if len(data) < 2:
        raise ValueError("ciphered APDU is missing its length")
    first = data[1]
    if first < 0x80:
        return first, 2
    count = first & 0x7F
    if count == 0 or count > 4 or len(data) < 2 + count:
        raise ValueError("ciphered APDU has an invalid A-XDR length")
    length = int.from_bytes(data[2:2 + count], "big")
    if length < 0x80 or data[2] == 0 or length.bit_length() <= 8 * (count - 1):
        raise ValueError("ciphered APDU has a noncanonical A-XDR length")
    return length, 2 + count


def encrypt_glo_apdu(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str, plaintext: str) -> str:
    """Encode a suite 0, authenticated-encrypted service-specific glo APDU."""
    apdu = _decode_hex(plaintext, "plaintext")
    if not apdu or apdu[0] not in GLO_TAGS:
        raise ValueError("unsupported plaintext APDU tag for global ciphering")
    counter = _decode_hex(frame_counter, "frame_counter", 4)
    encrypted = bytes.fromhex(encrypt_apdu(system_title, frame_counter, encryption_key, authentication_key, plaintext))
    body = b"\x30" + counter + encrypted
    return (bytes([GLO_TAGS[apdu[0]]]) + _encode_axdr_length(len(body)) + body).hex()


def _check_last_counter(counter: str, last_counter: str | None) -> None:
    if last_counter is not None:
        previous = _decode_hex(last_counter, "last_counter", 4)
        if bytes.fromhex(counter) <= previous:
            raise ValueError("frame counter must exceed last_counter")


def decrypt_glo_apdu(system_title: str, encryption_key: str, authentication_key: str, ciphered_apdu: str, last_counter: str | None = None) -> tuple[str, str]:
    """Verify a service-specific glo APDU and return (frame_counter, plaintext)."""
    data = _decode_hex(ciphered_apdu, "ciphered_apdu")
    if not data or data[0] not in PLAIN_TAGS:
        raise ValueError("unsupported global ciphering APDU tag")
    length, offset = _decode_axdr_length(data)
    if length != len(data) - offset or length < 18:
        raise ValueError("ciphered APDU has an invalid body length")
    if data[offset] != 0x30:
        raise ValueError("only security suite 0 authenticated encryption (0x30) is supported")
    counter = data[offset + 1:offset + 5].hex()
    plaintext = decrypt_apdu(system_title, counter, encryption_key, authentication_key, data[offset + 5:].hex())
    if bytes.fromhex(plaintext)[0] != PLAIN_TAGS[data[0]]:
        raise ValueError("ciphered APDU tag does not match plaintext service")
    _check_last_counter(counter, last_counter)
    return counter, plaintext


def authenticate_glo_apdu(system_title: str, frame_counter: str, encryption_key: str, authentication_key: str, plaintext: str) -> str:
    """Encode a suite 0 authentication-only service-specific glo APDU."""
    iv, key, auth_key = _parameters(system_title, frame_counter, encryption_key, authentication_key)
    apdu = _decode_hex(plaintext, "plaintext")
    if not apdu or apdu[0] not in GLO_TAGS:
        raise ValueError("unsupported plaintext APDU tag for global ciphering")

    encryptor = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    encryptor.authenticate_additional_data(b"\x10" + auth_key + apdu)
    encryptor.finalize()

    body = b"\x10" + iv[8:] + apdu + encryptor.tag[:TAG_LENGTH]
    return (bytes([GLO_TAGS[apdu[0]]]) + _encode_axdr_length(len(body)) + body).hex()


def verify_glo_apdu(system_title: str, encryption_key: str, authentication_key: str, authenticated_apdu: str, last_counter: str | None = None) -> tuple[str, str]:
    """Verify an authentication-only glo APDU and return (frame_counter, plaintext)."""
    data = _decode_hex(authenticated_apdu, "authenticated_apdu")
    if not data or data[0] not in PLAIN_TAGS:
        raise ValueError("unsupported global ciphering APDU tag")
    length, offset = _decode_axdr_length(data)
    if length != len(data) - offset or length < 18:
        raise ValueError("authenticated APDU has an invalid body length")
    if data[offset] != 0x10:
        raise ValueError("only security suite 0 authentication-only (0x10) is supported")

    counter = data[offset + 1:offset + 5].hex()
    apdu = data[offset + 5:-TAG_LENGTH]
    tag = data[-TAG_LENGTH:]
    iv, key, auth_key = _parameters(system_title, counter, encryption_key, authentication_key)
    decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag, min_tag_length=TAG_LENGTH)).decryptor()
    decryptor.authenticate_additional_data(b"\x10" + auth_key + apdu)
    decryptor.finalize()

    if apdu[0] != PLAIN_TAGS[data[0]]:
        raise ValueError("authenticated APDU tag does not match plaintext service")
    _check_last_counter(counter, last_counter)
    return counter, apdu.hex()
