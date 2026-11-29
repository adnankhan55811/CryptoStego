"""Core cryptographic and steganographic operations for CryptoStego."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import json
import re
import struct
import time
from dataclasses import dataclass
from typing import Iterator, Optional, Union

from cryptography.fernet import Fernet, InvalidToken
from PIL import Image
from stegano import lsb


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_INTEGRITY_KEYWORD = b"CryptoStego-SHA256"
TAMPER_ALERT_MESSAGE = (
    "TAMPER ALERT: Image integrity verification failed! "
    "The image has been modified, edited, or corrupted."
)
SELF_DESTRUCT_MESSAGE = (
    "SELF-DESTRUCT TRIGGERED: This secret payload has expired and can no longer be unlocked."
)
ENCRYPTED_PAYLOAD_MARKER = b"ENC:"
PLAIN_PAYLOAD_MARKER = b"PLAIN:"
PASSWORD_REQUIRED_MESSAGE = (
    "Password Required: This image contains an encrypted message. "
    "Please enter the correct secret password."
)
INCORRECT_PASSWORD_MESSAGE = "Decryption Failed: Incorrect password."
UNNEEDED_PASSWORD_MESSAGE = (
    "No Password Needed: This message was hidden without encryption. "
    "Leave the password field empty."
)


@dataclass(frozen=True)
class SecretPayload:
    payload_type: str
    filename: Optional[str]
    expires_at: Optional[int]
    data: bytes
    remaining_seconds: Optional[int]


def derive_key_from_password(password: Union[str, bytes]) -> bytes:
    """Derive a valid URL-safe 32-byte Fernet key from any simple password."""
    if isinstance(password, str):
        password_bytes = password.encode("utf-8")
    else:
        password_bytes = password
    if not password_bytes:
        raise ValueError("The password cannot be empty.")
    return base64.urlsafe_b64encode(hashlib.sha256(password_bytes).digest())


def encrypt_message(message: str, key: Union[str, bytes]) -> bytes:
    """Encrypt UTF-8 plaintext; plain text passwords are derived to Fernet keys."""
    if isinstance(key, str):
        key = derive_key_from_password(key)
    elif key:
        try:
            Fernet(key)
        except (TypeError, ValueError):
            key = derive_key_from_password(key)
    if not key:
        raise ValueError("A password/key is required for encryption.")
    return Fernet(key).encrypt(message.encode("utf-8"))


def decrypt_message(ciphertext: bytes, key: Union[str, bytes]) -> str:
    if isinstance(key, str):
        key = derive_key_from_password(key)
    elif key:
        try:
            Fernet(key)
        except (TypeError, ValueError):
            key = derive_key_from_password(key)
    if not key:
        raise ValueError("A password/key is required for decryption.")
    return Fernet(key).decrypt(ciphertext).decode("utf-8")


def create_message_payload(message: str, password: str) -> bytes:
    """Encode a message with an explicit marker and optional password encryption."""
    if password.strip():
        ciphertext = encrypt_message(message, derive_key_from_password(password))
        return ENCRYPTED_PAYLOAD_MARKER + ciphertext
    return PLAIN_PAYLOAD_MARKER + message.encode("utf-8")


def recover_message_payload(payload: bytes, password: str) -> str:
    """Validate the payload marker and password before returning message plaintext."""
    if payload.startswith(ENCRYPTED_PAYLOAD_MARKER):
        if not password.strip():
            raise ValueError(PASSWORD_REQUIRED_MESSAGE)
        ciphertext = payload[len(ENCRYPTED_PAYLOAD_MARKER):]
        try:
            return decrypt_message(ciphertext, derive_key_from_password(password))
        except InvalidToken as exc:
            raise ValueError(INCORRECT_PASSWORD_MESSAGE) from exc

    if payload.startswith(PLAIN_PAYLOAD_MARKER):
        if password.strip():
            raise ValueError(UNNEEDED_PASSWORD_MESSAGE)
        return payload[len(PLAIN_PAYLOAD_MARKER):].decode("utf-8")

    raise ValueError("This image contains an unsupported or unmarked message payload.")


def create_secret_payload(
    payload_type: str,
    data: bytes,
    password: str,
    filename: Optional[str] = None,
    expires_at: Optional[int] = None,
) -> bytes:
    """Package text or file bytes and protect the serialized metadata and content."""
    if payload_type not in {"TEXT", "FILE"}:
        raise ValueError("Payload type must be TEXT or FILE.")
    if payload_type == "FILE" and not filename:
        raise ValueError("A filename is required for file payloads.")
    if payload_type == "TEXT" and filename is not None:
        raise ValueError("Text payloads cannot have a filename.")
    if expires_at is not None and type(expires_at) is not int:
        raise ValueError("Expiry must be a UTC Unix timestamp or None.")

    envelope = {
        "version": 1,
        "type": payload_type,
        "filename": filename,
        "expires_at": expires_at,
        "data": base64.b64encode(data).decode("ascii"),
    }
    serialized = json.dumps(
        envelope, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")

    if password.strip():
        ciphertext = Fernet(derive_key_from_password(password)).encrypt(serialized)
        return ENCRYPTED_PAYLOAD_MARKER + ciphertext
    return PLAIN_PAYLOAD_MARKER + serialized


def unlock_secret_payload(
    payload: bytes,
    password: str,
    now_timestamp: Optional[int] = None,
) -> SecretPayload:
    """Validate marker/password/expiry, then return the original content bytes."""
    serialized = recover_message_payload(payload, password).encode("utf-8")
    try:
        envelope = json.loads(serialized)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("The hidden payload metadata is invalid.") from exc

    if not isinstance(envelope, dict) or envelope.get("version") != 1:
        raise ValueError("The hidden payload metadata is unsupported.")

    payload_type = envelope.get("type")
    filename = envelope.get("filename")
    expires_at = envelope.get("expires_at")
    encoded_data = envelope.get("data")
    if payload_type not in {"TEXT", "FILE"} or not isinstance(encoded_data, str):
        raise ValueError("The hidden payload metadata is invalid.")
    if payload_type == "FILE":
        if not isinstance(filename, str) or not filename:
            raise ValueError("The hidden file payload has no valid filename.")
    elif filename is not None:
        raise ValueError("The hidden text payload has invalid filename metadata.")
    if expires_at is not None and type(expires_at) is not int:
        raise ValueError("The hidden payload has an invalid expiry timestamp.")

    try:
        data = base64.b64decode(encoded_data, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("The hidden payload content is invalid.") from exc

    remaining_seconds = None
    if expires_at is not None:
        current_timestamp = int(time.time()) if now_timestamp is None else now_timestamp
        if current_timestamp >= expires_at:
            raise ValueError(SELF_DESTRUCT_MESSAGE)
        remaining_seconds = expires_at - current_timestamp

    return SecretPayload(payload_type, filename, expires_at, data, remaining_seconds)


def lsb_capacity_bytes(image: Image.Image) -> int:
    """Return the largest UTF-8 message size stegano can encode in this image."""
    if image is None:
        raise ValueError("A cover image is required.")

    available_bytes = image.width * image.height * 3 // 8
    low, high = 0, available_bytes
    while low < high:
        candidate = (low + high + 1) // 2
        encoded_bytes = len(str(candidate)) + 1 + candidate
        if encoded_bytes <= available_bytes:
            low = candidate
        else:
            high = candidate - 1
    return low


def ensure_lsb_capacity(image: Image.Image, payload: bytes) -> None:
    """Raise a clear error if the marker/envelope payload cannot fit in the image."""
    message = payload.decode("utf-8")
    message_bytes = len(message.encode("utf-8"))
    prefix_bytes = len(str(message_bytes)) + 1
    required_bits = (prefix_bytes + message_bytes) * 8
    required_bits = ((required_bits + 2) // 3) * 3
    available_bits = image.width * image.height * 3
    if required_bits > available_bits:
        capacity = lsb_capacity_bytes(image)
        raise ValueError(
            "Payload too large for cover image: the encoded payload is "
            f"{message_bytes} bytes, but this image can hold about {capacity} "
            "bytes. Choose a larger cover image or a smaller payload."
        )


def normalize_cover_image(uploaded_bytes: bytes) -> Image.Image:
    """Open an image and force a fully-loaded, independent RGB PNG representation."""
    try:
        source = Image.open(io.BytesIO(uploaded_bytes))
        source.load()

        # Copy immediately so the result has no dependency on the BytesIO/file
        # stream and no later PIL operation can observe a closed source image.
        image = source.copy()
        source.close()

        if image.mode == "RGBA":
            background = Image.new("RGB", image.size, "white")
            background.paste(image, mask=image.getchannel("A"))
            image = background
        elif image.mode != "RGB":
            image = image.convert("RGB")

        image.load()
        return image.copy()
    except Exception as exc:
        raise ValueError("The uploaded cover is not a valid image.") from exc


def hide_ciphertext(image: Image.Image, ciphertext: bytes) -> Image.Image:
    """Hide ciphertext in an independent in-memory copy of the RGB cover."""
    if image is None:
        raise ValueError("A cover image is required.")

    try:
        image.load()
    except Exception as exc:
        raise ValueError("The uploaded cover image could not be loaded.") from exc

    if image.mode != "RGB":
        working = image.convert("RGB")
    else:
        working = image.copy()

    working.load()
    text = ciphertext.decode("utf-8")
    ensure_lsb_capacity(working, ciphertext)

    # Stegano 3.0 closes the Image object it receives internally. Passing a
    # private copy prevents it from closing the caller's cover image.
    stego = lsb.hide(working, text)
    stego.load()
    return stego.copy()


def extract_ciphertext(image: Image.Image) -> bytes:
    if image is None:
        raise ValueError("A stego image is required.")

    try:
        image.load()
        working = image.copy()
        working.load()
        text = lsb.reveal(working, close_file=False)
        working.close()
        if not text:
            raise ValueError("No hidden message was found.")
        return text.encode("utf-8")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("This image contains no valid CryptoStego payload.") from exc


def image_to_png_bytes(image: Image.Image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=False)
    return buffer.getvalue()


def _iter_png_chunks(
    png_bytes: bytes,
) -> Iterator[tuple[bytes, bytes, int, int]]:
    if not png_bytes.startswith(_PNG_SIGNATURE):
        raise ValueError("The uploaded stego image is not a valid PNG/image.")

    position = len(_PNG_SIGNATURE)
    found_iend = False
    while position < len(png_bytes):
        if len(png_bytes) - position < 12:
            raise ValueError("The PNG image is incomplete.")

        length = struct.unpack(">I", png_bytes[position:position + 4])[0]
        end = position + 12 + length
        if end > len(png_bytes):
            raise ValueError("The PNG image is incomplete.")

        chunk_type = png_bytes[position + 4:position + 8]
        data = png_bytes[position + 8:position + 8 + length]
        yield chunk_type, data, position, end
        position = end

        if chunk_type == b"IEND":
            if length != 0 or position != len(png_bytes):
                raise ValueError("The PNG image has an invalid end marker.")
            found_iend = True
            break

    if not found_iend:
        raise ValueError("The PNG image is incomplete.")


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def add_png_integrity(png_bytes: bytes) -> bytes:
    """Append a SHA-256 checksum covering the complete PNG except its own chunk."""
    chunks = list(_iter_png_chunks(png_bytes))
    if any(
        chunk_type == b"tEXt" and data.startswith(_INTEGRITY_KEYWORD + b"\0")
        for chunk_type, data, _, _ in chunks
    ):
        raise ValueError("The PNG already contains a CryptoStego integrity checksum.")

    iend_start = next(start for chunk_type, _, start, _ in chunks if chunk_type == b"IEND")
    digest = hashlib.sha256(png_bytes).hexdigest().encode("ascii")
    integrity_chunk = _png_chunk(b"tEXt", _INTEGRITY_KEYWORD + b"\0" + digest)
    return png_bytes[:iend_start] + integrity_chunk + png_bytes[iend_start:]


def verify_png_integrity(png_bytes: bytes) -> bool:
    """Verify the embedded checksum before attempting payload extraction."""
    try:
        chunks = list(_iter_png_chunks(png_bytes))
    except ValueError:
        return False

    signatures = []
    for chunk_type, data, start, end in chunks:
        if chunk_type == b"tEXt" and data.startswith(_INTEGRITY_KEYWORD + b"\0"):
            expected_crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
            stored_crc = struct.unpack(">I", png_bytes[end - 4:end])[0]
            if stored_crc != expected_crc:
                return False

            digest = data[len(_INTEGRITY_KEYWORD) + 1:]
            if not re.fullmatch(b"[0-9a-f]{64}", digest):
                return False
            signatures.append((digest.decode("ascii"), start, end))

    if len(signatures) != 1:
        return False

    expected, start, end = signatures[0]
    original_png = png_bytes[:start] + png_bytes[end:]
    actual = hashlib.sha256(original_png).hexdigest()
    return hmac.compare_digest(actual, expected)


def png_bytes_to_image(png_bytes: bytes) -> Image.Image:
    try:
        with Image.open(io.BytesIO(png_bytes)) as source:
            source.load()
            image = source.convert("RGB")
            image.load()
            return image.copy()
    except Exception as exc:
        raise ValueError("The uploaded stego image is not a valid PNG/image.") from exc
