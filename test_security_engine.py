import binascii
import struct
import unittest
from io import BytesIO

from PIL import Image

from security_engine import (
    add_png_integrity,
    decrypt_message,
    derive_key_from_password,
    encrypt_message,
    extract_ciphertext,
    hide_ciphertext,
    image_to_png_bytes,
    create_message_payload,
    recover_message_payload,
    create_secret_payload,
    ensure_lsb_capacity,
    unlock_secret_payload,
    verify_png_integrity,
)


class IntegrityAndPayloadTests(unittest.TestCase):
    def test_signed_stego_png_round_trips_and_detects_changes(self):
        cover = Image.new("RGB", (320, 240), (30, 80, 120))
        payload = b"integrity test message"
        stego = hide_ciphertext(cover, payload)
        signed_png = add_png_integrity(image_to_png_bytes(stego))

        self.assertTrue(verify_png_integrity(signed_png))
        with Image.open(BytesIO(signed_png)) as image:
            self.assertEqual(extract_ciphertext(image.copy()), payload)

        changed_pixels = bytearray(signed_png)
        changed_pixels[signed_png.find(b"IDAT") + 4] ^= 1
        self.assertFalse(verify_png_integrity(bytes(changed_pixels)))

        with Image.open(BytesIO(signed_png)) as image:
            recompressed = BytesIO()
            image.save(recompressed, format="PNG")
        self.assertFalse(verify_png_integrity(recompressed.getvalue()))

        text = b"Edited\0true"
        chunk_type = b"tEXt"
        chunk = (
            struct.pack(">I", len(text))
            + chunk_type
            + text
            + struct.pack(">I", binascii.crc32(chunk_type + text) & 0xFFFFFFFF)
        )
        changed_metadata = signed_png[:-12] + chunk + signed_png[-12:]
        self.assertFalse(verify_png_integrity(changed_metadata))

    def test_optional_password_encrypts_and_decrypts_payload(self):
        password = "correct horse battery staple"
        key = derive_key_from_password(password)
        ciphertext = encrypt_message("secret", key)
        cover = Image.new("RGB", (320, 240), (30, 80, 120))
        signed_png = add_png_integrity(
            image_to_png_bytes(hide_ciphertext(cover, ciphertext))
        )

        self.assertTrue(verify_png_integrity(signed_png))
        with Image.open(BytesIO(signed_png)) as image:
            recovered_ciphertext = extract_ciphertext(image.copy())
        self.assertEqual(decrypt_message(recovered_ciphertext, key), "secret")

    def test_password_markers_enforce_plain_and_encrypted_flows(self):
        password = "correct horse battery staple"
        encrypted = create_message_payload("secret", password)
        self.assertTrue(encrypted.startswith(b"ENC:"))
        with self.assertRaisesRegex(ValueError, "^Password Required:"):
            recover_message_payload(encrypted, "")
        with self.assertRaisesRegex(ValueError, "^Decryption Failed: Incorrect password\\.$"):
            recover_message_payload(encrypted, "wrong password")
        self.assertEqual(recover_message_payload(encrypted, password), "secret")

        plain = create_message_payload("visible text", "")
        self.assertTrue(plain.startswith(b"PLAIN:"))
        self.assertEqual(recover_message_payload(plain, ""), "visible text")
        with self.assertRaisesRegex(ValueError, "^No Password Needed:"):
            recover_message_payload(plain, password)

    def test_marked_payloads_round_trip_through_lsb(self):
        cover = Image.new("RGB", (320, 240), (30, 80, 120))
        for password in ("", "shared password"):
            with self.subTest(password_required=bool(password)):
                payload = create_message_payload("round trip", password)
                stego = hide_ciphertext(cover, payload)
                with Image.open(BytesIO(image_to_png_bytes(stego))) as image:
                    extracted = extract_ciphertext(image.copy())
                self.assertEqual(recover_message_payload(extracted, password), "round trip")

    def test_file_payload_round_trips_with_original_name_and_bytes(self):
        contents = bytes(range(256)) + b"\x00secret file data"
        cover = Image.new("RGB", (640, 480), (30, 80, 120))
        payload = create_secret_payload(
            "FILE",
            contents,
            "file password",
            filename="archive.zip",
        )
        signed_png = add_png_integrity(
            image_to_png_bytes(hide_ciphertext(cover, payload))
        )

        self.assertTrue(verify_png_integrity(signed_png))
        with Image.open(BytesIO(signed_png)) as image:
            extracted = extract_ciphertext(image.copy())
        recovered = unlock_secret_payload(extracted, "file password")

        self.assertEqual(recovered.payload_type, "FILE")
        self.assertEqual(recovered.filename, "archive.zip")
        self.assertEqual(recovered.data, contents)
        self.assertIsNone(recovered.expires_at)

    def test_unencrypted_text_envelope_requires_an_empty_password(self):
        payload = create_secret_payload("TEXT", b"plain message", "")
        self.assertTrue(payload.startswith(b"PLAIN:"))
        recovered = unlock_secret_payload(payload, "")
        self.assertEqual(recovered.payload_type, "TEXT")
        self.assertEqual(recovered.data, b"plain message")

        with self.assertRaisesRegex(ValueError, "^No Password Needed:"):
            unlock_secret_payload(payload, "unexpected password")

    def test_expired_and_unexpired_payloads(self):
        payload = create_secret_payload(
            "TEXT",
            b"timed secret",
            "secret password",
            expires_at=1_800_000_000,
        )

        active = unlock_secret_payload(
            payload, "secret password", now_timestamp=1_799_999_999
        )
        self.assertEqual(active.data, b"timed secret")
        self.assertEqual(active.remaining_seconds, 1)

        with self.assertRaisesRegex(ValueError, "^SELF-DESTRUCT TRIGGERED:"):
            unlock_secret_payload(
                payload, "secret password", now_timestamp=1_800_000_000
            )

    def test_capacity_check_rejects_payload_that_will_not_fit(self):
        cover = Image.new("RGB", (8, 8), (30, 80, 120))
        payload = create_secret_payload("FILE", b"x" * 100, "", filename="large.bin")

        with self.assertRaisesRegex(ValueError, "Payload too large for cover image"):
            ensure_lsb_capacity(cover, payload)


if __name__ == "__main__":
    unittest.main()
