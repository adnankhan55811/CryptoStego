"""TCP sender: optionally encrypts/hides a message and sends a PNG."""

import argparse
import socket
import struct
from pathlib import Path

from PIL import Image, ImageDraw

from security_engine import (
    derive_key_from_password,
    encrypt_message,
    hide_ciphertext,
    image_to_png_bytes,
)


def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack("!I", len(data)) + data)


def make_sample_cover(path: Path) -> Image.Image:
    image = Image.new("RGB", (640, 480), (38, 56, 89))
    draw = ImageDraw.Draw(image)
    draw.rectangle((35, 35, 605, 445), outline=(95, 211, 169), width=4)
    draw.text((70, 100), "CryptoStego", fill=(255, 255, 255))
    draw.text((70, 145), "Secure Network Communication", fill=(196, 214, 240))
    for x in range(70, 571, 25):
        draw.ellipse((x, 210, x + 12, 222), fill=(95, 211, 169))
    image.save(path, format="PNG")
    return image


def main() -> None:
    parser = argparse.ArgumentParser(description="Send a CryptoStego network payload")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--message", default="Hello Bob! This message was sent securely.")
    parser.add_argument("--cover", default="sample_cover.png")
    parser.add_argument("--password", default="", help="Optional shared password for Fernet encryption")
    args = parser.parse_args()

    cover_path = Path(args.cover)
    if cover_path.exists():
        cover = Image.open(cover_path).convert("RGB")
    else:
        cover = make_sample_cover(cover_path)
        print(f"Generated sample cover: {cover_path}")

    with socket.create_connection((args.host, args.port), timeout=10) as sock:
        if args.password:
            payload = encrypt_message(args.message, derive_key_from_password(args.password))
        else:
            payload = args.message.encode("utf-8")

        stego = hide_ciphertext(cover, payload)
        send_frame(sock, image_to_png_bytes(stego))

    print("Stego image sent over TCP.")


if __name__ == "__main__":
    main()
