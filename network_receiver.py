"""TCP receiver: optionally decrypts a hidden message received as a PNG."""

import argparse
import socket
import struct

from security_engine import (
    decrypt_message,
    derive_key_from_password,
    extract_ciphertext,
    png_bytes_to_image,
)


def recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("Connection closed while receiving data")
        chunks.extend(chunk)
    return bytes(chunks)


def recv_frame(sock: socket.socket) -> bytes:
    size = struct.unpack("!I", recv_exact(sock, 4))[0]
    if size > 20 * 1024 * 1024:
        raise ValueError("Received frame is too large")
    return recv_exact(sock, size)


def main() -> None:
    parser = argparse.ArgumentParser(description="Receive a CryptoStego network payload")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--password", default="", help="Optional shared password used by the sender")
    args = parser.parse_args()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((args.host, args.port))
        server.listen(1)
        print(f"Listening on {args.host}:{args.port} ...")

        conn, address = server.accept()
        with conn:
            print(f"Connected to sender {address}")
            stego_png = recv_frame(conn)

            with open("received_stego_image.png", "wb") as output:
                output.write(stego_png)

            ciphertext = extract_ciphertext(png_bytes_to_image(stego_png))
            if args.password:
                plaintext = decrypt_message(ciphertext, derive_key_from_password(args.password))
            else:
                plaintext = ciphertext.decode("utf-8")

    print("Received and decrypted message:")
    print(plaintext)


if __name__ == "__main__":
    main()
