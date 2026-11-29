# CryptoStego

**Password-Based Cryptography & Steganography Secure Communication Tool**

CryptoStego combines optional Fernet encryption, LSB image steganography, SHA-256 PNG integrity checking, and optional TCP transmission.

## Features

- Optional SHA-256 derivation of a 32-byte URL-safe Fernet key from a password
- Fernet encryption of plaintext messages
- Least-significant-bit (LSB) hiding with `stegano.lsb`
- Automatic conversion of JPEG/JPG/PNG uploads to RGB PNG
- Two-tab Streamlit dashboard for sending and receiving
- SHA-256 integrity verification of the complete PNG file before extraction
- Optional localhost TCP sender and receiver

## Architecture

```mermaid
flowchart LR
    M[Plaintext] -->|Optional password-based Fernet encryption| C[Payload]
    C -->|LSB PNG steganography| S[Stego image]
    S -->|Embedded SHA-256 integrity checksum| I[Integrity-protected PNG]
    I -->|TCP or file transfer| R[Receiver]
    R -->|Verify checksum before extraction| I
    R -->|LSB extraction and optional decryption| M
```

### Message and integrity flow

1. If a password is supplied, SHA-256 and URL-safe base64 derive a Fernet key; otherwise, the plaintext is used directly.
2. The payload is hidden in RGB PNG pixel least-significant bits.
3. The sender embeds a SHA-256 checksum covering the encoded PNG, including its pixels, dimensions, and metadata (excluding only the checksum chunk itself).
4. The receiver verifies the checksum before attempting extraction or decryption.

## Project Structure

```text
CryptoStego/
├── app.py                 # Streamlit web interface
├── security_engine.py     # Encryption, steganography, and integrity core
├── network_sender.py      # Optional-password TCP sender
├── network_receiver.py    # Optional-password TCP receiver
├── requirements.txt       # Python dependencies
├── README.md              # Project documentation
└── sample_cover.png       # Optional generated cover image
```

## Environment Setup

Python 3.10 or later is recommended.

### Windows PowerShell

```powershell
cd d:\CryptoStego
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### macOS/Linux

```bash
cd /path/to/CryptoStego
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run the Streamlit Application

```bash
streamlit run app.py
```

Open the URL printed by Streamlit (normally `http://localhost:8501`).

### Using the Web UI

1. In **1 Sender - Encrypt & Hide**, optionally enter a password, enter a secret, and upload a cover image.
2. Click **Encrypt & Hide in Image** and download `secret_stego_image.png`.
3. In **2 Receiver - Extract & Decrypt**, upload the PNG and enter the same optional password.
4. Click **Extract & Decrypt**. The app verifies the PNG checksum before recovering the message.

Changes to the PNG, including edits, cropping, resizing, metadata changes, or recompression, invalidate its checksum. A wrong password produces a decryption error.

## Run the TCP Demonstration

Start the receiver in terminal 1 (add `--password` on both commands to encrypt the message):

```bash
python network_receiver.py --host 127.0.0.1 --port 5000
```

Start the sender in terminal 2:

```bash
python network_sender.py --host 127.0.0.1 --port 5000 --message "Hello Bob! This message was sent securely."
```

For encrypted transmission, pass the same `--password` value to the sender and receiver.

Optional sender cover image:

```bash
python network_sender.py --cover sample_cover.png --message "Confidential payload"
```

If `sample_cover.png` does not exist, the sender creates it automatically. The receiver saves the transmitted payload as `received_stego_image.png`.

## Dependencies

- `streamlit` — web dashboard
- `cryptography` — Fernet encryption
- `stegano` — LSB steganography
- `pillow` — image loading, conversion, and PNG output

## Security & Limitations

- A SHA-256 checksum detects accidental or unsophisticated file changes; it is not a keyed authenticity mechanism, so an attacker able to replace both the image and checksum can forge it.
- LSB hiding does not protect against resampling or recompression. The system always returns PNG data for lossless transfer.
- Anyone changing the stego PNG bytes invalidates its embedded checksum.

## Troubleshooting

- **Wrong key / invalid token:** Reuse the same optional password used by the sender.
- **No hidden message:** Upload the original output `secret_stego_image.png`; screenshots or recompressed images may destroy LSB data.
- **Image capacity error:** Use a larger or more detailed cover image for longer plaintext.
- **TCP no response:** Confirm the receiver is running and that host/port values match.
