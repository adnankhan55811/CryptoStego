"""Streamlit dashboard for the CryptoStego university project."""

from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

from security_engine import (
    create_secret_payload,
    ensure_lsb_capacity,
    extract_ciphertext,
    hide_ciphertext,
    image_to_png_bytes,
    normalize_cover_image,
    png_bytes_to_image,
    unlock_secret_payload,
    add_png_integrity,
    TAMPER_ALERT_MESSAGE,
    verify_png_integrity,
)

EXPIRY_OPTIONS = {
    "No Expiry": None,
    "1 Minute": 60,
    "5 Minutes": 5 * 60,
    "15 Minutes": 15 * 60,
    "1 Hour": 60 * 60,
    "24 Hours": 24 * 60 * 60,
}


def format_remaining_time(seconds):
    hours, remainder = divmod(seconds, 60 * 60)
    minutes, seconds = divmod(remainder, 60)
    parts = []
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if seconds or not parts:
        parts.append(f"{seconds}s")
    return " ".join(parts)


APP_DIR = Path(__file__).resolve().parent
LOGO_PATH = APP_DIR / "logo.jpg"

st.set_page_config(
    page_title="CryptoStego",
    page_icon="logo.jpg",
    layout="wide",
)

st.markdown("""
<style>
.main { background: #0f172a; }
.block-container { padding-top: 1.5rem; }
[data-testid="stHeader"] { background: rgba(15,23,42,0); }
div[data-testid="stExpander"] { border: 1px solid #334155; border-radius: 10px; }
.stTabs [data-baseweb="tab"] { height: 52px; font-weight: 700; }
.success-box { background:#10342c; border:1px solid #34d399; padding:14px; border-radius:8px; }
</style>
""", unsafe_allow_html=True)

st.image(str(LOGO_PATH), width=100)
st.title("CryptoStego")

tab1, tab2 = st.tabs([
    "1 Sender - Encrypt & Hide",
    "2 Receiver - Extract & Decrypt",
])


with tab1:
    st.subheader("Encrypt a Secret & Hide It in an Image")

    payload_mode = st.radio(
        "Payload mode",
        ["Secret Text Message", "Secret File (PDF, DOCX, TXT, PNG, ZIP, etc.)"],
    )
    key_text = st.text_input(
        "Secret Password / Key (Optional - leave empty for no encryption)",
        value="",
        type="password",
    )
    if payload_mode == "Secret Text Message":
        secret = st.text_area(
            "Secret message",
            height=130,
            placeholder="Type the confidential message here...",
        )
        secret_file = None
    else:
        secret = None
        secret_file = st.file_uploader("Upload secret file to hide")

    expiry_choice = st.selectbox("Secret expiry", list(EXPIRY_OPTIONS))
    cover_file = st.file_uploader("Upload cover image", type=["png", "jpg", "jpeg"])

    if st.button("Encrypt & Hide in Image", type="primary"):
        if payload_mode == "Secret Text Message" and not secret:
            st.error("Please enter a secret message.")
        elif payload_mode != "Secret Text Message" and secret_file is None:
            st.error("Please upload a secret file.")
        elif cover_file is None:
            st.error("Please upload a cover image.")
        else:
            try:
                cover = normalize_cover_image(cover_file.getvalue())
                cover.load()

                if payload_mode == "Secret Text Message":
                    payload_type = "TEXT"
                    payload_data = secret.encode("utf-8")
                    filename = None
                else:
                    payload_type = "FILE"
                    payload_data = secret_file.getvalue()
                    filename = secret_file.name

                expiry_seconds = EXPIRY_OPTIONS[expiry_choice]
                expires_at = None
                if expiry_seconds is not None:
                    expires_at = int(datetime.now(timezone.utc).timestamp()) + expiry_seconds

                payload = create_secret_payload(
                    payload_type,
                    payload_data,
                    key_text,
                    filename=filename,
                    expires_at=expires_at,
                )
                ensure_lsb_capacity(cover, payload)
                encryption_enabled = bool(key_text.strip())

                stego = hide_ciphertext(cover.copy(), payload)
                stego.load()
                stego_bytes = add_png_integrity(image_to_png_bytes(stego))

                left, right = st.columns(2)
                with left:
                    st.markdown("**Original Cover**")
                    st.image(cover, use_container_width=True)
                with right:
                    st.markdown("**Stego Image**")
                    st.image(stego, use_container_width=True)

                st.download_button(
                    "Download secret_stego_image.png",
                    data=stego_bytes,
                    file_name="secret_stego_image.png",
                    mime="image/png",
                    use_container_width=True,
                )

                if encryption_enabled:
                    st.success("Password accepted. The protected payload is hidden in the RGB PNG.")
                else:
                    st.success("No encryption selected. The payload is hidden directly in the RGB PNG.")
                if expires_at is not None:
                    st.info(f"⏳ This payload expires in {expiry_choice.lower()}.")
                st.info("The PNG includes a SHA-256 integrity checksum. Editing, cropping, resizing, or recompressing it will invalidate the checksum.")
            except ValueError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Unable to encrypt and hide payload: {exc}")


with tab2:
    st.subheader("Extract & Decrypt a Secret")

    receive_key = st.text_input(
        "Secret Password / Key (Optional - leave empty for no encryption)",
        value="",
        type="password",
        key="receiver_key",
    )
    stego_file = st.file_uploader("Upload secret_stego_image.png", type=["png"], key="stego_upload")

    if st.button("Extract & Decrypt", type="primary"):
        if stego_file is None:
            st.error("Please upload a CryptoStego PNG image.")
        else:
            try:
                stego_bytes = stego_file.getvalue()
                if not verify_png_integrity(stego_bytes):
                    st.error(TAMPER_ALERT_MESSAGE)
                else:
                    st.success("Integrity Verified (SHA-256 Match)")
                    stego = png_bytes_to_image(stego_bytes)
                    stego.load()
                    payload = extract_ciphertext(stego.copy())
                    secret_payload = unlock_secret_payload(payload, receive_key)

                    st.markdown('<div class="success-box">✅ <b>Secret successfully recovered</b></div>', unsafe_allow_html=True)
                    if secret_payload.remaining_seconds is not None:
                        st.info(
                            "⏳ Remaining time: "
                            f"{format_remaining_time(secret_payload.remaining_seconds)}"
                        )

                    if secret_payload.payload_type == "TEXT":
                        plaintext = secret_payload.data.decode("utf-8")
                        st.text_area("Recovered plaintext", value=plaintext, height=150)
                    else:
                        st.write(f"**Recovered file:** {secret_payload.filename}")
                        st.write(f"**File size:** {len(secret_payload.data):,} bytes")
                        st.download_button(
                            "Download recovered file",
                            data=secret_payload.data,
                            file_name=secret_payload.filename,
                            mime="application/octet-stream",
                            use_container_width=True,
                        )
            except ValueError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Unable to extract or decrypt: {exc}")
