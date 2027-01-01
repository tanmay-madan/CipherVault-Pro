
import streamlit as st

import cipher_core as core

# --- 1. PAGE CONFIGURATION ---
st.set_page_config(page_title="CipherVault Pro", page_icon="🛡️", layout="wide")

# --- 2. SECURITY & UTILITY FUNCTIONS ---

IMAGE_TYPES = {"png", "jpg", "jpeg", "gif", "webp"}
TEXT_TYPES = {"txt", "md", "csv", "json", "log", "py", "xml", "yaml", "yml"}


def show_preview(file_data, file_name):
    """Show a safe in-page preview for images and small text files."""
    file_ext = file_name.rsplit(".", 1)[-1].lower() if "." in file_name else ""
    file_size_mb = len(file_data) / (1024 * 1024)

    if file_ext in IMAGE_TYPES:
        st.image(file_data, caption="✨ Decrypted Preview", width="stretch")

    elif file_ext in TEXT_TYPES:
        if file_size_mb < 2:
            st.text_area(
                "📄 Text Content",
                value=file_data.decode("utf-8", errors="replace"),
                height=250
            )
        else:
            st.warning("⚠️ Text file too large for live preview. Please download.")

    else:
        st.info("📦 No preview for this file type. Download it below to open it.")


def reset_app():
    """Forget the password, uploaded files and results."""
    next_round = st.session_state.get("uploader_round", 0) + 1

    for key in list(st.session_state.keys()):
        del st.session_state[key]

    st.session_state["uploader_round"] = next_round


# --- 3. THE USER INTERFACE ---

st.title("🛡️ CipherVault: Professional File Security")
st.write("AES-256-GCM Encryption, PBKDF2 Key Derivation & SHA-256 Integrity Suite")
st.markdown("---")

# Sidebar for Authentication and Analysis
with st.sidebar:
    st.header("🔑 Authentication")

    password = st.text_input(
        "Master Password",
        type="password",
        key="password",
        help="The key used to lock/unlock your files."
    )

    if password:
        score, label, color, tips = core.password_strength(password)
        st.progress((score + 1) / 5)
        st.markdown(
            f"**Security Level:** <span style='color:{color}'>{label}</span>",
            unsafe_allow_html=True
        )

        for tip in tips[:3]:
            st.caption(f"• {tip}")

    st.divider()
    st.write("🔍 **Integrity Mode:** SHA-256 Active")
    st.write("⚙️ **Algorithm:** AES-256-GCM")
    st.write(f"🧂 **Key derivation:** PBKDF2-SHA256, {core.DEFAULT_ITERATIONS:,} rounds")

    st.button(
        "🗑️ Reset Application",
        on_click=reset_app,
        help="Clears the password, uploads and results."
    )


# Application Logic
rnd = st.session_state.get("uploader_round", 0)

if password:
    tab1, tab2 = st.tabs(["🔒 ENCRYPT DATA", "🔓 DECRYPT & PREVIEW"])

    # --- ENCRYPTION TAB ---
    with tab1:
        st.subheader("Secure a New File")

        file_to_lock = st.file_uploader(
            "Upload file to Encrypt",
            key=f"enc_up_{rnd}"
        )

        if file_to_lock:
            file_data = file_to_lock.getvalue()

            if len(file_data) > core.MAX_FILE_BYTES:
                st.error(
                    f"❌ File is larger than {core.MAX_FILE_MB} MB. Please choose a smaller file."
                )
                st.stop()

            original_hash = core.sha256_hex(file_data)

            st.write(f"**File:** {file_to_lock.name}")
            st.write(f"**SHA-256 Fingerprint:** `{original_hash}`")

            confirm = st.text_input(
                "Confirm Master Password",
                type="password",
                key="enc_confirm"
            )

            mismatch = bool(confirm) and confirm != password

            if mismatch:
                st.error("Passwords do not match.")

            if core.password_strength(password)[0] < 2:
                st.warning(
                    "⚠️ Your password is weak. Anyone with the file could guess it."
                )

            if st.button(
                "🚀 Execute Encryption",
                disabled=confirm != password
            ):
                with st.spinner("Deriving key and encrypting..."):
                    st.session_state["enc_result"] = (
                        core.encrypt(file_data, password, name=file_to_lock.name),
                        f"LOCKED_{file_to_lock.name}.cvault",
                        original_hash,
                    )

            saved = st.session_state.get("enc_result")

            if saved and saved[2] == original_hash:
                encrypted_data, out_name, _ = saved

                st.success(
                    "✅ Encryption Successful! The SHA-256 fingerprint is sealed inside the file."
                )

                st.download_button(
                    label="📥 Download Encrypted (.cvault) File",
                    data=encrypted_data,
                    file_name=out_name,
                    mime="application/octet-stream",
                )

    # --- DECRYPTION TAB ---
    with tab2:
        st.subheader("Restore and Verify Data")

        file_to_unlock = st.file_uploader(
            "Upload a .cvault (or old 'LOCKED_') file",
            key=f"dec_up_{rnd}"
        )

        if file_to_unlock:
            if st.button("🔍 Execute Decryption & Preview"):
                try:
                    with st.spinner("Deriving key and decrypting..."):
                        result = core.decrypt(
                            file_to_unlock.getvalue(),
                            password
                        )

                except core.WrongPasswordOrTampered:
                    st.error(
                        "❌ Decryption failed: wrong password, or the file was changed after encryption."
                    )

                except core.NotCipherVaultFile:
                    st.error("❌ This is not a CipherVault file.")

                else:
                    if result.name:
                        original_name = result.name
                    else:
                        original_name = (
                            file_to_unlock.name
                            .replace("LOCKED_", "")
                            .removesuffix(".cvault")
                        )

                    st.success("🔓 Decryption Successful!")
                    st.write(f"**Restored Hash:** `{result.actual_hash}`")

                    if result.hash_ok:
                        st.success(
                            "✅ Integrity verified: matches the SHA-256 stored at encryption time."
                        )

                    elif result.hash_ok is False:
                        st.error(
                            "⚠️ Integrity check failed: hash does not match the stored fingerprint."
                        )

                    else:
                        st.warning(
                            "ℹ️ Old-format file: no stored fingerprint to compare. Re-encrypt it to upgrade."
                        )

                    st.divider()
                    show_preview(result.data, original_name)
                    st.divider()

                    st.download_button(
                        label="📥 Download Restored File",
                        data=result.data,
                        file_name=original_name,
                        mime="application/octet-stream",
                    )

else:
    st.warning("👈 Enter your Master Password in the sidebar to enter the vault.")


# --- VERIFY HASH (works without a password) ---

st.markdown("---")
with st.expander("🔍 Verify a file's SHA-256 (no password needed)"):
    st.caption(
        "Check that a download wasn't changed: upload the file and paste the "
        "SHA-256 its publisher gave you."
    )
    file_to_check = st.file_uploader("Upload any file", key=f"hash_up_{rnd}")

    if file_to_check:
        check_data = file_to_check.getvalue()
        actual_hash = core.sha256_hex(check_data)
        st.write(f"**SHA-256:** `{actual_hash}`")

        expected_hash = st.text_input("Expected SHA-256 (optional)", key="hash_expected")
        if expected_hash:
            try:
                matches = core.verify_hash(check_data, expected_hash)
            except ValueError as err:
                st.error(f"❌ {err}")
            else:
                if matches:
                    st.success("✅ Match: this file is exactly the one the hash describes.")
                else:
                    st.error("⚠️ No match: the file is different from what the hash describes.")


# --- 4. THE FOOTER ---

st.markdown("---")
st.markdown(
    "<center>Winter School Cyber Project 2026 | Built by <b>Tanmay Madan</b></center>",
    unsafe_allow_html=True
)
