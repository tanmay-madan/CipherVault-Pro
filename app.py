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
            st.text_area("📄 Text Content", value=file_data.decode("utf-8", errors="replace"), height=250)
        else:
            st.warning("⚠️ Text file too large for live preview. Please download.")
    else:
        st.info("📦 No preview for this file type. Download it below to open it.")


def reset_app():
    """Forget the password, uploaded files and results."""
    next_round = st.session_state.get("uploader_round", 0) + 1
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.session_state["uploader_round"] = next_round  # new uploader keys = empty uploaders


def make_password():
    st.session_state["generated"] = core.generate_password(
        st.session_state.get("gen_len", 20), st.session_state.get("gen_sym", True)
    )


def use_generated():
    st.session_state["password"] = st.session_state["generated"]


# --- 3. THE USER INTERFACE ---
st.markdown(
    """
<style>
.block-container {padding-top: 3.6rem; max-width: 1100px;}
.cv-hero {border: 1px solid #1f2b46; border-radius: 16px; padding: 26px 30px;
  background: linear-gradient(135deg, #0f1a30 0%, #0b1120 60%, #0d2a2b 100%); margin-bottom: 18px;}
.cv-hero h1 {color: #f1f5f9 !important; font-size: 2.1rem; margin: 0 0 4px 0; padding: 0; letter-spacing: -0.5px;}
.cv-hero h1 span {color: #2dd4bf;}
.cv-hero p {color: #94a3b8; margin: 0 0 14px 0; font-size: 1.02rem;}
.cv-chip {display: inline-block; border: 1px solid #23324f; background: #111a2e; color: #cbd5e1;
  border-radius: 999px; padding: 3px 11px; margin: 0 6px 6px 0; font-size: 0.82rem;}
.cv-chip b {color: #2dd4bf; font-weight: 600;}
.cv-steps {display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 6px;}
.cv-step {border: 1px solid #1f2b46; border-radius: 12px; padding: 14px 16px; background: #0f172a;}
.cv-step .n {color: #2dd4bf; font-weight: 700; font-size: 0.8rem; letter-spacing: 1px;}
.cv-step .t {font-weight: 600; margin: 2px 0 4px 0;}
.cv-step .d {color: #94a3b8; font-size: 0.88rem;}
.stTabs [data-baseweb="tab"] {font-size: 0.95rem; padding: 10px 14px;}
.cv-foot {text-align: center; color: #64748b; font-size: 0.85rem; padding: 8px 0 4px 0;}
</style>
<div class="cv-hero">
  <h1>🛡️ Cipher<span>Vault</span> Pro</h1>
  <p>Encrypt files and messages with a password, then prove nothing was changed.</p>
  <span class="cv-chip"><b>AES-256-GCM</b> encryption</span>
  <span class="cv-chip"><b>PBKDF2</b> 600,000 rounds</span>
  <span class="cv-chip"><b>SHA-256</b> integrity seal</span>
  <span class="cv-chip">Processed in memory, <b>never stored</b></span>
</div>
""",
    unsafe_allow_html=True,
)

# Sidebar for Authentication and Analysis
with st.sidebar:
    st.header("🔑 Authentication")
    password = st.text_input(
        "Master Password", type="password", key="password", help="The key used to lock/unlock your files."
    )
    
    if password:
        score, label, color, tips = core.password_strength(password)
        st.progress((score + 1) / 5)
        st.markdown(f"**Security Level:** <span style='color:{color}'>{label}</span>", unsafe_allow_html=True)
        for tip in tips[:3]:
            st.caption(f"• {tip}")
    
    with st.expander("🎲 Generate a strong password"):
        gen_len = st.slider("Length", 12, 40, 20, key="gen_len")
        gen_sym = st.checkbox("Include symbols", value=True, key="gen_sym")
        st.button("Generate", on_click=make_password, key="gen_btn")
        if st.session_state.get("generated"):
            st.code(st.session_state["generated"], language=None)
            st.button("Use this password", on_click=use_generated, key="gen_use")
            st.caption("Save it in a password manager first. Without it, your files can't be recovered.")

    st.divider()
    st.caption("SECURITY")
    st.caption(f"AES-256-GCM · PBKDF2-SHA256 × {core.DEFAULT_ITERATIONS:,} · random salt and nonce per file")
    
    st.button("🗑️ Reset Application", on_click=reset_app, help="Clears the password, uploads and results.")

# Application Logic
NEED_PASSWORD = "👈 Enter your Master Password in the sidebar to use this tab."
HOW_IT_WORKS = """
<div class="cv-steps">
  <div class="cv-step"><div class="n">STEP 1</div><div class="t">Set a password</div>
    <div class="d">Type one in the sidebar, or generate a strong one.</div></div>
  <div class="cv-step"><div class="n">STEP 2</div><div class="t">Encrypt</div>
    <div class="d">Upload files or type a message. You get a .cvault file or a CVT2. text.</div></div>
  <div class="cv-step"><div class="n">STEP 3</div><div class="t">Decrypt and verify</div>
    <div class="d">Same password unlocks it, and the SHA-256 seal proves it wasn't changed.</div></div>
</div>
"""


def need_password():
    st.info(NEED_PASSWORD)
    st.markdown(HOW_IT_WORKS, unsafe_allow_html=True)
rnd = st.session_state.get("uploader_round", 0)


def render_encrypt_tab(password):
    st.subheader("Secure New Files")
    uploads = st.file_uploader(
        "Upload one or more files to encrypt", key=f"enc_up_{rnd}", accept_multiple_files=True
    )
    if not uploads:
        return

    if len(uploads) == 1:
        file_data, name, kind = uploads[0].getvalue(), uploads[0].name, "file"
    else:
        file_data = core.zip_files([(f.name, f.getvalue()) for f in uploads])
        name, kind = f"CipherVault_bundle_{len(uploads)}_files.zip", "zip"
        st.info(f"📦 {len(uploads)} files will be packed into one zip and encrypted together.")

    if len(file_data) > core.MAX_FILE_BYTES:
        st.error(f"❌ Total size is larger than {core.MAX_FILE_MB} MB. Please choose smaller files.")
        return
    original_hash = core.sha256_hex(file_data)

    st.write(f"**File:** {name}")
    st.write(f"**SHA-256 Fingerprint:** `{original_hash}`")

    confirm = st.text_input("Confirm Master Password", type="password", key="enc_confirm")
    if confirm and confirm != password:
        st.error("Passwords do not match.")
    if core.password_strength(password)[0] < 2:
        st.warning("⚠️ Your password is weak. Anyone with the file could guess it.")

    if st.button("🚀 Execute Encryption", disabled=confirm != password):
        with st.spinner("Deriving key and encrypting..."):
            out_stem = name.removesuffix(".zip") if kind == "zip" else name
            st.session_state["enc_result"] = (
                core.encrypt(file_data, password, name=name, kind=kind),
                f"LOCKED_{out_stem}.cvault",
                original_hash,
            )

    saved = st.session_state.get("enc_result")
    if saved and saved[2] == original_hash:
        encrypted_data, out_name, _ = saved
        st.success("✅ Encryption Successful! The SHA-256 fingerprint is sealed inside the file.")
        st.download_button(
            label="📥 Download Encrypted (.cvault) File",
            data=encrypted_data,
            file_name=out_name,
            mime="application/octet-stream",
        )


def render_decrypt_tab(password):
    st.subheader("Restore and Verify Data")
    file_to_unlock = st.file_uploader("Upload a .cvault (or old 'LOCKED_') file", key=f"dec_up_{rnd}")

    if file_to_unlock:
        with st.expander("🔎 File details (no password needed)"):
            try:
                info = core.inspect(file_to_unlock.getvalue())
            except core.NotCipherVaultFile as exc:
                st.error(f"❌ {exc}")
            else:
                for label, value in info.items():
                    if label != "legacy":
                        shown = f"{value:,}" if isinstance(value, int) else value
                        st.write(f"**{label.replace('_', ' ').capitalize()}:** `{shown}`")
                if info["legacy"]:
                    st.warning("Old format. Decrypt it and encrypt it again to upgrade to AES-256-GCM.")

        if not password:
            st.info(NEED_PASSWORD)
            return
        if st.button("🔍 Execute Decryption & Preview"):
            try:
                with st.spinner("Deriving key and decrypting..."):
                    result = core.decrypt(file_to_unlock.getvalue(), password)
            except core.WrongPasswordOrTampered:
                st.error("❌ Decryption failed: wrong password, or the file was changed after encryption.")
            except core.NotCipherVaultFile:
                st.error("❌ This is not a CipherVault file.")
            else:
                if result.name:
                    original_name = result.name
                else:
                    original_name = file_to_unlock.name.replace("LOCKED_", "").removesuffix(".cvault")

                st.success("🔓 Decryption Successful!")
                st.write(f"**Restored Hash:** `{result.actual_hash}`")
                if result.hash_ok:
                    st.success("✅ Integrity verified: matches the SHA-256 stored at encryption time.")
                elif result.hash_ok is False:
                    st.error("⚠️ Integrity check failed: hash does not match the stored fingerprint.")
                else:
                    st.warning("ℹ️ Old-format file: no stored fingerprint to compare. Re-encrypt it to upgrade.")

                st.divider()
                if result.kind == "zip":
                    st.write("📦 **Files in this bundle:**")
                    for item_name, size in core.list_zip(result.data):
                        st.write(f"• {item_name} ({size / 1024:,.1f} KB)")
                else:
                    show_preview(result.data, original_name)
                st.divider()

                st.download_button(
                    label="📥 Download Restored File",
                    data=result.data,
                    file_name=original_name,
                    mime="application/octet-stream",
                )


def render_text_tab(password):
    st.subheader("Encrypt or Decrypt a Text Message")
    mode = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key="text_mode")

    if mode == "Encrypt":
        message = st.text_area("Message to encrypt", height=150, key="text_plain")
        confirm = st.text_input("Confirm Master Password", type="password", key="text_confirm")
        if confirm and confirm != password:
            st.error("Passwords do not match.")
        if st.button("🔒 Encrypt Text", disabled=not message or confirm != password):
            with st.spinner("Encrypting..."):
                st.session_state["text_result"] = core.encrypt_text(message, password)
        if st.session_state.get("text_result"):
            st.success("✅ Copy this and share it. Only someone with the password can read it.")
            st.code(st.session_state["text_result"], language=None, wrap_lines=True)
    else:
        token = st.text_area("Encrypted text (starts with CVT2.)", height=150, key="text_cipher")
        if st.button("🔓 Decrypt Text", disabled=not token.strip()):
            try:
                with st.spinner("Decrypting..."):
                    plain = core.decrypt_text(token, password)
            except core.WrongPasswordOrTampered:
                st.error("❌ Wrong password, or the text was changed.")
            except core.NotCipherVaultFile as exc:
                st.error(f"❌ {exc}")
            else:
                st.success("🔓 Decrypted message:")
                st.text_area("Message", value=plain, height=150, disabled=True)


def render_hash_tab():
    st.subheader("Check a File Against a Known SHA-256 Hash")
    st.caption("Use this to confirm a download or a shared file is exactly the original. No password needed.")
    file_to_check = st.file_uploader("Upload file to check", key=f"hash_up_{rnd}")
    expected = st.text_input("Expected SHA-256 hash (optional)", placeholder="64 hex characters")

    if file_to_check:
        data = file_to_check.getvalue()
        st.write(f"**SHA-256 of {file_to_check.name}:**")
        st.code(core.sha256_hex(data), language=None)
        if expected.strip():
            try:
                if core.verify_hash(data, expected):
                    st.success("✅ Match: the file is identical to the original.")
                else:
                    st.error("❌ No match: the file is different from the original (or the hash is for another file).")
            except ValueError as exc:
                st.warning(str(exc))


tab_enc, tab_dec, tab_text, tab_hash = st.tabs(
    ["🔒 ENCRYPT DATA", "🔓 DECRYPT & PREVIEW", "✉️ TEXT MESSAGE", "🧾 VERIFY HASH"]
)
with tab_enc:
    if password:
        render_encrypt_tab(password)
    else:
        need_password()
with tab_dec:
    render_decrypt_tab(password)
with tab_text:
    if password:
        render_text_tab(password)
    else:
        need_password()
with tab_hash:
    render_hash_tab()

# --- 4. THE FOOTER ---
st.divider()
st.markdown(
    '<div class="cv-foot">Winter School Cyber Project 2026 · Built by <b>Tanmay Madan</b> · '
    '<a href="https://github.com/tanmay-madan/CipherVault-Pro">Source on GitHub</a></div>',
    unsafe_allow_html=True,
)
