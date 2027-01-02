"""CipherVault from the command line.

    python cvault.py encrypt report.pdf            -> report.pdf.cvault
    python cvault.py decrypt report.pdf.cvault     -> report.pdf (checks the SHA-256 seal)
    python cvault.py encrypt a.txt b.png -o pack.cvault   (several files -> one bundle)
    python cvault.py inspect report.pdf.cvault     (no password needed)
    python cvault.py hash setup.exe --expect <sha256>
    python cvault.py text-encrypt "meet at 6"      -> CVT2.... token
    python cvault.py text-decrypt CVT2....
    python cvault.py genpass --length 24

The password is asked for interactively (hidden) or read from the
CVAULT_PASSWORD environment variable. It is never taken as an argument,
because arguments end up in shell history and process lists.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

import cipher_core as core

EXIT_OK, EXIT_ERROR, EXIT_MISMATCH = 0, 1, 2


def _password(confirm: bool) -> str:
    env = os.environ.get("CVAULT_PASSWORD")
    if env:
        return env
    pwd = getpass.getpass("Master password: ")
    if not pwd:
        raise SystemExit("error: empty password")
    if confirm and getpass.getpass("Confirm password: ") != pwd:
        raise SystemExit("error: passwords do not match")
    return pwd


def _write(path: Path, data: bytes, force: bool) -> None:
    if path.exists() and not force:
        raise SystemExit(f"error: {path} already exists (use --force to overwrite)")
    path.write_bytes(data)


def cmd_encrypt(args) -> int:
    files = [Path(f) for f in args.files]
    for f in files:
        if not f.is_file():
            raise SystemExit(f"error: {f} is not a file")
    if len(files) == 1:
        data, name, kind = files[0].read_bytes(), files[0].name, "file"
        default_out = files[0].with_name(files[0].name + ".cvault")
    else:
        data = core.zip_files([(f.name, f.read_bytes()) for f in files])
        name, kind = f"CipherVault_bundle_{len(files)}_files.zip", "zip"
        default_out = Path(f"CipherVault_bundle_{len(files)}_files.cvault")
    password = _password(confirm=True)
    score, label, *_ = core.password_strength(password)
    if score < 2:
        print(f"warning: weak password ({label})", file=sys.stderr)
    out = Path(args.output) if args.output else default_out
    _write(out, core.encrypt(data, password, name=name, kind=kind), args.force)
    print(f"encrypted {name} -> {out}")
    print(f"sha256 {core.sha256_hex(data)}")
    return EXIT_OK


def cmd_decrypt(args) -> int:
    src = Path(args.file)
    result = core.decrypt(src.read_bytes(), _password(confirm=False))
    name = result.name or src.name.removeprefix("LOCKED_").removesuffix(".cvault")
    out = Path(args.output) if args.output else src.with_name(Path(name).name)
    if result.hash_ok is False:
        print("error: SHA-256 seal does not match, refusing to write the file", file=sys.stderr)
        return EXIT_MISMATCH
    _write(out, result.data, args.force)
    seal = "verified" if result.hash_ok else "not available (old-format file)"
    print(f"decrypted -> {out}")
    print(f"sha256 {result.actual_hash} (seal {seal})")
    if result.kind == "zip":
        for item, size in core.list_zip(result.data):
            print(f"  {item}  {size:,} bytes")
    return EXIT_OK


def cmd_inspect(args) -> int:
    for key, value in core.inspect(Path(args.file).read_bytes()).items():
        print(f"{key:15} {value}")
    return EXIT_OK


def cmd_hash(args) -> int:
    data = Path(args.file).read_bytes()
    print(f"{core.sha256_hex(data)}  {args.file}")
    if args.expect:
        if core.verify_hash(data, args.expect):
            print("MATCH")
            return EXIT_OK
        print("NO MATCH", file=sys.stderr)
        return EXIT_MISMATCH
    return EXIT_OK


def cmd_text_encrypt(args) -> int:
    message = args.message if args.message is not None else sys.stdin.read()
    print(core.encrypt_text(message, _password(confirm=True)))
    return EXIT_OK


def cmd_text_decrypt(args) -> int:
    token = args.token if args.token is not None else sys.stdin.read()
    print(core.decrypt_text(token, _password(confirm=False)))
    return EXIT_OK


def cmd_genpass(args) -> int:
    print(core.generate_password(args.length, symbols=not args.no_symbols))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cvault", description="Encrypt, decrypt and verify files with CipherVault.")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("encrypt", help="encrypt one file, or several into one bundle")
    e.add_argument("files", nargs="+")
    e.add_argument("-o", "--output")
    e.add_argument("-f", "--force", action="store_true", help="overwrite the output file")
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt", help="decrypt a .cvault file and check its SHA-256 seal")
    d.add_argument("file")
    d.add_argument("-o", "--output")
    d.add_argument("-f", "--force", action="store_true", help="overwrite the output file")
    d.set_defaults(func=cmd_decrypt)

    i = sub.add_parser("inspect", help="show a .cvault file's public header (no password)")
    i.add_argument("file")
    i.set_defaults(func=cmd_inspect)

    h = sub.add_parser("hash", help="print a file's SHA-256, optionally compare it")
    h.add_argument("file")
    h.add_argument("--expect", help="expected SHA-256 (exit code 2 if it differs)")
    h.set_defaults(func=cmd_hash)

    te = sub.add_parser("text-encrypt", help="encrypt a message into a CVT2. token")
    te.add_argument("message", nargs="?", help="message (reads stdin if left out)")
    te.set_defaults(func=cmd_text_encrypt)

    td = sub.add_parser("text-decrypt", help="decrypt a CVT2. token")
    td.add_argument("token", nargs="?", help="token (reads stdin if left out)")
    td.set_defaults(func=cmd_text_decrypt)

    g = sub.add_parser("genpass", help="generate a strong random password")
    g.add_argument("--length", type=int, default=20)
    g.add_argument("--no-symbols", action="store_true")
    g.set_defaults(func=cmd_genpass)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except core.WrongPasswordOrTampered:
        print("error: wrong password, or the file was changed after encryption", file=sys.stderr)
    except (core.CipherVaultError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
