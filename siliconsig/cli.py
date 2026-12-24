"""Command line interface for SiliconSig.

``init`` and ``sign`` call :mod:`siliconsig.tpm` (lazy imports below).
``verify`` and ``tamper-demo`` never import it: verification is pure public-key
math and works on any machine, with no TPM present.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from . import DEFAULT_PCRS, __version__

CHUNK_SIZE = 1024 * 1024
DEFAULT_PGP_USERID = "SiliconSig TPM Key <siliconsig@tpm.invalid>"


def sha256_file(path: Path) -> bytes:
    """Stream a file through SHA-256 and return the 32-byte digest."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.digest()


def file_chunks(path: Path):
    """Yield a file in fixed-size chunks for constant-memory hashing."""
    with path.open("rb") as handle:
        yield from iter(lambda: handle.read(CHUNK_SIZE), b"")


def key_created(state: Path) -> int:
    """Return the key creation time recorded at init as a Unix timestamp."""
    manifest = state / "manifest.json"
    if manifest.is_file():
        import json

        created = json.loads(manifest.read_text()).get("created_utc")
        if created:
            return int(datetime.fromisoformat(created).timestamp())
    return int((state / "public.pem").stat().st_mtime)


def require_signing_state(state: Path) -> str | None:
    """Return an error message if TPM signing artifacts are missing."""
    missing = [
        name
        for name in ("primary.ctx", "key.pub", "key.priv", "public.pem")
        if not (state / name).is_file()
    ]
    if missing:
        return "run 'siliconsig init' first; missing: " + ", ".join(missing)
    return None


def state_dir(args: argparse.Namespace) -> Path:
    """Resolve the artifact directory from a flag or environment variable."""
    value = args.state_dir or os.environ.get("SILICONSIG_STATE", ".siliconsig")
    return Path(value).expanduser()


def resolve_pin(value: str | bool | None) -> str | None:
    """Resolve --pin, prompting when the flag has no value."""
    if value is True:
        return getpass.getpass("TPM key PIN: ") or None
    if value:
        return value
    return os.environ.get("SILICONSIG_PIN") or None


def verify_paths(file_path: Path, sig_path: Path, pub_path: Path) -> bool:
    """Return True only when the signature matches the file.

    The TPM signed SHA-256(file).  ``Prehashed(SHA256)`` tells cryptography
    that the bytes passed in are already a digest, so it does not hash twice.
    """
    public_key = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise TypeError("public.pem must contain an EC public key")

    digest = sha256_file(file_path)
    try:
        public_key.verify(
            sig_path.read_bytes(),
            digest,
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
    except InvalidSignature:
        return False
    return True


def cmd_init(args: argparse.Namespace) -> int:
    from . import tpm

    state = state_dir(args)
    try:
        tpm.initialize(state, args.hierarchy, resolve_pin(args.pin), args.pcrs)
    except (tpm.TpmError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Initialized P-256 signing key under TPM hierarchy '{args.hierarchy}'.")
    if args.pcrs:
        print(f"Key bound to PCRs {args.pcrs}; signing requires matching values.")
    print(f"Artifacts in {state}:")
    names = ["primary.ctx", "key.pub", "key.priv", "public.pem"]
    if args.pcrs:
        names.append("policy.dat")
    for name in names:
        print(f"  {state / name}")
    print("Keep key.priv and primary.ctx: only your TPM can load them.")
    print("Share public.pem freely.")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    from . import tpm

    file_path = Path(args.file).expanduser()
    if not file_path.is_file():
        print(f"error: no such file: {file_path}", file=sys.stderr)
        return 2

    state = state_dir(args)
    error = require_signing_state(state)
    if error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    try:
        signature = tpm.sign_digest(
            state, sha256_file(file_path), resolve_pin(args.pin)
        )
    except (tpm.TpmError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    sig_path = Path(str(file_path) + ".sig")
    sig_path.write_bytes(signature)
    print(f"Signed {file_path} -> {sig_path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    file_path = Path(args.file).expanduser()
    sig_path = Path(args.sig).expanduser()
    pub_path = Path(args.public).expanduser()

    for path in (file_path, sig_path, pub_path):
        if not path.is_file():
            print(f"error: no such file: {path}", file=sys.stderr)
            return 2

    try:
        valid = verify_paths(file_path, sig_path, pub_path)
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if valid:
        print(f"VALID: {sig_path} matches {file_path}")
        return 0
    print(f"INVALID: {sig_path} does not match {file_path}")
    return 1


def cmd_tamper_demo(args: argparse.Namespace) -> int:
    file_path = Path(args.file).expanduser()
    sig_path = Path(str(file_path) + ".sig")
    pub_path = state_dir(args) / "public.pem"

    for path in (file_path, sig_path, pub_path):
        if not path.is_file():
            print(f"error: no such file: {path}", file=sys.stderr)
            return 2

    data = bytearray(file_path.read_bytes())
    if not data:
        print("error: cannot tamper with an empty file", file=sys.stderr)
        return 2
    data[0] ^= 0x01

    tampered = file_path.with_name(f"{file_path.stem}.tampered{file_path.suffix}")
    tampered.write_bytes(data)
    print(f"Tampered copy: {tampered} (flipped byte 0)")
    print("Verifying the original signature against the tampered copy...")

    if verify_paths(tampered, sig_path, pub_path):
        print("error: tampered file unexpectedly verified", file=sys.stderr)
        return 1
    print("INVALID: the one-byte change was detected.")
    print("tamper-demo: OK (verification correctly failed)")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    state = state_dir(args)
    manifest_path = state / "manifest.json"
    if not manifest_path.is_file():
        print(
            f"error: no key manifest in {state}; run 'siliconsig init'", file=sys.stderr
        )
        return 2

    import json

    manifest = json.loads(manifest_path.read_text())
    print(f"State directory: {state}")
    for key in (
        "created_utc",
        "hierarchy",
        "key_algorithm",
        "hash_algorithm",
        "pin_required",
        "pcr_policy",
        "pcr_list",
        "public_key_sha256",
    ):
        print(f"  {key}: {manifest.get(key)}")
    for name in ("primary.ctx", "key.pub", "key.priv", "public.pem"):
        status = "present" if (state / name).is_file() else "MISSING"
        print(f"  {name}: {status}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    state = state_dir(args)
    source = state / "public.pem"
    if not source.is_file():
        print(f"error: no such file: {source}", file=sys.stderr)
        return 2
    destination = Path(args.output).expanduser()
    destination.write_bytes(source.read_bytes())
    print(f"Exported public key to {destination}")
    return 0


def cmd_pgp_export(args: argparse.Namespace) -> int:
    from . import openpgp, tpm

    state = state_dir(args)
    error = require_signing_state(state)
    if error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    def sign_digest(digest: bytes) -> bytes:
        return tpm.sign_digest(state, digest, resolve_pin(args.pin))

    try:
        armored, fp = openpgp.export_public_key(
            (state / "public.pem").read_bytes(),
            args.userid,
            key_created(state),
            sign_digest,
        )
    except (tpm.TpmError, OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output = Path(args.output).expanduser() if args.output else state / "public.asc"
    output.write_text(armored)
    print(f"Exported OpenPGP public key to {output}")
    print(f"Fingerprint: {openpgp.format_fingerprint(fp)}")
    return 0


def cmd_pgp_sign(args: argparse.Namespace) -> int:
    from . import openpgp, tpm

    file_path = Path(args.file).expanduser()
    if not file_path.is_file():
        print(f"error: no such file: {file_path}", file=sys.stderr)
        return 2

    state = state_dir(args)
    error = require_signing_state(state)
    if error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    def sign_digest(digest: bytes) -> bytes:
        return tpm.sign_digest(state, digest, resolve_pin(args.pin))

    try:
        armored = openpgp.detached_signature(
            (state / "public.pem").read_bytes(),
            key_created(state),
            int(datetime.now(timezone.utc).timestamp()),
            sign_digest,
            file_chunks(file_path),
        )
    except (tpm.TpmError, OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output = (
        Path(args.output).expanduser() if args.output else Path(str(file_path) + ".asc")
    )
    output.write_text(armored)
    print(f"Signed {file_path} -> {output}")
    return 0


def cmd_rotate(args: argparse.Namespace) -> int:
    state = state_dir(args)
    if not (state / "manifest.json").is_file():
        print(
            f"error: no key manifest in {state}; run 'siliconsig init'", file=sys.stderr
        )
        return 2

    import shutil

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = state.with_name(f"{state.name}.bak.{stamp}")
    shutil.move(str(state), str(backup))
    print(f"Old key state saved to {backup}")

    return cmd_init(
        argparse.Namespace(
            state_dir=str(state),
            hierarchy=args.hierarchy,
            pin=args.pin,
            pcrs=args.pcrs,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="siliconsig",
        description="TPM 2.0-backed digital signatures with offline verification.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    init_parser = commands.add_parser("init", help="create a TPM signing key")
    init_parser.add_argument(
        "--state-dir",
        help="artifact directory (default: .siliconsig or $SILICONSIG_STATE)",
    )
    init_parser.add_argument(
        "--hierarchy",
        choices=("o", "e"),
        default="o",
        help="TPM hierarchy: o=owner (default), e=endorsement",
    )
    init_parser.add_argument(
        "--pin",
        nargs="?",
        const=True,
        default=None,
        help="PIN for the key; omit the value to be prompted",
    )
    init_parser.add_argument(
        "--pcrs",
        nargs="?",
        const=DEFAULT_PCRS,
        default=None,
        metavar="LIST",
        help=f"bind key to PCRs (default list: {DEFAULT_PCRS})",
    )
    init_parser.set_defaults(func=cmd_init)

    sign_parser = commands.add_parser("sign", help="sign a file inside the TPM")
    sign_parser.add_argument("file")
    sign_parser.add_argument("--state-dir", help="artifact directory")
    sign_parser.add_argument(
        "--pin",
        nargs="?",
        const=True,
        default=None,
        help="PIN for the key; omit the value to be prompted",
    )
    sign_parser.set_defaults(func=cmd_sign)

    verify_parser = commands.add_parser(
        "verify", help="verify with only the public key"
    )
    verify_parser.add_argument("file")
    verify_parser.add_argument("sig")
    verify_parser.add_argument("public")
    verify_parser.set_defaults(func=cmd_verify)

    tamper_parser = commands.add_parser(
        "tamper-demo", help="flip one byte and prove verification fails"
    )
    tamper_parser.add_argument("file")
    tamper_parser.add_argument("--state-dir", help="artifact directory")
    tamper_parser.set_defaults(func=cmd_tamper_demo)

    list_parser = commands.add_parser("list", help="show key metadata and artifacts")
    list_parser.add_argument("--state-dir", help="artifact directory")
    list_parser.set_defaults(func=cmd_list)

    export_parser = commands.add_parser("export", help="copy public.pem somewhere")
    export_parser.add_argument("output")
    export_parser.add_argument("--state-dir", help="artifact directory")
    export_parser.set_defaults(func=cmd_export)

    pgp_export_parser = commands.add_parser(
        "pgp-export", help="export the TPM key as an OpenPGP public key"
    )
    pgp_export_parser.add_argument("--state-dir", help="artifact directory")
    pgp_export_parser.add_argument(
        "--userid",
        default=DEFAULT_PGP_USERID,
        help="OpenPGP User ID, for example 'Your Name <you@example.com>'",
    )
    pgp_export_parser.add_argument(
        "-o", "--output", help="output .asc file (default: STATE/public.asc)"
    )
    pgp_export_parser.add_argument(
        "--pin",
        nargs="?",
        const=True,
        default=None,
        help="PIN for the key; omit the value to be prompted",
    )
    pgp_export_parser.set_defaults(func=cmd_pgp_export)

    pgp_sign_parser = commands.add_parser(
        "pgp-sign", help="create an OpenPGP detached signature inside the TPM"
    )
    pgp_sign_parser.add_argument("file")
    pgp_sign_parser.add_argument("--state-dir", help="artifact directory")
    pgp_sign_parser.add_argument(
        "-o", "--output", help="output .asc file (default: FILE.asc)"
    )
    pgp_sign_parser.add_argument(
        "--pin",
        nargs="?",
        const=True,
        default=None,
        help="PIN for the key; omit the value to be prompted",
    )
    pgp_sign_parser.set_defaults(func=cmd_pgp_sign)

    rotate_parser = commands.add_parser(
        "rotate", help="back up the key and create a new one"
    )
    rotate_parser.add_argument("--state-dir", help="artifact directory")
    rotate_parser.add_argument(
        "--hierarchy",
        choices=("o", "e"),
        default="o",
    )
    rotate_parser.add_argument(
        "--pin",
        nargs="?",
        const=True,
        default=None,
    )
    rotate_parser.add_argument(
        "--pcrs",
        nargs="?",
        const=DEFAULT_PCRS,
        default=None,
        metavar="LIST",
    )
    rotate_parser.set_defaults(func=cmd_rotate)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
