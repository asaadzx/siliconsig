"""Thin wrappers around ``tpm2-tools``.

This is the only module that talks to the TPM.  Hashing and verification live
in :mod:`siliconsig.cli`, so ``verify`` needs no TPM at all.  The default TCTI
is a local swtpm simulator; set ``TPM2TOOLS_TCTI=device:/dev/tpmrm0`` for a
real hardware TPM.

What lives where
----------------
Inside the TPM:
    * the primary key (derived from the TPM seed, never exported),
    * the P-256 signing private key (created inside the TPM),
    * the ECDSA nonce used for each signature.

On disk (all inside the state directory):
    * ``primary.ctx`` - a TPM-saved context of the primary key,
    * ``key.pub``     - the public area of the signing key (TPM format),
    * ``key.priv``    - the private area, encrypted by the primary key,
    * ``public.pem``  - the public key in PEM form, safe to distribute,
    * ``policy.dat``  - the PCR policy digest, only when ``--pcrs`` is used.

``key.priv`` is useless without the same TPM.  A plaintext private key is
never written to disk or returned to Python.  A PCR-bound key additionally
needs a policy session in ``sign``; changing any selected PCR blocks signing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

DEFAULT_TCTI = "swtpm:host=127.0.0.1,port=2321"

KEY_ATTRIBUTES = "sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth"
POLICY_ATTRIBUTES = "sign|fixedtpm|fixedparent|sensitivedataorigin|adminwithpolicy"
PCR_LIST_PATTERN = re.compile(r"sha256:\d+(?:,\d+)*")


class TpmError(RuntimeError):
    """A ``tpm2-tools`` command failed or is unavailable."""


def tcti() -> str:
    """Return the TCTI string used for every subprocess call.

    Defaults to the local swtpm simulator.  Set ``TPM2TOOLS_TCTI`` to
    ``device:/dev/tpmrm0`` to use a real TPM instead.
    """
    return os.environ.get("TPM2TOOLS_TCTI", DEFAULT_TCTI)


def _run(args: list[str]) -> None:
    tool = args[0]
    if shutil.which(tool) is None:
        raise TpmError(
            f"'{tool}' was not found. Install tpm2-tools "
            "(for example: sudo apt install tpm2-tools)."
        )

    env = os.environ.copy()
    env["TPM2TOOLS_TCTI"] = tcti()
    result = subprocess.run(args, check=False, env=env, text=True, capture_output=True)

    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        if "Permission denied" in detail:
            detail += (
                "\nHint: add your user to the tss group: "
                "sudo usermod -aG tss $USER (then log out and back in)."
            )
        raise TpmError(f"{tool} failed with exit code {result.returncode}: {detail}")


def startup() -> None:
    """Startup a fresh swtpm. A real TPM is started by firmware instead."""
    _run(["tpm2_startup", "-Q", "-c"])


def flush_transient() -> None:
    """Free transient object slots.

    A TPM has only a few transient slots. ``createprimary``, ``create`` and
    ``load`` each leave an object loaded, so operations flush before loading.
    Saved context files stay valid after a flush and can be reloaded.
    """
    _run(["tpm2_flushcontext", "-Q", "-t"])


def flush_sessions() -> None:
    """Free loaded policy sessions created for PCR authorization."""
    _run(["tpm2_flushcontext", "-Q", "-l"])


def _auth(pin: str | None) -> list[str]:
    """Format an authorization value without putting plaintext in argv."""
    return [] if not pin else ["-p", f"hex:{pin.encode('utf-8').hex()}"]


def _check_pcrs(pcrs: str | None) -> None:
    """Reject malformed PCR lists before handing them to tpm2-tools."""
    if pcrs and not PCR_LIST_PATTERN.fullmatch(pcrs):
        raise TpmError(
            f"invalid PCR list {pcrs!r}; use 'sha256:0,1,2' style (one bank)"
        )


def initialize(
    state: Path,
    hierarchy: str,
    pin: str | None = None,
    pcrs: str | None = None,
) -> None:
    """Create the primary key and its P-256/ECDSA signing child.

    ``pcrs`` binds the key to the current values of those PCRs.  With a PCR
    policy the key has no PIN authorization: the policy session is its only
    authorization path.  tpm2-tools 5.7 cannot merge a PIN policy into the PCR
    policy, so combining the two is rejected instead of silently dropping one.
    """
    _check_pcrs(pcrs)
    if pin and pcrs:
        raise TpmError("a PIN and a PCR policy cannot be used on the same key")

    state.mkdir(parents=True, exist_ok=True)

    primary = state / "primary.ctx"
    public_blob = state / "key.pub"
    private_blob = state / "key.priv"
    public_pem = state / "public.pem"
    policy_file = state / "policy.dat"

    flush_transient()
    _run(
        [
            "tpm2_createprimary",
            "-Q",
            "-C",
            hierarchy,
            "-g",
            "sha256",
            "-G",
            "ecc256",
            "-c",
            str(primary),
        ]
    )

    if pcrs:
        # Read the current PCR values once and freeze them into a policy digest.
        _run(
            [
                "tpm2_createpolicy",
                "--policy-pcr",
                "-l",
                pcrs,
                "-L",
                str(policy_file),
            ]
        )

    flush_transient()
    _run(
        [
            "tpm2_create",
            "-Q",
            "-C",
            str(primary),
            "-G",
            "ecc256:ecdsa",
            "-g",
            "sha256",
            "-a",
            POLICY_ATTRIBUTES if pcrs else KEY_ATTRIBUTES,
            *(["-L", str(policy_file)] if pcrs else []),
            *_auth(pin),
            "-u",
            str(public_blob),
            "-r",
            str(private_blob),
        ]
    )

    # readpublic needs a loaded key context. Keep it in a temporary directory
    # so the state directory only holds the four durable artifacts.
    with tempfile.TemporaryDirectory(prefix="siliconsig-init-") as temp:
        key_context = Path(temp) / "key.ctx"
        flush_transient()
        _run(
            [
                "tpm2_load",
                "-Q",
                "-C",
                str(primary),
                "-u",
                str(public_blob),
                "-r",
                str(private_blob),
                "-c",
                str(key_context),
            ]
        )
        _run(
            [
                "tpm2_readpublic",
                "-Q",
                "-c",
                str(key_context),
                "-f",
                "pem",
                "-o",
                str(public_pem),
            ]
        )

    flush_transient()
    os.chmod(primary, 0o600)
    os.chmod(private_blob, 0o600)

    manifest = {
        "version": __version__,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hierarchy": hierarchy,
        "key_algorithm": "ecc256:ecdsa",
        "hash_algorithm": "sha256",
        "pin_required": bool(pin),
        "pcr_policy": bool(pcrs),
        "pcr_list": pcrs,
        "public_key_sha256": hashlib.sha256(public_pem.read_bytes()).hexdigest(),
    }
    (state / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def _pcr_list_from_manifest(state: Path) -> str | None:
    """Return the PCR list recorded at init, if this key is PCR-bound."""
    manifest_path = state / "manifest.json"
    if not manifest_path.is_file():
        return None
    manifest = json.loads(manifest_path.read_text())
    if not manifest.get("pcr_policy"):
        return None
    pcrs = manifest.get("pcr_list")
    if not pcrs:
        raise TpmError("manifest has a PCR policy but no PCR list")
    _check_pcrs(pcrs)
    return pcrs


def sign_digest(state: Path, digest: bytes, pin: str | None = None) -> bytes:
    """Sign a 32-byte SHA-256 digest inside the TPM; return DER signature."""
    pcrs = _pcr_list_from_manifest(state)

    with tempfile.TemporaryDirectory(prefix="siliconsig-sign-") as temp:
        digest_file = Path(temp) / "digest.bin"
        key_context = Path(temp) / "key.ctx"
        session_context = Path(temp) / "session.ctx"
        signature_file = Path(temp) / "sig.bin"
        digest_file.write_bytes(digest)

        flush_transient()
        if pcrs:
            flush_sessions()
        _run(
            [
                "tpm2_load",
                "-Q",
                "-C",
                str(state / "primary.ctx"),
                "-u",
                str(state / "key.pub"),
                "-r",
                str(state / "key.priv"),
                "-c",
                str(key_context),
            ]
        )

        if pcrs:
            # A policy session proves the current PCRs match those at init.
            _run(
                [
                    "tpm2_startauthsession",
                    "--policy-session",
                    "-S",
                    str(session_context),
                ]
            )
            _run(["tpm2_policypcr", "-S", str(session_context), "-l", pcrs])

        try:
            _run(
                [
                    "tpm2_sign",
                    "-Q",
                    "-c",
                    str(key_context),
                    "-g",
                    "sha256",
                    "-d",
                    *(["-p", f"session:{session_context}"] if pcrs else _auth(pin)),
                    "-f",
                    "plain",
                    "-o",
                    str(signature_file),
                    str(digest_file),
                ]
            )
            return signature_file.read_bytes()
        finally:
            if pcrs:
                flush_sessions()
            flush_transient()
