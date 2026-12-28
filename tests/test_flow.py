"""Tests for signing, offline verification and tamper rejection.

By default the tests start their own swtpm simulator. Set
``SILICONSIG_TEST_TCTI=device:/dev/tpmrm0`` to run them against a real TPM.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from siliconsig.cli import main, verify_paths


def test_verify_paths_without_a_tpm(tmp_path: Path) -> None:
    """Verification is pure public-key math: no tpm2-tools involved."""
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path = tmp_path / "public.pem"
    pub_path.write_bytes(pem)

    message = tmp_path / "message.txt"
    message.write_bytes(b"offline verification\n")
    digest = hashlib.sha256(message.read_bytes()).digest()
    signature = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    sig_path = tmp_path / "message.sig"
    sig_path.write_bytes(signature)
    assert verify_paths(message, sig_path, pub_path) is True

    message.write_bytes(b"offline verifikation\n")
    assert verify_paths(message, sig_path, pub_path) is False


def _free_port_pair() -> tuple[int, int]:
    """The swtpm TCTI expects the control port to be the server port + 1."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as handle:
            handle.bind(("127.0.0.1", 0))
            port = handle.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as handle:
            try:
                handle.bind(("127.0.0.1", port + 1))
            except OSError:
                continue
            return port, port + 1


@contextmanager
def _swtpm_env(state: Path, *, allow_override: bool) -> Iterator[str]:
    """Set TPM2TOOLS_TCTI to a supplied TPM or a fresh local swtpm."""
    if shutil.which("tpm2_createprimary") is None:
        pytest.skip("tpm2-tools is not installed")

    previous = os.environ.get("TPM2TOOLS_TCTI")
    override = os.environ.get("SILICONSIG_TEST_TCTI")

    if override:
        if not allow_override:
            pytest.skip("this test needs its own swtpm instance")
        os.environ["TPM2TOOLS_TCTI"] = override
        try:
            yield override
        finally:
            if previous is None:
                os.environ.pop("TPM2TOOLS_TCTI", None)
            else:
                os.environ["TPM2TOOLS_TCTI"] = previous
        return

    if shutil.which("swtpm") is None:
        pytest.skip("swtpm is not installed")

    port, control = _free_port_pair()
    state.mkdir(parents=True, exist_ok=True)
    process = subprocess.Popen(
        [
            "swtpm",
            "socket",
            "--tpmstate",
            f"dir={state}",
            "--ctrl",
            f"type=tcp,port={control}",
            "--server",
            f"type=tcp,port={port}",
            "--flags",
            "not-need-init",
            "--tpm2",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    tcti = f"swtpm:host=127.0.0.1,port={port}"
    os.environ["TPM2TOOLS_TCTI"] = tcti

    try:
        environment = os.environ.copy()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            probe = subprocess.run(
                ["tpm2_startup", "-c"],
                check=False,
                env=environment,
                text=True,
                capture_output=True,
            )
            if probe.returncode == 0:
                break
            time.sleep(0.1)
        else:
            pytest.fail("swtpm did not become ready")

        yield tcti
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        if previous is None:
            os.environ.pop("TPM2TOOLS_TCTI", None)
        else:
            os.environ["TPM2TOOLS_TCTI"] = previous


@pytest.fixture(scope="module")
def tpm_env(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """Provide a working TCTI, starting swtpm unless one is supplied."""
    with _swtpm_env(tmp_path_factory.mktemp("swtpm"), allow_override=True) as tcti:
        yield tcti


@pytest.fixture
def fresh_swtpm(tmp_path: Path) -> Iterator[str]:
    """Provide an isolated simulator whose PCRs can be changed safely."""
    with _swtpm_env(tmp_path / "swtpm", allow_override=False) as tcti:
        yield tcti


@pytest.fixture(scope="module")
def signed(tmp_path_factory: pytest.TempPathFactory, tpm_env: str) -> SimpleNamespace:
    """Initialise a key and sign one file using the configured TPM."""
    root = tmp_path_factory.mktemp("signed")
    state = root / "state"
    message = root / "sample.txt"
    message.write_text("SiliconSig test message\n")

    assert main(["init", "--state-dir", str(state)]) == 0
    assert main(["sign", str(message), "--state-dir", str(state)]) == 0

    return SimpleNamespace(
        root=root,
        state=state,
        message=message,
        signature=Path(str(message) + ".sig"),
        public=state / "public.pem",
    )


def test_valid_signature_verifies(signed: SimpleNamespace) -> None:
    assert (
        main(
            [
                "verify",
                str(signed.message),
                str(signed.signature),
                str(signed.public),
            ]
        )
        == 0
    )


def test_verification_ignores_the_tcti(signed: SimpleNamespace, monkeypatch) -> None:
    """A broken TPM configuration cannot affect verification."""
    monkeypatch.setenv("TPM2TOOLS_TCTI", "device:/does/not/exist")
    assert (
        main(
            [
                "verify",
                str(signed.message),
                str(signed.signature),
                str(signed.public),
            ]
        )
        == 0
    )


def test_openssl_verifies_the_signature(signed: SimpleNamespace) -> None:
    """A second implementation accepts the TPM-produced DER signature."""
    result = subprocess.run(
        [
            "openssl",
            "dgst",
            "-verify",
            str(signed.public),
            "-sha256",
            "-signature",
            str(signed.signature),
            str(signed.message),
        ],
        check=False,
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr


def test_tampered_file_is_rejected(signed: SimpleNamespace) -> None:
    data = bytearray(signed.message.read_bytes())
    data[0] ^= 0x01
    tampered = signed.root / "tampered.txt"
    tampered.write_bytes(data)

    assert (
        main(
            [
                "verify",
                str(tampered),
                str(signed.signature),
                str(signed.public),
            ]
        )
        == 1
    )


def test_tamper_demo_command(signed: SimpleNamespace) -> None:
    assert (
        main(
            [
                "tamper-demo",
                str(signed.message),
                "--state-dir",
                str(signed.state),
            ]
        )
        == 0
    )


def test_key_lifecycle(tmp_path: Path, tpm_env: str) -> None:
    """Manifest, export and rotate work without breaking the key flow."""
    state = tmp_path / "lifecycle-state"
    assert main(["init", "--state-dir", str(state)]) == 0
    assert main(["list", "--state-dir", str(state)]) == 0

    exported = tmp_path / "shared.pem"
    assert main(["export", str(exported), "--state-dir", str(state)]) == 0
    assert exported.read_bytes() == (state / "public.pem").read_bytes()

    old_public = (state / "public.pem").read_bytes()
    assert main(["rotate", "--state-dir", str(state)]) == 0
    assert (state / "public.pem").read_bytes() != old_public
    assert list(tmp_path.glob("lifecycle-state.bak.*"))


def test_pin_protected_key(tmp_path: Path, tpm_env: str) -> None:
    """A PIN set at init is enforced at sign time."""
    state = tmp_path / "pin-state"
    message = tmp_path / "pin-message.txt"
    message.write_text("PIN protected\n")

    assert (
        main(
            [
                "init",
                "--state-dir",
                str(state),
                "--pin",
                "course-demo-pin",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "sign",
                str(message),
                "--state-dir",
                str(state),
                "--pin",
                "wrong-pin",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "sign",
                str(message),
                "--state-dir",
                str(state),
                "--pin",
                "course-demo-pin",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "verify",
                str(message),
                str(Path(str(message) + ".sig")),
                str(state / "public.pem"),
            ]
        )
        == 0
    )


def test_pcr_policy_binding(tmp_path: Path, fresh_swtpm: str) -> None:
    """A PCR-bound key signs only while the selected PCRs are unchanged."""
    state = tmp_path / "pcr-state"
    message = tmp_path / "pcr-message.txt"
    message.write_text("PCR protected\n")

    assert main(["init", "--state-dir", str(state), "--pcrs", "sha256:0"]) == 0
    assert (state / "policy.dat").is_file()
    assert main(["sign", str(message), "--state-dir", str(state)]) == 0

    signature = Path(str(message) + ".sig")
    assert (
        main(["verify", str(message), str(signature), str(state / "public.pem")]) == 0
    )

    subprocess.run(
        ["tpm2_pcrextend", "0:sha256=" + "01" * 32],
        check=True,
        env=os.environ.copy(),
        capture_output=True,
    )
    assert main(["sign", str(message), "--state-dir", str(state)]) == 1


def test_combined_pin_and_pcr_policy(tmp_path: Path, fresh_swtpm: str) -> None:
    """A key with both PIN and PCR protection requires both at signing time."""
    state = tmp_path / "combined-state"
    message = tmp_path / "combined-message.txt"
    message.write_text("PIN and PCR protected\n")
    signature = Path(str(message) + ".sig")

    assert (
        main(
            [
                "init",
                "--state-dir",
                str(state),
                "--pin",
                "combined-pin",
                "--pcrs",
                "sha256:0",
            ]
        )
        == 0
    )
    assert (state / "policy.dat").is_file()
    manifest = (state / "manifest.json").read_text()
    assert '"pin_required": true' in manifest
    assert '"pcr_policy": true' in manifest

    assert (
        main(["sign", str(message), "--state-dir", str(state), "--pin", "combined-pin"])
        == 0
    )
    assert (
        main(["verify", str(message), str(signature), str(state / "public.pem")]) == 0
    )

    # Changing a PCR blocks signing even with the right PIN.
    subprocess.run(
        ["tpm2_pcrextend", "0:sha256=" + "02" * 32],
        check=True,
        env=os.environ.copy(),
        capture_output=True,
    )
    assert (
        main(["sign", str(message), "--state-dir", str(state), "--pin", "combined-pin"])
        == 1
    )

    # A separate key state checks the PIN half without DA lockout interference.
    pin_state = tmp_path / "pin-check-state"
    assert (
        main(
            [
                "init",
                "--state-dir",
                str(pin_state),
                "--pin",
                "combined-pin",
                "--pcrs",
                "sha256:0",
            ]
        )
        == 0
    )
    assert (
        main(
            ["sign", str(message), "--state-dir", str(pin_state), "--pin", "wrong-pin"]
        )
        == 1
    )
    assert (
        main(
            [
                "sign",
                str(message),
                "--state-dir",
                str(pin_state),
                "--pin",
                "combined-pin",
            ]
        )
        == 0
    )


def test_signature_is_randomized(signed: SimpleNamespace) -> None:
    """ECDSA uses a fresh nonce per signature, so the bytes change."""
    assert (
        main(
            [
                "sign",
                str(signed.message),
                "--state-dir",
                str(signed.state),
            ]
        )
        == 0
    )
    first = signed.signature.read_bytes()

    assert (
        main(
            [
                "sign",
                str(signed.message),
                "--state-dir",
                str(signed.state),
            ]
        )
        == 0
    )
    second = signed.signature.read_bytes()
    assert first != second
    assert (
        main(
            [
                "verify",
                str(signed.message),
                str(signed.signature),
                str(signed.public),
            ]
        )
        == 0
    )


def test_openpgp_export_and_detached_signature(
    signed: SimpleNamespace, tmp_path: Path
) -> None:
    """GnuPG imports the exported key and verifies detached TPM signatures."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed")

    gnupg = tmp_path / "gnupg"
    gnupg.mkdir(mode=0o700)
    public_asc = tmp_path / "public.asc"
    signature_asc = tmp_path / "message.asc"
    userid = "SiliconSig Test <test@example.invalid>"

    assert (
        main(
            [
                "pgp-export",
                "--state-dir",
                str(signed.state),
                "--userid",
                userid,
                "-o",
                str(public_asc),
            ]
        )
        == 0
    )
    assert public_asc.read_text().startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")

    imported = subprocess.run(
        ["gpg", "--homedir", str(gnupg), "--batch", "--import", str(public_asc)],
        check=False,
        text=True,
        capture_output=True,
    )
    assert imported.returncode == 0, imported.stderr
    assert "public key" in imported.stderr

    assert (
        main(
            [
                "pgp-sign",
                str(signed.message),
                "--state-dir",
                str(signed.state),
                "-o",
                str(signature_asc),
            ]
        )
        == 0
    )
    assert signature_asc.read_text().startswith("-----BEGIN PGP SIGNATURE-----")

    verified = subprocess.run(
        [
            "gpg",
            "--homedir",
            str(gnupg),
            "--verify",
            str(signature_asc),
            str(signed.message),
        ],
        check=False,
        text=True,
        capture_output=True,
    )
    assert verified.returncode == 0, verified.stderr
    assert "Good signature" in verified.stderr

    tampered = signed.root / "pgp-tampered.txt"
    data = bytearray(signed.message.read_bytes())
    data[0] ^= 0x01
    tampered.write_bytes(data)
    rejected = subprocess.run(
        ["gpg", "--homedir", str(gnupg), "--verify", str(signature_asc), str(tampered)],
        check=False,
        text=True,
        capture_output=True,
    )
    assert rejected.returncode != 0
