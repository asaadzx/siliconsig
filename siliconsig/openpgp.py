"""OpenPGP packets for the TPM-backed P-256 key (RFC 4880 and RFC 6637).

This module encodes an ECDSA P-256 public key as an armored OpenPGP public key
block and creates detached OpenPGP signatures.  Signing still happens inside
the TPM: callers pass a ``sign_digest`` callable that receives the 32-byte
OpenPGP digest and returns a DER ECDSA signature from
:func:`siliconsig.tpm.sign_digest`.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from collections.abc import Callable, Iterable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

P256_OID = bytes.fromhex("2A8648CE3D030107")
ECDSA_ALGO = 19
SHA256_ALGO = 8
SIG_BINARY = 0x00
SIG_CERTIFY = 0x13
KEY_FLAG_SIGN_CERTIFY = 0x03

CRC24_INIT = 0xB704CE
CRC24_POLY = 0x1864CFB

CHUNK_SIZE = 1024 * 1024


def packet(tag: int, body: bytes) -> bytes:
    """Encode an OpenPGP packet with a new-format header (RFC 4880 4.2.2)."""
    length = len(body)
    if length < 192:
        size = bytes([length])
    elif length < 8384:
        adjusted = length - 192
        size = bytes([(adjusted >> 8) + 192, adjusted & 0xFF])
    else:
        size = b"\xff" + struct.pack(">I", length)
    return bytes([0xC0 | tag]) + size + body


def _mpi(value: int) -> bytes:
    """Encode a non-negative integer as an OpenPGP multiprecision integer."""
    if value < 0:
        raise ValueError("MPI must be non-negative")
    bits = value.bit_length()
    octets = (bits + 7) // 8 or 1
    return struct.pack(">H", bits) + value.to_bytes(octets, "big")


def _subpacket(kind: int, data: bytes) -> bytes:
    """Encode a signature subpacket with a one- or two-octet length."""
    size = len(data) + 1
    if size < 192:
        header = bytes([size])
    else:
        adjusted = size - 192
        header = bytes([(adjusted >> 8) + 192, adjusted & 0xFF])
    return header + bytes([kind]) + data


def _crc24(data: bytes) -> bytes:
    """Compute the RFC 4880 6.1 CRC-24 used by ASCII armor."""
    crc = CRC24_INIT
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= CRC24_POLY
    return (crc & 0xFFFFFF).to_bytes(3, "big")


def armor(block_type: str, data: bytes) -> str:
    """Return an ASCII-armored OpenPGP block."""
    encoded = base64.b64encode(data).decode("ascii")
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    lines.append("=" + base64.b64encode(_crc24(data)).decode("ascii"))
    return (
        f"-----BEGIN {block_type}-----\n\n"
        + "\n".join(lines)
        + f"\n-----END {block_type}-----\n"
    )


def public_key_body(public_pem: bytes, created: int) -> bytes:
    """Build version 4 public-key packet body for an ECDSA P-256 key."""
    key = serialization.load_pem_public_key(public_pem)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise TypeError("public.pem must contain an EC P-256 public key")

    numbers = key.public_numbers()
    point = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    return (
        b"\x04"
        + struct.pack(">I", created)
        + bytes([ECDSA_ALGO])
        + bytes([len(P256_OID)])
        + P256_OID
        + _mpi(int.from_bytes(point, "big"))
    )


def fingerprint(key_body: bytes) -> bytes:
    """Return the RFC 4880 12.2 version 4 fingerprint (20 bytes)."""
    return hashlib.sha1(b"\x99" + struct.pack(">H", len(key_body)) + key_body).digest()


def format_fingerprint(fingerprint_bytes: bytes) -> str:
    """Format a 20-byte fingerprint as upper-case groups of four hex digits."""
    text = fingerprint_bytes.hex().upper()
    return " ".join(text[i : i + 4] for i in range(0, len(text), 4))


def signature_packet(
    *,
    sig_type: int,
    created: int,
    issuer: bytes,
    sign_digest: Callable[[bytes], bytes],
    data: bytes | Iterable[bytes],
) -> bytes:
    """Build a version 4 ECDSA/SHA-256 signature packet.

    ``data`` may be an iterable of chunks so large files are hashed in
    constant memory, matching the rest of SiliconSig.
    """
    hashed = _subpacket(33, b"\x04" + issuer) + _subpacket(
        2, struct.pack(">I", created)
    )
    if sig_type == SIG_CERTIFY:
        hashed += _subpacket(27, bytes([KEY_FLAG_SIGN_CERTIFY]))
    unhashed = _subpacket(16, issuer[-8:])

    prefix = (
        b"\x04"
        + bytes([sig_type, ECDSA_ALGO, SHA256_ALGO])
        + struct.pack(">H", len(hashed))
        + hashed
    )
    hasher = hashlib.sha256()
    chunks = (data,) if isinstance(data, bytes) else data
    for chunk in chunks:
        hasher.update(chunk)
    hasher.update(prefix)
    hasher.update(b"\x04\xff" + struct.pack(">I", len(prefix)))
    digest = hasher.digest()

    r, s = utils.decode_dss_signature(sign_digest(digest))
    body = (
        prefix
        + struct.pack(">H", len(unhashed))
        + unhashed
        + digest[:2]
        + _mpi(r)
        + _mpi(s)
    )
    return packet(2, body)


def export_public_key(
    public_pem: bytes,
    userid: str,
    created: int,
    sign_digest: Callable[[bytes], bytes],
) -> tuple[str, bytes]:
    """Return (armored OpenPGP public key, 20-byte fingerprint)."""
    key_body = public_key_body(public_pem, created)
    key_packet = packet(6, key_body)
    uid_packet = packet(13, userid.encode("utf-8"))
    issuer = fingerprint(key_body)

    uid = userid.encode("utf-8")
    certification_data = (
        b"\x99"
        + struct.pack(">H", len(key_body))
        + key_body
        + b"\xb4"
        + struct.pack(">I", len(uid))
        + uid
    )
    certification = signature_packet(
        sig_type=SIG_CERTIFY,
        created=created,
        issuer=issuer,
        sign_digest=sign_digest,
        data=certification_data,
    )
    return (
        armor("PGP PUBLIC KEY BLOCK", key_packet + uid_packet + certification),
        issuer,
    )


def detached_signature(
    public_pem: bytes,
    key_created: int,
    created: int,
    sign_digest: Callable[[bytes], bytes],
    data: bytes | Iterable[bytes],
) -> str:
    """Return an armored binary detached OpenPGP signature."""
    issuer = fingerprint(public_key_body(public_pem, key_created))
    signature = signature_packet(
        sig_type=SIG_BINARY,
        created=created,
        issuer=issuer,
        sign_digest=sign_digest,
        data=data,
    )
    return armor("PGP SIGNATURE", signature)
