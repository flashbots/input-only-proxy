#!/usr/bin/env python3
"""
Convert an OpenSSH ssh-mldsa44-ed25519 private key (OpenSSH 10.6+) to a TLS
client certificate. The certificate carries the ML-DSA-44 half of the key,
which the proxy compares with the searcher's public key.

Requires the Python `cryptography` package, version 49.0.0 or later (ML-DSA
certificates; verified with 49.0.0 and 51.0.1).
Only unencrypted keys can be read.
"""

import argparse
import base64
import os
import struct
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.x509.oid import NameOID

KEY_TYPE = b"ssh-mldsa44-ed25519"
MLDSA44_PUBLIC_KEY_LEN = 1312
ED25519_PUBLIC_KEY_LEN = 32
SEED_LEN = 32


class Reader:
    """Reads SSH wire format (RFC 4251) values"""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def uint32(self):
        if len(self.data) - self.pos < 4:
            raise ValueError("truncated key data")
        (v,) = struct.unpack(">I", self.data[self.pos:self.pos + 4])
        self.pos += 4
        return v

    def string(self):
        n = self.uint32()
        if len(self.data) - self.pos < n:
            raise ValueError("truncated key data")
        v = self.data[self.pos:self.pos + n]
        self.pos += n
        return v


def ssh_string(b):
    return struct.pack(">I", len(b)) + b


def load_mldsa44_key(ssh_key_path):
    """Return (ML-DSA-44 private key, comment) from an unencrypted openssh-key-v1 file"""
    with open(ssh_key_path, "r") as f:
        lines = f.read().strip().splitlines()
    if (len(lines) < 3 or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----"
            or lines[-1] != "-----END OPENSSH PRIVATE KEY-----"):
        raise ValueError("not an OpenSSH private key file")
    data = base64.b64decode("".join(lines[1:-1]), validate=True)

    magic = b"openssh-key-v1\0"
    if not data.startswith(magic):
        raise ValueError("not an openssh-key-v1 private key")
    r = Reader(data[len(magic):])
    cipher, _kdf, _kdf_options = r.string(), r.string(), r.string()
    if cipher != b"none":
        raise ValueError(
            "the key is passphrase-protected; use an unencrypted copy, for example:\n"
            f"  cp {ssh_key_path} {ssh_key_path}.plain && ssh-keygen -p -N '' -f {ssh_key_path}.plain")
    if r.uint32() != 1:
        raise ValueError("expected exactly one key in the file")
    public_blob = r.string()

    p = Reader(r.string())
    if p.uint32() != p.uint32():
        raise ValueError("corrupt private key (check values differ)")
    key_type, pk, sk, comment = p.string(), p.string(), p.string(), p.string()
    if key_type != KEY_TYPE:
        raise ValueError(f"key type is {key_type.decode(errors='replace')}, "
                         f"expected {KEY_TYPE.decode()} (ssh-keygen -t mldsa44-ed25519)")
    if public_blob != ssh_string(KEY_TYPE) + ssh_string(pk):
        raise ValueError("public and private key sections do not match")
    if len(pk) != MLDSA44_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN or len(sk) != 2 * SEED_LEN:
        raise ValueError("unexpected key sizes")

    # sk is ML-DSA-44 seed || Ed25519 seed
    private_key = mldsa.MLDSA44PrivateKey.from_seed_bytes(sk[:SEED_LEN])
    public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if public_raw != pk[:MLDSA44_PUBLIC_KEY_LEN]:
        raise ValueError("ML-DSA-44 seed does not match the public key")
    return private_key, comment.decode(errors="replace")


def convert_ssh_to_tls_cert(ssh_key_path, output_path):
    """Convert SSH ssh-mldsa44-ed25519 private key to TLS certificate with private key"""

    print(f"Loading SSH private key from: {ssh_key_path}")
    try:
        private_key, comment = load_mldsa44_key(ssh_key_path)
    except Exception as e:
        print(f"Error loading SSH key: {e}")
        return False

    print("Converting ML-DSA-44 key to PKCS8 format...")
    private_key_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption()
    )

    print("Generating self-signed certificate...")
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FlashBox"),
        x509.NameAttribute(NameOID.COMMON_NAME, "searcher-client"),
    ])
    now = datetime.now(timezone.utc)
    try:
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            now
        ).not_valid_after(
            now + timedelta(days=365)
        ).sign(private_key, algorithm=None)  # ML-DSA doesn't take a hash algorithm
        cert_pem = cert.public_bytes(Encoding.PEM)
    except Exception as e:
        print(f"Error generating certificate: {e}")
        return False

    # Write combined PEM file (private key + certificate), readable by the owner only
    print(f"Writing TLS certificate to: {output_path}")
    try:
        fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(private_key_pem)
            f.write(cert_pem)
    except Exception as e:
        print(f"Error writing output file: {e}")
        return False

    print("Successfully converted SSH key to TLS certificate!")
    print("Certificate contains both private key and certificate.")
    print(f"Key: ML-DSA-44 half of ssh-mldsa44-ed25519 key \"{comment}\"")

    return True


def main():
    parser = argparse.ArgumentParser(
        description="Convert SSH ssh-mldsa44-ed25519 private key to TLS certificate"
    )
    parser.add_argument(
        "ssh_key",
        help="Path to unencrypted SSH ssh-mldsa44-ed25519 private key (e.g., ~/.ssh/id_mldsa44_ed25519)"
    )
    parser.add_argument(
        "output_cert",
        help="Output path for TLS certificate (e.g., client-cert.pem)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate SSH key without creating output file"
    )

    args = parser.parse_args()

    if args.dry_run:
        print("Dry run mode: validating SSH key only...")
        try:
            load_mldsa44_key(args.ssh_key)
            print("✅ SSH key is a valid ssh-mldsa44-ed25519 key")
            return 0
        except Exception as e:
            print(f"❌ Error validating SSH key: {e}")
            return 1

    success = convert_ssh_to_tls_cert(args.ssh_key, args.output_cert)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
