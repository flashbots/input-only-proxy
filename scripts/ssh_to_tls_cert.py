#!/usr/bin/env python3
"""
Convert an OpenSSH ssh-mldsa44-ed25519 private key into the two client
credentials for input-only-proxy.

An ssh-mldsa44-ed25519 key (OpenSSH 10.6+, `ssh-keygen -t mldsa44-ed25519`)
is a hybrid of two keys. Its private part holds two 32-byte seeds:

  - ML-DSA-44 seed (FIPS 204): becomes a self-signed ML-DSA-44 TLS client
    certificate + private key            -> <output_cert>  (PEM)
  - Ed25519 seed: used after the TLS handshake to sign the TLS exporter
    value (the "Ed25519 binding")        -> <output_ed25519> (PKCS#8 PEM)

The derived public keys are checked against the public key in the SSH key
file, so both outputs carry exactly the key material the VM knows from
/etc/searcher_key.

Requires: cryptography >= 48 built with OpenSSL >= 3.5 (pip wheels are),
and for passphrase-protected keys also: bcrypt.
"""

import argparse
import base64
import getpass
import os
import struct
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.x509.oid import NameOID

KEY_TYPE = b"ssh-mldsa44-ed25519"
MLDSA44_PK_LEN = 1312
ED25519_PK_LEN = 32
SEED_LEN = 32
AUTH_MAGIC = b"openssh-key-v1\0"


class KeyError_(Exception):
    pass


def read_string(b, off):
    if off + 4 > len(b):
        raise KeyError_("truncated key file")
    (n,) = struct.unpack(">I", b[off : off + 4])
    off += 4
    if off + n > len(b):
        raise KeyError_("truncated key file")
    return b[off : off + n], off + n


def decrypt_private_section(cipher, kdf, kdfopts, priv, passphrase):
    """Decrypt the private section of an OpenSSH key (bcrypt KDF)."""
    if kdf != b"bcrypt":
        raise KeyError_(f"unsupported KDF {kdf!r}")
    try:
        import bcrypt
    except ImportError:
        raise KeyError_("the key is passphrase-protected: pip install bcrypt")
    salt, off = read_string(kdfopts, 0)
    (rounds,) = struct.unpack(">I", kdfopts[off : off + 4])

    if cipher == b"aes256-ctr":
        material = bcrypt.kdf(passphrase, salt, 32 + 16, rounds, ignore_few_rounds=True)
        dec = Cipher(algorithms.AES(material[:32]), modes.CTR(material[32:])).decryptor()
        return dec.update(priv) + dec.finalize()
    if cipher == b"aes256-gcm@openssh.com":
        material = bcrypt.kdf(passphrase, salt, 32 + 12, rounds, ignore_few_rounds=True)
        # The 16-byte tag follows the encrypted section in the key blob; the
        # caller passes them together.
        body, tag = priv[:-16], priv[-16:]
        dec = Cipher(algorithms.AES(material[:32]), modes.GCM(material[32:], tag)).decryptor()
        return dec.update(body) + dec.finalize()
    raise KeyError_(f"unsupported cipher {cipher.decode(errors='replace')}")


def load_mldsa44_ed25519_key(path, passphrase=None):
    """Return (mldsa_seed, ed25519_seed, public_key_bytes) from an OpenSSH key file."""
    lines = open(path, "r").read().strip().splitlines()
    if not lines or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----":
        raise KeyError_("not an OpenSSH private key file")
    blob = base64.b64decode("".join(l for l in lines if not l.startswith("-----")))
    if not blob.startswith(AUTH_MAGIC):
        raise KeyError_("not an openssh-key-v1 key")

    off = len(AUTH_MAGIC)
    cipher, off = read_string(blob, off)
    kdf, off = read_string(blob, off)
    kdfopts, off = read_string(blob, off)
    (nkeys,) = struct.unpack(">I", blob[off : off + 4])
    off += 4
    if nkeys != 1:
        raise KeyError_(f"expected one key, found {nkeys}")
    public_blob, off = read_string(blob, off)
    priv, off = read_string(blob, off)

    if cipher != b"none":
        if cipher == b"aes256-gcm@openssh.com":
            priv += blob[off : off + 16]
        if passphrase is None:
            passphrase = getpass.getpass(f"Passphrase for {path}: ").encode()
        priv = decrypt_private_section(cipher, kdf, kdfopts, priv, passphrase)

    check1, check2 = struct.unpack(">II", priv[:8])
    if check1 != check2:
        raise KeyError_("wrong passphrase or corrupt key")
    p = 8
    key_type, p = read_string(priv, p)
    if key_type != KEY_TYPE:
        raise KeyError_(
            f"key type is {key_type.decode(errors='replace')}, expected {KEY_TYPE.decode()}"
        )
    pk, p = read_string(priv, p)
    sk, p = read_string(priv, p)
    if len(pk) != MLDSA44_PK_LEN + ED25519_PK_LEN or len(sk) != 2 * SEED_LEN:
        raise KeyError_("unexpected key sizes")

    # The public blob must describe the same key
    t, q = read_string(public_blob, 0)
    pub_pk, q = read_string(public_blob, q)
    if t != KEY_TYPE or pub_pk != pk:
        raise KeyError_("public and private key do not match")

    return sk[:SEED_LEN], sk[SEED_LEN:], pk


def convert(ssh_key_path, output_cert, output_ed25519, passphrase=None, dry_run=False):
    mldsa_seed, ed_seed, pk = load_mldsa44_ed25519_key(ssh_key_path, passphrase)

    mldsa_key = mldsa.MLDSA44PrivateKey.from_seed_bytes(mldsa_seed)
    ed_key = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)

    mldsa_pub = mldsa_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed_pub = ed_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if mldsa_pub != pk[:MLDSA44_PK_LEN] or ed_pub != pk[MLDSA44_PK_LEN:]:
        raise KeyError_("derived public keys do not match the SSH public key")
    print("SSH key is a valid ssh-mldsa44-ed25519 key; derived keys match")
    if dry_run:
        return

    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FlashBox"),
            x509.NameAttribute(NameOID.COMMON_NAME, "searcher-client"),
        ]
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(mldsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .sign(mldsa_key, algorithm=None)
    )

    def write_private(path, data):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)

    write_private(
        output_cert,
        mldsa_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        + cert.public_bytes(Encoding.PEM),
    )
    write_private(
        output_ed25519,
        ed_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
    )
    print(f"Wrote ML-DSA-44 client certificate + key: {output_cert}")
    print(f"Wrote Ed25519 binding key:                 {output_ed25519}")


def main():
    parser = argparse.ArgumentParser(
        description="Convert an ssh-mldsa44-ed25519 private key into input-only-proxy client credentials"
    )
    parser.add_argument("ssh_key", help="SSH private key, e.g. ~/.ssh/id_mldsa44_ed25519")
    parser.add_argument("output_cert", nargs="?", help="ML-DSA-44 certificate + key output, e.g. client-cert.pem")
    parser.add_argument("output_ed25519", nargs="?", help="Ed25519 key output, e.g. client-ed25519.pem")
    parser.add_argument("--dry-run", action="store_true", help="Only validate the SSH key")
    args = parser.parse_args()

    if not args.dry_run and not (args.output_cert and args.output_ed25519):
        parser.error("output_cert and output_ed25519 are required unless --dry-run")

    passphrase = os.environ.get("SSH_KEY_PASSPHRASE")
    try:
        convert(
            os.path.expanduser(args.ssh_key),
            args.output_cert,
            args.output_ed25519,
            passphrase.encode() if passphrase is not None else None,
            args.dry_run,
        )
    except KeyError_ as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
