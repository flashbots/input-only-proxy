# Input Only Proxy

A unidirectional TCP to Unix socket proxy with post-quantum TLS and hybrid ML-DSA-44 + Ed25519 authentication for TDX environments.

## Overview

This proxy allows authenticated clients to stream data into a container through a Unix socket. It provides:

- **Post-quantum TLS 1.3**: X25519MLKEM768 key exchange only, ML-DSA certificates
- **Hybrid authentication** with the searcher's existing `ssh-mldsa44-ed25519` SSH key: ML-DSA-44 in the TLS handshake, then an Ed25519 signature bound to the TLS session. Both must verify.
- **Unidirectional data flow** (TCP client → Unix socket only)
- **Support for large data transfers** (multi-GB streaming)
- **Timing attack prevention** via unbounded buffering

## Protocol

```mermaid
sequenceDiagram
    participant C as TLS Client
    participant P as TLS Proxy
    participant U as Unix Socket
    participant Co as Container

    Note over C,P: TLS 1.3 handshake, X25519MLKEM768 only
    C->>P: TLS Connect (port 27018)
    P->>C: Server Certificate (self-signed ML-DSA-65, pinned by client)
    C->>P: Client Certificate (ML-DSA-44 key from the SSH key)
    P->>P: Cert key == ML-DSA-44 half of /etc/searcher_key?
    alt Mismatch
        P->>C: TLS Alert: AccessDenied
    end
    Note over C,P: Ed25519 binding
    C->>P: 64-byte Ed25519 signature over TLS exporter value
    P->>P: Verify with Ed25519 half of /etc/searcher_key
    alt Invalid or missing within 10 s
        P--xC: Close connection (nothing forwarded)
    end

    Note over C,Co: Encrypted Data Transfer (Timing Isolated)
    C->>P: Stream encrypted data
    P->>P: Decrypt & buffer in channel
    P->>U: Forward plaintext
    U->>Co: Deliver to container

    C--xP: TLS close
```

## Authentication

The searcher key in `/etc/searcher_key` is an OpenSSH `ssh-mldsa44-ed25519` public key (OpenSSH 10.6+): an ML-DSA-44 public key (1312 bytes) followed by an Ed25519 public key (32 bytes). Its private key holds a 32-byte ML-DSA-44 seed and a 32-byte Ed25519 seed. No other key type is accepted.

TLS cannot carry this composite signature, so the proxy checks the two halves separately, and a client must pass both:

1. **ML-DSA-44 client certificate.** The certificate's public key (OID `2.16.840.1.101.3.4.3.17`) must equal the ML-DSA-44 half of the searcher key, and the TLS 1.3 handshake signature must be `mldsa44` (`0x0904`).
2. **Ed25519 binding.** Directly after the handshake, the client sends exactly 64 bytes: an Ed25519 signature, with the Ed25519 half of the key, over

   ```
   "flashbox input-only-proxy ed25519 binding v1\0" || TLS-Exporter(label = "EXPORTER-flashbox-input-only-proxy-ed25519", context = none, length = 32)
   ```

   The exporter value (RFC 8446, section 7.5) is unique to the TLS session, so the signature cannot be replayed on another connection. The proxy waits at most 10 seconds for it, verifies it with `verify_strict`, and only then connects to the Unix socket and forwards data. The 64 bytes are not forwarded.

An attacker needs to break both ML-DSA-44 and Ed25519 to authenticate, the same as for the SSH key.

The server certificate is a self-signed ML-DSA-65 certificate on the encrypted disk. Clients pin it (it is fetched over the attested SSH control plane with the `input-cert` command). An older non-ML-DSA certificate is replaced at startup.

## Key Security Properties

1. **Encryption**: TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768) only; no classical-only fallback
2. **Authentication**: Only the holder of the searcher's `ssh-mldsa44-ed25519` private key can connect (ML-DSA-44 mTLS + Ed25519 binding)
3. **Timing Isolation**: The unbounded channel between TLS reader and Unix writer prevents the container's consumption speed from affecting TCP timing, preventing timing side-channel attacks
4. **Unidirectional**: Data flows only from client to container, no backchannel

## Building

```bash
cargo build --release
```

## Usage

### Server
```bash
# Basic usage with defaults
./target/release/input-only-proxy

# Custom configuration
./target/release/input-only-proxy \
    --listen 0.0.0.0:27018 \
    --unix-socket /persistent/input/input.sock \
    --pubkey-file /etc/searcher_key \  # ssh-mldsa44-ed25519 public key
    --cert-base-path /persistent/input-proxy
```

### Client
```bash
# Step 1: Convert the SSH key to client credentials (one time).
# Needs Python with cryptography >= 48 (OpenSSL >= 3.5); add bcrypt for
# passphrase-protected keys (prompted, or SSH_KEY_PASSPHRASE).
pip install cryptography bcrypt
./scripts/ssh_to_tls_cert.py ~/.ssh/id_mldsa44_ed25519 client-cert.pem client-ed25519.pem

# Step 2: Connect with server certificate verification
cargo run --example tls_client -- <host>:27018 client-cert.pem client-ed25519.pem server.crt

# Testing only: accept any server certificate
cargo run --example tls_client -- 127.0.0.1:27018 client-cert.pem client-ed25519.pem
```

`client-cert.pem` holds the ML-DSA-44 private key and certificate. Any TLS 1.3 client that supports X25519MLKEM768, ML-DSA client certificates and TLS exporters can use it (for example rustls with aws-lc-rs, or OpenSSL 3.5+); it must then send the Ed25519 binding signature as described in [Authentication](#authentication). See `examples/tls_client.rs` (`send_ed25519_binding`).

### Testing Locally

1. Start the Unix socket listener (simulates container):
```bash
cargo run --example unix_listener
```

2. Start the proxy with your SSH **public** key (in another terminal):
```bash
cargo run -- \
    --unix-socket /tmp/test_input.sock \
    --pubkey-file ~/.ssh/id_mldsa44_ed25519.pub \
    --cert-base-path /tmp/test-proxy
```

3. Generate client credentials and connect (in third terminal):
```bash
./scripts/ssh_to_tls_cert.py ~/.ssh/id_mldsa44_ed25519 client-cert.pem client-ed25519.pem
cargo run --example tls_client -- 127.0.0.1:27018 client-cert.pem client-ed25519.pem /tmp/test-proxy.crt
```

## Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--listen` | `0.0.0.0:27018` | TLS address to listen on |
| `--unix-socket` | `/persistent/input/input.sock` | Unix socket path to forward to |
| `--pubkey-file` | `/etc/searcher_key` | `ssh-mldsa44-ed25519` public key file (`<type> <base64>`) |
| `--cert-base-path` | `/persistent/input-proxy` | Base path for certificate (.crt) and key (.key) files (auto-generated if missing) |
| `--log-level` | `info` | Logging level (via `RUST_LOG` env var) |


## Security Features

- **Post-quantum TLS 1.3**: X25519MLKEM768 key exchange, ML-DSA certificates
- **Hybrid authentication**: ML-DSA-44 client certificate plus an Ed25519 signature bound to the TLS session, both from the searcher's `ssh-mldsa44-ed25519` key
- **Unidirectional flow**: Data flows only from client to container (no backchannel)
- **Timing isolation**: Unbounded buffering prevents timing side-channel attacks
- **SSH key compatible**: Uses the same `ssh-mldsa44-ed25519` key as SSH access

## License

MIT