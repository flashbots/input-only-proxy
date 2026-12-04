# Input Only Proxy

A unidirectional TCP to Unix socket proxy with post-quantum TLS encryption and ML-DSA-44 authentication for TDX environments.

## Overview

This proxy allows authenticated clients to stream data into a container through a Unix socket. It provides:

- **TLS 1.3 encryption** with mutual authentication
- **Post-quantum key exchange**: `X25519MLKEM768` (hybrid ML-KEM-768 + X25519) only
- **ML-DSA-44 authentication** using the searcher's `ssh-mldsa44-ed25519` SSH key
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
    
    Note over C,Co: TLS Handshake with mTLS
    C->>P: TLS Connect (port 27018)
    P->>C: Server Certificate (self-signed ML-DSA-65)
    C->>P: Client Certificate (ML-DSA-44, from SSH key)
    P->>P: Extract ML-DSA-44 pubkey from cert
    P->>P: Compare with ML-DSA-44 half of /etc/searcher_key
    C->>P: CertificateVerify (ML-DSA-44 signature)
    alt Public Key Matches
        P->>C: TLS Handshake Complete
    else Public Key Mismatch
        P->>C: TLS Alert: AccessDenied
        P--xC: Close connection
    end
    
    Note over C,Co: Encrypted Data Transfer (Timing Isolated)
    Note over C,P: ✅ Data is TLS encrypted
    C->>P: Stream encrypted data
    P->>P: Decrypt & buffer in channel
    P->>U: Forward plaintext
    U->>Co: Deliver to container
    
    C--xP: TLS close
```

## Key Security Properties

1. **Encryption**: Full TLS 1.3 encryption for all data. The only key exchange group is the hybrid `X25519MLKEM768`, so recorded traffic cannot be decrypted later by a quantum computer that breaks X25519. Clients that offer only classical groups (for example only `X25519`) fail the handshake.
2. **Authentication**: Only clients with the private key can connect (ML-DSA-44 mTLS, see [Authentication](#authentication))
3. **Timing Isolation**: The unbounded channel between TLS reader and Unix writer prevents the container's consumption speed from affecting TCP timing, preventing timing side-channel attacks
4. **Unidirectional**: Data flows only from client to container, no backchannel

## Authentication

The searcher's SSH key is an OpenSSH `ssh-mldsa44-ed25519` key (OpenSSH 10.6+), a hybrid of ML-DSA-44 and Ed25519. `/etc/searcher_key` contains its public key as one line, `ssh-mldsa44-ed25519 <base64>` (a trailing comment is allowed). The proxy refuses to start with any other key type.

- **Client**: the client certificate carries the **ML-DSA-44 half** of the searcher's key. The proxy accepts the certificate only if its SubjectPublicKeyInfo is ML-DSA-44 and the key bytes equal the ML-DSA-44 half of `/etc/searcher_key`. The client proves possession of the private key with its ML-DSA-44 `CertificateVerify` signature in the TLS 1.3 handshake. The Ed25519 half is not used by the proxy.
- **Server**: the proxy generates a self-signed **ML-DSA-65** certificate on first start and stores it at `--cert-base-path` (`.crt` and `.key`). The searcher fetches it over SSH with the `input-cert` command on the Flashbox host and pins it.

`scripts/ssh_to_tls_cert.py` converts the searcher's unencrypted OpenSSH private key into `client-cert.pem` (PKCS#8 ML-DSA-44 private key + self-signed ML-DSA-44 certificate, file mode 0600). It needs Python with `cryptography` ≥ 49.0.0. For a passphrase-protected key, convert an unencrypted copy (`ssh-keygen -p -N '' -f <copy>`).

```bash
./scripts/ssh_to_tls_cert.py ~/.ssh/id_mldsa44_ed25519 client-cert.pem
./scripts/ssh_to_tls_cert.py --dry-run ~/.ssh/id_mldsa44_ed25519 client-cert.pem  # validate only
```

### What changes for searchers

- The SSH key type is now `ssh-mldsa44-ed25519`. Generate it with OpenSSH 10.6 or later: `ssh-keygen -t mldsa44-ed25519`. Ed25519 keys are no longer accepted.
- Regenerate `client-cert.pem` from the new key with `scripts/ssh_to_tls_cert.py` (`cryptography` ≥ 49.0.0).
- Fetch and pin the new ML-DSA-65 server certificate with `input-cert`.
- The TLS client must support ML-DSA client certificates and `X25519MLKEM768` (see [Client](#client)).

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
    --pubkey-file /etc/searcher_key \  # SSH public key (ssh-mldsa44-ed25519)
    --cert-base-path /persistent/input-proxy
```

### Client

Clients must support TLS 1.3 with the `X25519MLKEM768` key exchange group, an ML-DSA-44 client certificate and an ML-DSA-65 server certificate, for example:
- rustls ≥ 0.23.45 with the aws-lc-rs provider (tested with rustls 0.23.48, aws-lc-rs 1.18.1)
- OpenSSL ≥ 3.5

```bash
# Step 1: Convert SSH key to TLS certificate (one time)
./scripts/ssh_to_tls_cert.py ~/.ssh/id_mldsa44_ed25519 client-cert.pem

# Step 2: Connect with TLS client (accepts any server certificate)
cargo run --example tls_client -- 127.0.0.1:27018 client-cert.pem

# Alternative: Connect with server certificate verification
cargo run --example tls_client -- 127.0.0.1:27018 client-cert.pem server.crt
```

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

3. Generate client certificate and connect (in third terminal):
```bash
# Generate certificate (one time)
./scripts/ssh_to_tls_cert.py ~/.ssh/id_mldsa44_ed25519 client-cert.pem

# Connect (accepts any server certificate)
cargo run --example tls_client -- 127.0.0.1:27018 client-cert.pem

# Alternative: Connect with server certificate verification
cargo run --example tls_client -- 127.0.0.1:27018 client-cert.pem /tmp/test-proxy.crt
```

## Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--listen` | `0.0.0.0:27018` | TLS address to listen on |
| `--unix-socket` | `/persistent/input/input.sock` | Unix socket path to forward to |
| `--pubkey-file` | `/etc/searcher_key` | Searcher's `ssh-mldsa44-ed25519` public key file |
| `--cert-base-path` | `/persistent/input-proxy` | Base path for certificate (.crt) and key (.key) files (auto-generated if missing) |
| `--log-level` | `info` | Logging level (via `RUST_LOG` env var) |


## Security Features

- **TLS 1.3 Encryption**: All data is encrypted in transit, with `X25519MLKEM768` post-quantum key exchange
- **Mutual Authentication**: ML-DSA-44 client certificates derived from the searcher's `ssh-mldsa44-ed25519` SSH key, ML-DSA-65 server certificate
- **Unidirectional flow**: Data flows only from client to container (no backchannel)
- **Timing isolation**: Unbounded buffering prevents timing side-channel attacks
- **SSH key compatible**: Uses the searcher's OpenSSH `ssh-mldsa44-ed25519` key

## License

MIT