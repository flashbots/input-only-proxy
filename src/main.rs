/*
 * TLS-Enabled Timing-Isolated Input Only Proxy
 *
 * - Post-quantum TLS 1.3: X25519MLKEM768 key exchange only, ML-DSA
 *   certificates (server ML-DSA-65, client ML-DSA-44)
 * - Hybrid client authentication with the searcher's ssh-mldsa44-ed25519
 *   key: the client certificate must carry the key's ML-DSA-44 half, and the
 *   client must then send an Ed25519 signature (the key's Ed25519 half) over
 *   a TLS exporter value. Both must verify, as for the SSH composite key.
 * - Timing isolation via unbounded channels
 * - Unix socket verification
 * - Connection timeouts and proper error handling
 * - Byte count verification
 */

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DistinguishedName, SignatureScheme};
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};
use x509_parser::prelude::*;

const READ_BUFFER_SIZE: usize = 64 * 1024; // 64KB chunks

/// The only accepted searcher key type (OpenSSH 10.6+).
const SEARCHER_KEY_TYPE: &str = "ssh-mldsa44-ed25519";
const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// OIDs of the ML-DSA public key algorithms (FIPS 204, RFC 9881)
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";

/// Ed25519 binding: after the TLS handshake the client sends a 64-byte
/// Ed25519 signature over BINDING_CONTEXT || TLS-Exporter(BINDING_LABEL, no
/// context, 32 bytes). See README.md.
pub const BINDING_LABEL: &[u8] = b"EXPORTER-flashbox-input-only-proxy-ed25519";
pub const BINDING_CONTEXT: &[u8] = b"flashbox input-only-proxy ed25519 binding v1\0";
pub const BINDING_EXPORTER_LEN: usize = 32;
const BINDING_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[clap(about = "TLS-enabled timing-isolated proxy with post-quantum ML-DSA-44 + Ed25519 authentication")]
struct Config {
    /// Address and port to listen on for TLS connections
    #[clap(long, default_value = "0.0.0.0:27018")]
    listen: SocketAddr,

    /// Path to Unix socket to connect to container
    #[clap(long, default_value = "/persistent/input/input.sock")]
    unix_socket: PathBuf,

    /// Path to the searcher's ssh-mldsa44-ed25519 public key ("<type> <base64>")
    #[clap(long, default_value = "/etc/searcher_key")]
    pubkey_file: PathBuf,

    #[clap(long, env = "RUST_LOG", default_value = "info")]
    log_level: String,

    /// Base path for server certificate and key files (will create .crt and .key files)
    #[clap(long, default_value = "/persistent/input-proxy")]
    cert_base_path: PathBuf,
}

/// The two halves of the searcher's ssh-mldsa44-ed25519 public key.
#[derive(Debug, Clone)]
struct SearcherKey {
    mldsa44: Vec<u8>,
    ed25519: VerifyingKey,
}

/// Read an RFC 4251 "string" (uint32 length + bytes) from the front of `b`.
fn read_ssh_string<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
    if b.len() < 4 {
        bail!("truncated length");
    }
    let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
    if b.len() - 4 < n {
        bail!("length exceeds data");
    }
    let (s, rest) = b[4..].split_at(n);
    *b = rest;
    Ok(s)
}

/// Parse "ssh-mldsa44-ed25519 <base64> [comment]". Any other key type is rejected.
fn parse_searcher_key(contents: &str) -> Result<SearcherKey> {
    let mut fields = contents.split_whitespace();
    let key_type = fields.next().context("empty key file")?;
    if key_type != SEARCHER_KEY_TYPE {
        bail!("unsupported key type {:?}, only {} is accepted", key_type, SEARCHER_KEY_TYPE);
    }
    let b64 = fields.next().context("missing base64 key")?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("invalid base64")?;

    let mut b = blob.as_slice();
    if read_ssh_string(&mut b)? != SEARCHER_KEY_TYPE.as_bytes() {
        bail!("key blob type does not match {}", SEARCHER_KEY_TYPE);
    }
    let pk = read_ssh_string(&mut b)?;
    if !b.is_empty() {
        bail!("trailing data after public key");
    }
    if pk.len() != MLDSA44_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN {
        bail!("public key is {} bytes, expected {}", pk.len(), MLDSA44_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN);
    }
    let (mldsa44, ed) = pk.split_at(MLDSA44_PUBLIC_KEY_LEN);
    let ed25519 = VerifyingKey::from_bytes(ed.try_into().unwrap())
        .context("invalid Ed25519 public key")?;
    Ok(SearcherKey { mldsa44: mldsa44.to_vec(), ed25519 })
}

async fn load_searcher_key(path: &Path) -> Result<SearcherKey> {
    let contents = tokio::fs::read_to_string(path).await
        .with_context(|| format!("Failed to read public key: {:?}", path))?;
    parse_searcher_key(contents.trim())
        .with_context(|| format!("Invalid searcher key in {:?}", path))
}

/// TLS 1.3 crypto provider: aws-lc-rs, hybrid post-quantum key exchange only.
fn crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// Connect to Unix socket with timeout
async fn connect_to_container(socket_path: &Path) -> Result<UnixStream> {
    // Pin to inode
    let socket = File::options().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(socket_path)?;
    if !socket.metadata()?.file_type().is_socket() {
        bail!("Security violation: {} is not a Unix socket", socket_path.display());
    }

    let timeout = std::time::Duration::from_secs(10);
    tokio::time::timeout(timeout, UnixStream::connect(format!("/proc/self/fd/{}", socket.as_raw_fd())))
        .await
        .context("Timeout connecting to container socket")?
        .with_context(|| format!("Failed to connect to: {}", socket_path.display()))
}

/// Client certificate verifier: the certificate must carry exactly the
/// ML-DSA-44 half of the searcher's key, and the handshake signature must be
/// ML-DSA-44. The Ed25519 half is checked after the handshake.
#[derive(Debug)]
struct MlDsaCertVerifier {
    expected_mldsa44: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl MlDsaCertVerifier {
    fn new(expected_mldsa44: Vec<u8>, provider: &CryptoProvider) -> Arc<Self> {
        Arc::new(Self {
            expected_mldsa44,
            algorithms: provider.signature_verification_algorithms,
        })
    }
}

impl ClientCertVerifier for MlDsaCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true // Require client cert
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[] // We don't use traditional CA chains
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let (_, cert) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        let public_key = cert.public_key();
        if public_key.algorithm.algorithm.to_id_string() != OID_ML_DSA_44
            || public_key.algorithm.parameters.is_some()
        {
            warn!("Client certificate rejected - not an ML-DSA-44 key");
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        if public_key.subject_public_key.as_ref() == self.expected_mldsa44.as_slice() {
            info!("Client certificate ML-DSA-44 key matches the searcher key");
            Ok(ClientCertVerified::assertion())
        } else {
            warn!("Client certificate validation failed - pubkey mismatch");
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ML_DSA_44 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature
            ));
        }
        // Verifies with the key from the certificate, which verify_client_cert
        // already matched against the searcher key.
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_44]
    }
}

/// Generate and save a self-signed certificate for the server
fn generate_and_store_cert(cert_path: &Path, key_path: &Path) -> Result<()> {
    use rcgen::CertificateParams;

    let mut params = CertificateParams::new(vec!["localhost".into()])?;
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".try_into().unwrap()),
        rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];

    let keypair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let cert = params.self_signed(&keypair)?;

    // Save certificate and key to separate files
    std::fs::write(cert_path, cert.pem())?;
    std::fs::write(key_path, keypair.serialize_pem())?;

    info!("Generated new server certificate: {:?}", cert_path);
    info!("Generated new server key: {:?}", key_path);

    Ok(())
}

/// Load certificate and key from separate PEM files
fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    use rustls_pemfile::{certs, private_key};

    // Load certificate
    let mut cert_reader = BufReader::new(File::open(cert_path)
        .with_context(|| format!("Failed to open certificate file: {:?}", cert_path))?);
    let certs = certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificates")?;

    if certs.is_empty() {
        bail!("No certificates found in file: {:?}", cert_path);
    }

    // Load private key
    let mut key_reader = BufReader::new(File::open(key_path)
        .with_context(|| format!("Failed to open key file: {:?}", key_path))?);
    let key = private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("No private key found in file: {:?}", key_path))?;

    info!("Loaded server certificate from: {:?}", cert_path);
    info!("Loaded server key from: {:?}", key_path);

    Ok((certs, key))
}


/// Load existing certificate or generate new one
async fn load_or_generate_server_cert(
    cert_base_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    // Build the actual paths
    let cert_path = cert_base_path.with_extension("crt");
    let key_path = cert_base_path.with_extension("key");

    if cert_path.exists() && key_path.exists() {
        // Load existing certificate and key, unless it is not ML-DSA-65
        // (for example an Ed25519 certificate from an older version)
        let (certs, key) = load_cert_and_key(&cert_path, &key_path)?;
        let is_mldsa65 = X509Certificate::from_der(certs[0].as_ref())
            .map(|(_, c)| c.public_key().algorithm.algorithm.to_id_string() == OID_ML_DSA_65)
            .unwrap_or(false);
        if is_mldsa65 {
            return Ok((certs, key));
        }
        warn!("Existing server certificate is not ML-DSA-65, generating a new one");
        generate_and_store_cert(&cert_path, &key_path)?;
        load_cert_and_key(&cert_path, &key_path)
    } else {
        // Create parent directory if needed
        if let Some(dir) = cert_path.parent() {
            tokio::fs::create_dir_all(dir).await
                .with_context(|| format!("Failed to create directory: {:?}", dir))?;
        }

        // Generate and store new certificate
        generate_and_store_cert(&cert_path, &key_path)?;

        // Load the newly generated files
        load_cert_and_key(&cert_path, &key_path)
    }
}

/// Fast TLS reader - never blocks regardless of consumption speed
async fn tls_to_channel_reader(
    mut tls_stream: tokio::io::ReadHalf<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
    sender: mpsc::UnboundedSender<Vec<u8>>
) -> Result<u64> {
    let mut buffer = vec![0u8; READ_BUFFER_SIZE];
    let mut total_bytes = 0u64;

    loop {
        let bytes_read = tls_stream.read(&mut buffer).await?;

        if bytes_read == 0 {
            break; // Client disconnected
        }

        total_bytes += bytes_read as u64;

        // Send to channel (never blocks - critical for timing isolation)
        // Don't alert sender when container closes connection
        let _ = sender.send(buffer[..bytes_read].to_vec());

        // Progress logging for large transfers
        if total_bytes % (100 * 1024 * 1024) == 0 {
            info!("Received {}MB from client", total_bytes / (1024 * 1024));
        }
    }

    Ok(total_bytes)
}

/// Unix writer - forwards data at container's consumption speed
/// Consumption speed variations DO NOT affect TLS/TCP timing due to unbounded channel
async fn channel_to_unix_writer(
    mut receiver: mpsc::UnboundedReceiver<Vec<u8>>,
    unix_socket: PathBuf
) -> u64 {
    let mut unix_stream: Option<UnixStream> = None;
    let mut total_bytes = 0u64;
    let mut dropped_bytes = 0u64;

    while let Some(chunk) = receiver.recv().await {
        if unix_stream.is_none() {
            match connect_to_container(&unix_socket).await {
                Ok(stream) => {
                    if dropped_bytes > 0 {
                        info!("Reconnected to container after dropping {} bytes", dropped_bytes);
                        dropped_bytes = 0;
                    }
                    unix_stream = Some(stream);
                }
                Err(e) => {
                    if dropped_bytes == 0 {
                        warn!("Container unreachable, dropping data until it returns: {:#}", e);
                    }
                    dropped_bytes += chunk.len() as u64;
                    continue;
                }
            }
        }
        let Some(stream) = unix_stream.as_mut() else { continue };

        if let Err(e) = stream.write_all(&chunk).await {
            warn!("Write to container failed, reconnecting: {}", e);
            dropped_bytes += chunk.len() as u64;
            unix_stream = None;
            continue;
        }

        total_bytes += chunk.len() as u64;

        if total_bytes % (100 * 1024 * 1024) == 0 {
            info!("Forwarded {}MB to container", total_bytes / (1024 * 1024));
        }
    }

    total_bytes
}

/// Main data forwarding with timing isolation
async fn forward_with_timing_isolation(
    tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    unix_socket: &Path
) -> Result<()> {
    let (tls_read, _) = tokio::io::split(tls_stream);

    // Create unbounded channel - THIS IS THE CRITICAL SECURITY COMPONENT
    // Unbounded = TLS reader never waits for container consumption speed
    let (sender, receiver) = mpsc::unbounded_channel::<Vec<u8>>();

    info!("Starting timing-isolated data forwarding (TLS encrypted)");

    // Spawn both tasks concurrently
    let tls_task = tokio::spawn(tls_to_channel_reader(tls_read, sender));
    let unix_task = tokio::spawn(channel_to_unix_writer(receiver, unix_socket.to_path_buf()));

    // Wait for both to complete
    let (tls_result, unix_result) = tokio::join!(tls_task, unix_task);

    let bytes_received = tls_result.context("TLS reader failed")??;
    let bytes_forwarded = unix_result.context("Unix writer failed")?;
    
    info!("Transfer complete: {}MB received, {}MB forwarded", 
          bytes_received / (1024 * 1024), 
          bytes_forwarded / (1024 * 1024));
    
    if bytes_received != bytes_forwarded {
        warn!("Byte count mismatch - {} bytes were not delivered to the container",
              bytes_received - bytes_forwarded);
    }

    Ok(())
}

/// Message the client signs with the Ed25519 half of its key.
pub fn binding_message(exporter: &[u8; BINDING_EXPORTER_LEN]) -> Vec<u8> {
    [BINDING_CONTEXT, exporter.as_slice()].concat()
}

/// Second half of the hybrid authentication: read the client's 64-byte
/// Ed25519 signature over the TLS exporter value and verify it. Nothing is
/// forwarded to the container before this succeeds.
async fn verify_ed25519_binding(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    key: &VerifyingKey,
) -> Result<()> {
    let exporter = stream
        .get_ref()
        .1
        .export_keying_material([0u8; BINDING_EXPORTER_LEN], BINDING_LABEL, None)
        .context("TLS exporter failed")?;

    let mut sig = [0u8; 64];
    tokio::time::timeout(BINDING_TIMEOUT, stream.read_exact(&mut sig))
        .await
        .context("Timeout waiting for Ed25519 binding signature")?
        .context("Failed to read Ed25519 binding signature")?;

    key.verify_strict(&binding_message(&exporter), &ed25519_dalek::Signature::from_bytes(&sig))
        .context("Invalid Ed25519 binding signature")
}

/// Handle client connection with TLS and timing isolation
async fn handle_client(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    unix_path: PathBuf,
    client_addr: SocketAddr,
    ed25519: VerifyingKey,
) -> Result<()> {
    info!("TLS connection established with {}", client_addr);

    verify_ed25519_binding(&mut stream, &ed25519).await
        .with_context(|| format!("Ed25519 binding failed for {}", client_addr))?;
    info!("Client {} authenticated (ML-DSA-44 + Ed25519)", client_addr);

    // Forward data with timing isolation
    forward_with_timing_isolation(stream, &unix_path).await
        .with_context(|| format!("Data forwarding failed for {}", client_addr))?;

    info!("Client disconnected: {}", client_addr);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::parse();

    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(&config.log_level)
        .init();

    info!("TLS Input Only Proxy v{} - Timing Isolation Enabled", env!("CARGO_PKG_VERSION"));
    info!("Purpose: Prevent timing-based attacks with TLS encryption");
    info!("Listening on {}", config.listen);
    info!("Unix socket: {}", config.unix_socket.display());

    // Load the searcher's ssh-mldsa44-ed25519 public key
    let searcher_key = load_searcher_key(&config.pubkey_file).await?;
    info!("Loaded {} public key: {}", SEARCHER_KEY_TYPE, config.pubkey_file.display());

    // Create socket directory if needed
    if let Some(parent) = config.unix_socket.parent() {
        tokio::fs::create_dir_all(parent).await
            .with_context(|| format!("Failed to create directory: {:?}", parent))?;
    }

    // Load or generate server certificate
    let (cert_chain, key_der) = load_or_generate_server_cert(
        &config.cert_base_path
    ).await?;

    // TLS 1.3 only, X25519MLKEM768 only, ML-DSA-44 client certificates only
    let provider = Arc::new(crypto_provider());
    let verifier = MlDsaCertVerifier::new(searcher_key.mldsa44.clone(), &provider);

    let tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key_der)?;

    let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

    // Start TCP listener
    let listener = TcpListener::bind(config.listen).await?;
    info!("TLS proxy ready - timing attacks prevented by unbounded buffering");

    // Accept connections
    loop {
        match listener.accept().await {
            Ok((tcp_stream, addr)) => {
                info!("New connection from {}", addr);

                let tls_acceptor = tls_acceptor.clone();
                let unix_path = config.unix_socket.clone();
                let ed25519 = searcher_key.ed25519;

                // Handle each connection in separate task
                tokio::spawn(async move {
                    // Perform TLS handshake with client certificate validation
                    match tls_acceptor.accept(tcp_stream).await {
                        Ok(tls_stream) => {
                            if let Err(e) = handle_client(tls_stream, unix_path, addr, ed25519).await {
                                error!("Client handling error for {}: {:#}", addr, e);
                            }
                        }
                        Err(e) => {
                            warn!("TLS handshake failed for {}: {}", addr, e);
                        }
                    }
                });
            }
            Err(e) => error!("Failed to accept connection: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_string(b: &[u8]) -> Vec<u8> {
        let mut v = (b.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    }

    fn key_line(key_type: &str, pk: &[u8], extra: &[u8]) -> String {
        let mut blob = ssh_string(key_type.as_bytes());
        blob.extend(ssh_string(pk));
        blob.extend_from_slice(extra);
        format!("{} {}", SEARCHER_KEY_TYPE, base64::engine::general_purpose::STANDARD.encode(blob))
    }

    fn test_pk() -> Vec<u8> {
        let mut pk = vec![7u8; MLDSA44_PUBLIC_KEY_LEN];
        let ed = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]).verifying_key();
        pk.extend_from_slice(ed.as_bytes());
        pk
    }

    #[test]
    fn parses_valid_key() {
        let pk = test_pk();
        let k = parse_searcher_key(&(key_line(SEARCHER_KEY_TYPE, &pk, b"") + " comment")).unwrap();
        assert_eq!(k.mldsa44, pk[..MLDSA44_PUBLIC_KEY_LEN]);
        assert_eq!(k.ed25519.as_bytes(), &pk[MLDSA44_PUBLIC_KEY_LEN..]);
    }

    #[test]
    fn rejects_invalid_keys() {
        let pk = test_pk();
        let good = key_line(SEARCHER_KEY_TYPE, &pk, b"");
        let b64 = good.split(' ').nth(1).unwrap();
        for bad in [
            String::new(),
            b64.to_string(),
            format!("ssh-ed25519 {}", b64),
            key_line("ssh-ed25519", &pk, b""),
            key_line(SEARCHER_KEY_TYPE, &pk[1..], b""),
            key_line(SEARCHER_KEY_TYPE, &pk, b"x"),
            format!("{} !!!", SEARCHER_KEY_TYPE),
        ] {
            assert!(parse_searcher_key(&bad).is_err(), "accepted: {:.60}", bad);
        }
    }
}
