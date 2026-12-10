/*
 * TLS-Enabled Timing-Isolated Input Only Proxy (Improved)
 * 
 * Combines TLS encryption with all security features from main.rs:
 * - ML-DSA-44 mutual TLS authentication with the searcher's ssh-mldsa44-ed25519 key
 * - Timing isolation via unbounded channels
 * - Unix socket verification
 * - Connection timeouts and proper error handling
 * - Byte count verification
 */

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::Parser;
use rustls::crypto::WebPkiSupportedAlgorithms;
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};
use x509_parser::prelude::*;

const READ_BUFFER_SIZE: usize = 64 * 1024; // 64KB chunks

/// Key type and the fixed base64 start of every ssh-mldsa44-ed25519 public key:
/// SSH string "ssh-mldsa44-ed25519" + the 4-byte length (1344) of the key.
const SEARCHER_KEY_PREFIX: &str = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA";
/// The key is ML-DSA-44 public key (1312 bytes) || Ed25519 public key (32 bytes).
const SEARCHER_KEY_B64_LEN: usize = 1792;
const SEARCHER_KEY_HEADER_LEN: usize = 27;
const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
/// id-ml-dsa-44 (FIPS 204, RFC 9881)
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";

#[derive(Parser)]
#[clap(about = "TLS-enabled timing-isolated proxy with ML-DSA-44 authentication")]
struct Config {
    /// Address and port to listen on for TLS connections
    #[clap(long, default_value = "0.0.0.0:27018")]
    listen: SocketAddr,

    /// Path to Unix socket to connect to container
    #[clap(long, default_value = "/persistent/input/input.sock")]
    unix_socket: PathBuf,

    /// Path to the searcher's ssh-mldsa44-ed25519 public key ("ssh-mldsa44-ed25519 <base64> [comment]")
    #[clap(long, default_value = "/etc/searcher_key")]
    pubkey_file: PathBuf,

    #[clap(long, env = "RUST_LOG", default_value = "info")]
    log_level: String,

    /// Base path for server certificate and key files (will create .crt and .key files)
    #[clap(long, default_value = "/persistent/input-proxy")]
    cert_base_path: PathBuf,
}

/// Parse "ssh-mldsa44-ed25519 <base64> [comment]" and return the ML-DSA-44
/// half of the key. Same as matching the regex
/// `^ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA[A-Za-z0-9+/]{1792}( .*)?$`.
fn parse_searcher_key(contents: &str) -> Result<Vec<u8>> {
    let line = contents.trim();
    let invalid = || anyhow::anyhow!("expected a single line \"ssh-mldsa44-ed25519 <base64> [comment]\"");
    if line.contains('\n') {
        return Err(invalid());
    }
    let (key, comment) = line
        .split_at_checked(SEARCHER_KEY_PREFIX.len() + SEARCHER_KEY_B64_LEN)
        .ok_or_else(invalid)?;
    let b64 = key.strip_prefix(SEARCHER_KEY_PREFIX).ok_or_else(invalid)?;
    if !(comment.is_empty() || comment.starts_with(' '))
        || !b64.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    {
        return Err(invalid());
    }
    let blob = base64::engine::general_purpose::STANDARD
        .decode(&key["ssh-mldsa44-ed25519 ".len()..])
        .context("invalid base64")?;
    Ok(blob[SEARCHER_KEY_HEADER_LEN..SEARCHER_KEY_HEADER_LEN + MLDSA44_PUBLIC_KEY_LEN].to_vec())
}

async fn load_searcher_key(path: &Path) -> Result<Vec<u8>> {
    let contents = tokio::fs::read_to_string(path).await
        .with_context(|| format!("Failed to read public key: {:?}", path))?;
    parse_searcher_key(&contents)
        .with_context(|| format!("Invalid searcher key in {:?}", path))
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

/// Custom certificate verifier that checks the ML-DSA-44 public key
#[derive(Debug)]
struct MlDsa44CertVerifier {
    expected_pubkey: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl MlDsa44CertVerifier {
    fn new(pubkey: Vec<u8>, algorithms: WebPkiSupportedAlgorithms) -> Arc<Self> {
        Arc::new(Self {
            expected_pubkey: pubkey,
            algorithms,
        })
    }
}

impl ClientCertVerifier for MlDsa44CertVerifier {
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
        // Parse the certificate
        let (_, cert) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        // Extract the public key
        let public_key = cert.public_key();

        // Check if it's ML-DSA-44 (no parameters)
        if public_key.algorithm.algorithm.to_id_string() != OID_ML_DSA_44
            || public_key.algorithm.parameters.is_some()
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature
            ));
        }

        // Compare the raw ML-DSA-44 public key with our expected public key
        if public_key.subject_public_key.as_ref() == self.expected_pubkey.as_slice() {
            info!("Client certificate validated successfully");
            Ok(ClientCertVerified::assertion())
        } else {
            warn!("Client certificate validation failed - pubkey mismatch");
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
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

        // Uses the key from the certificate, which verify_client_cert matched
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_44]
    }
}

/// TLS 1.3 only, X25519MLKEM768 key exchange only, ML-DSA-44 client certificate
/// matching the searcher key required.
fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
    pubkey: Vec<u8>,
) -> Result<rustls::ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];

    // The server signs the handshake with this key, so refuse a classical key, such
    // as the Ed25519 key that versions before ML-DSA generated.
    if provider.key_provider.load_private_key(key_der.clone_key())?
        .choose_scheme(&[SignatureScheme::ML_DSA_65]).is_none()
    {
        bail!("The server key must be ML-DSA-65. Remove the server certificate and key to generate a new pair.");
    }

    let verifier = MlDsa44CertVerifier::new(pubkey, provider.signature_verification_algorithms);

    Ok(rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key_der)?)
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
        // Load existing certificate and key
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

/// Handle client connection with TLS and timing isolation
async fn handle_client(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    unix_path: PathBuf,
    client_addr: SocketAddr,
) -> Result<()> {
    info!("TLS connection established with {}", client_addr);

    // Forward data with timing isolation
    forward_with_timing_isolation(stream, &unix_path).await
        .with_context(|| format!("Data forwarding failed for {}", client_addr))?;

    info!("Client disconnected: {}", client_addr);
    Ok(())
}

/// TLS handshake with client certificate validation, then forwarding
async fn serve_connection(
    tls_acceptor: TlsAcceptor,
    tcp_stream: tokio::net::TcpStream,
    unix_path: PathBuf,
    addr: SocketAddr,
) {
    match tls_acceptor.accept(tcp_stream).await {
        Ok(tls_stream) => {
            if let Err(e) = handle_client(tls_stream, unix_path, addr).await {
                error!("Client handling error for {}: {:#}", addr, e);
            }
        }
        Err(e) => {
            warn!("TLS handshake failed for {}: {}", addr, e);
        }
    }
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

    // Load the ML-DSA-44 half of the searcher's key for client verification
    let pubkey = load_searcher_key(&config.pubkey_file).await?;
    info!("Loaded ssh-mldsa44-ed25519 public key: {}", config.pubkey_file.display());

    // Create socket directory if needed
    if let Some(parent) = config.unix_socket.parent() {
        tokio::fs::create_dir_all(parent).await
            .with_context(|| format!("Failed to create directory: {:?}", parent))?;
    }

    // Load or generate server certificate
    let (cert_chain, key_der) = load_or_generate_server_cert(
        &config.cert_base_path
    ).await?;

    let tls_config = server_config(cert_chain, key_der, pubkey)?;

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
                
                // Handle each connection in separate task
                tokio::spawn(serve_connection(tls_acceptor, tcp_stream, unix_path, addr));
            }
            Err(e) => error!("Failed to accept connection: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::pki_types::ServerName;

    /// Self-signed client certificate and the key's raw public key
    fn client_identity(
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>) {
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["searcher-client".into()]).unwrap()
            .self_signed(&key).unwrap();
        (cert.der().clone(), PrivateKeyDer::Pkcs8(key.serialize_der().into()), key.public_key_raw().to_vec())
    }

    fn mldsa44_client() -> (CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>) {
        client_identity(&rcgen::PKCS_ML_DSA_44)
    }

    /// Client certificate resolver that does not check that the key matches the
    /// certificate, so a test can sign with the wrong key.
    #[derive(Debug)]
    struct ClientCert(Arc<rustls::sign::CertifiedKey>);

    impl ClientCert {
        fn new(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<Self> {
            let key = default_provider().key_provider.load_private_key(key).unwrap();
            Arc::new(Self(Arc::new(rustls::sign::CertifiedKey::new(vec![cert], key))))
        }
    }

    impl rustls::client::ResolvesClientCert for ClientCert {
        fn resolve(&self, _: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
            self.0.key.choose_scheme(schemes).map(|_| self.0.clone())
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    /// Proxy acceptor (server identity from the production code path) and a
    /// client connector pinning its certificate.
    async fn endpoints(
        searcher_key: Vec<u8>,
        client_cert: Arc<ClientCert>,
        client_kx: &'static dyn rustls::crypto::SupportedKxGroup,
    ) -> (TlsAcceptor, tokio_rustls::TlsConnector) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("iop-test-{}-{}", std::process::id(), n));
        let (chain, key) = load_or_generate_server_cert(&base).await.unwrap();
        std::fs::remove_file(base.with_extension("crt")).unwrap();
        std::fs::remove_file(base.with_extension("key")).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(chain[0].clone()).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(chain, key, searcher_key).unwrap()));

        let mut provider = default_provider();
        provider.kx_groups = vec![client_kx];
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_root_certificates(roots)
            .with_client_cert_resolver(client_cert);
        (acceptor, tokio_rustls::TlsConnector::from(Arc::new(client)))
    }

    /// Handshake over an in-memory pipe; returns (client result, server result).
    async fn handshake(
        searcher_key: Vec<u8>,
        client_cert: Arc<ClientCert>,
        client_kx: &'static dyn rustls::crypto::SupportedKxGroup,
    ) -> (
        std::io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>,
        std::io::Result<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>,
    ) {
        let (acceptor, connector) = endpoints(searcher_key, client_cert, client_kx).await;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client_io),
            acceptor.accept(server_io),
        )
    }

    fn server_error<T>(result: std::io::Result<T>) -> rustls::Error {
        let err = result.err().expect("server accepted the handshake");
        err.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()).unwrap().clone()
    }

    #[test]
    fn parses_searcher_key() {
        let mut pk: Vec<u8> = (0..1344).map(|i| i as u8).collect();
        let line = |pk: &[u8], key_type: &str, len: u32| {
            let mut blob = 19u32.to_be_bytes().to_vec();
            blob.extend_from_slice(key_type.as_bytes());
            blob.extend_from_slice(&len.to_be_bytes());
            blob.extend_from_slice(pk);
            format!("{} {}", key_type, base64::engine::general_purpose::STANDARD.encode(blob))
        };
        let good = line(&pk, "ssh-mldsa44-ed25519", 1344);
        let b64 = good.split(' ').nth(1).unwrap().to_string();

        for ok in [good.clone(), format!("{good} searcher@host"), format!("  {good}\n")] {
            assert_eq!(parse_searcher_key(&ok).unwrap(), pk[..1312], "rejected: {ok:.60}");
        }

        let wrong_type = line(&pk, "ssh-mldsa65-ed25519", 1344);
        let wrong_type_blob = format!("ssh-mldsa44-ed25519 {}", wrong_type.split(' ').nth(1).unwrap());
        let ed25519 = format!("ssh-ed25519 {}", base64::engine::general_purpose::STANDARD.encode(
            [&11u32.to_be_bytes()[..], b"ssh-ed25519", &32u32.to_be_bytes(), &[7; 32]].concat()));
        let short = line(&pk[1..], "ssh-mldsa44-ed25519", 1343);
        let short_same_header = line(&pk[1..], "ssh-mldsa44-ed25519", 1344);
        pk.push(0);
        let trailing = line(&pk, "ssh-mldsa44-ed25519", 1344);
        let bad_b64 = format!("{}-", &good[..good.len() - 1]);
        for bad in [
            String::new(),
            b64.clone(),
            ed25519,
            wrong_type,
            wrong_type_blob,
            short,
            short_same_header,
            trailing,
            format!("{good}AAAA"),
            format!("{good}\nssh-mldsa44-ed25519 {b64}"),
            format!("{good} comment\nsecond line"),
            format!("{good}x"),
            bad_b64,
            good.replace(' ', "  "),
        ] {
            assert!(parse_searcher_key(&bad).is_err(), "accepted: {bad:.60}");
        }
    }

    #[tokio::test]
    async fn searcher_cert_with_hybrid_kx_is_accepted() {
        let (cert, key, pubkey) = mldsa44_client();
        let (client, server) = handshake(pubkey, ClientCert::new(cert, key), kx_group::X25519MLKEM768).await;
        server.unwrap();
        let client = client.unwrap();
        let conn = client.get_ref().1;
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
        // Server certificate generated by the proxy is ML-DSA-65
        let (_, server_cert) = X509Certificate::from_der(conn.peer_certificates().unwrap()[0].as_ref()).unwrap();
        assert_eq!(server_cert.public_key().algorithm.algorithm.to_id_string(), "2.16.840.1.101.3.4.3.18");
    }

    #[test]
    fn classical_server_key_is_refused() {
        let (_, _, searcher_key) = mldsa44_client();
        let (cert, key, _) = client_identity(&rcgen::PKCS_ED25519);
        let err = server_config(vec![cert], key, searcher_key).unwrap_err();
        assert!(err.to_string().contains("must be ML-DSA-65"), "{err}");
    }

    #[tokio::test]
    async fn classical_only_client_is_rejected() {
        let (cert, key, pubkey) = mldsa44_client();
        let (client, server) = handshake(pubkey, ClientCert::new(cert, key), kx_group::X25519).await;
        assert!(client.is_err());
        assert_eq!(server_error(server), rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon));
    }

    #[tokio::test]
    async fn other_mldsa44_key_is_rejected() {
        let (cert, key, _) = mldsa44_client();
        let (_, _, searcher_key) = mldsa44_client();
        let (_, server) = handshake(searcher_key, ClientCert::new(cert, key), kx_group::X25519MLKEM768).await;
        assert_eq!(
            server_error(server),
            rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
        );
    }

    #[tokio::test]
    async fn signature_by_other_key_is_rejected() {
        let (cert, _, searcher_key) = mldsa44_client();
        let (_, other_key, _) = mldsa44_client();
        let (_, server) = handshake(searcher_key, ClientCert::new(cert, other_key), kx_group::X25519MLKEM768).await;
        assert_eq!(
            server_error(server),
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        );
    }

    #[tokio::test]
    async fn ed25519_cert_is_rejected() {
        let (cert, key, _) = client_identity(&rcgen::PKCS_ED25519);
        let (_, _, searcher_key) = mldsa44_client();
        // The server only asks for ML-DSA-44, so the client has no usable certificate
        let (_, server) = handshake(searcher_key.clone(), ClientCert::new(cert.clone(), key), kx_group::X25519MLKEM768).await;
        assert_eq!(server_error(server), rustls::Error::NoCertificatesPresented);
        // and the verifier refuses an Ed25519 certificate directly
        let algs = default_provider().signature_verification_algorithms;
        let verifier = MlDsa44CertVerifier::new(searcher_key, algs);
        assert!(verifier.verify_client_cert(&cert, &[], rustls::pki_types::UnixTime::now()).is_err());
    }

    #[test]
    fn verifier_checks_key_algorithm() {
        let (cert, _, searcher_key) = mldsa44_client();
        let verifier = MlDsa44CertVerifier::new(searcher_key.clone(), default_provider().signature_verification_algorithms);
        let now = rustls::pki_types::UnixTime::now();
        verifier.verify_client_cert(&cert, &[], now).unwrap();

        // Same key bytes, but the SubjectPublicKeyInfo says ML-DSA-65: the OID
        // occurs in TBS signature, SPKI, outer signature; patch the second one.
        let oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
        let spki_oid = cert.windows(oid.len()).enumerate().filter(|(_, w)| *w == oid).nth(1).unwrap().0;
        let mut der = cert.to_vec();
        der[spki_oid + oid.len() - 1] = 0x12;
        assert!(verifier.verify_client_cert(&CertificateDer::from(der), &[], now).is_err());

        // Same key bytes and OID, but with NULL parameters added to the SPKI
        // algorithm: grow the AlgorithmIdentifier and the 2-byte (0x82) lengths
        // of SPKI, TBSCertificate and Certificate by 2.
        let mut der = cert.to_vec();
        der.splice(spki_oid + oid.len()..spki_oid + oid.len(), [0x05, 0x00]);
        der[spki_oid - 1] += 2;
        for len_at in [spki_oid - 4, 6, 2] {
            let len = u16::from_be_bytes([der[len_at], der[len_at + 1]]) + 2;
            der[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        }
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        assert!(parsed.public_key().algorithm.parameters.is_some());
        assert_eq!(parsed.public_key().subject_public_key.as_ref(), searcher_key.as_slice());
        assert!(verifier.verify_client_cert(&CertificateDer::from(der), &[], now).is_err());
    }

    /// Full connection path over loopback: data reaches the Unix socket only
    /// for the searcher's certificate.
    #[tokio::test]
    async fn forwards_only_after_authentication() {
        let (cert, key, searcher_key) = mldsa44_client();
        let (other_cert, other_key, _) = mldsa44_client();
        let sock = std::env::temp_dir().join(format!("iop-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let container = tokio::net::UnixListener::bind(&sock).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();

        for (cert, key, accepted) in [(other_cert, other_key, false), (cert, key, true)] {
            let (acceptor, connector) = endpoints(searcher_key.clone(), ClientCert::new(cert, key), kx_group::X25519MLKEM768).await;
            let client = async {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                // In TLS 1.3 a rejected client may still complete its side of the handshake
                if let Ok(mut tls) = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await {
                    let _ = tls.write_all(b"secret order flow").await;
                    let _ = tls.shutdown().await;
                }
            };
            let server = async {
                let (stream, peer) = tcp.accept().await.unwrap();
                serve_connection(acceptor, stream, sock.clone(), peer).await;
            };
            tokio::join!(client, server);

            // serve_connection has returned, so anything forwarded is already queued
            let forwarded = tokio::time::timeout(std::time::Duration::from_millis(200), container.accept()).await;
            if accepted {
                let mut data = Vec::new();
                forwarded.unwrap().unwrap().0.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"secret order flow");
            } else {
                assert!(forwarded.is_err(), "rejected client reached the container");
            }
        }
        std::fs::remove_file(&sock).unwrap();
    }
}
