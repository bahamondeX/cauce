use crate::config::{InboundTls, TlsVersion, UpstreamProtocol, UpstreamTls};
use anyhow::{bail, ensure, Context, Result};
use rustls::{
    client::Resumption,
    crypto::CryptoProvider,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::{
        ClientHello, NoServerSessionStorage, ResolvesServerCert, ResolvesServerCertUsingSni,
        WebPkiClientVerifier,
    },
    sign::CertifiedKey,
    ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion,
};
use std::{
    fs::File,
    io::{BufReader, Read},
    sync::Arc,
};

fn pem(path: &str) -> Result<Vec<u8>> {
    if !std::fs::metadata(path).context("stat TLS PEM")?.is_file() {
        bail!("TLS PEM path is not a regular file")
    }
    let file = File::open(path).context("open TLS PEM")?;
    if !file.metadata()?.is_file() {
        bail!("TLS PEM path is not a regular file")
    }
    let mut data = Vec::new();
    BufReader::new(file)
        .take(1_048_577)
        .read_to_end(&mut data)?;
    if data.len() > 1_048_576 {
        bail!("TLS PEM exceeds 1 MiB")
    }
    Ok(data)
}

fn cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = pem(path)?;
    let certificates = CertificateDer::pem_slice_iter(&bytes).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        bail!("TLS certificate chain is empty")
    }
    Ok(certificates)
}

fn private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let bytes = pem(path)?;
    PrivateKeyDer::from_pem_slice(&bytes).context("TLS private key is missing or unsupported")
}

fn trust_roots(path: &str) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in cert_chain(path)? {
        roots.add(cert).context("invalid TLS CA certificate")?;
    }
    Ok(roots)
}

const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn versions(config: Option<&[TlsVersion]>) -> &[&'static SupportedProtocolVersion] {
    match config {
        Some([TlsVersion::Tls12]) => TLS12_ONLY,
        Some([TlsVersion::Tls13]) => TLS13_ONLY,
        _ => rustls::DEFAULT_VERSIONS,
    }
}

fn cipher_provider(
    configured: &[String],
    versions: &[&SupportedProtocolVersion],
) -> Result<Arc<CryptoProvider>> {
    let mut provider = CryptoProvider::get_default()
        .map_or_else(rustls::crypto::ring::default_provider, |provider| {
            (**provider).clone()
        });
    let mut suites = Vec::new();
    for name in configured {
        let suite = provider
            .cipher_suites
            .iter()
            .copied()
            .find(|suite| {
                suite.suite().as_str().is_some_and(|supported| {
                    if let Some(suffix) = supported.strip_prefix("TLS13_") {
                        name.strip_prefix("TLS_") == Some(suffix)
                    } else {
                        name == supported
                    }
                })
            })
            .with_context(|| format!("unsupported TLS cipher suite {name:?}"))?;
        ensure!(
            !suites
                .iter()
                .any(|selected: &rustls::SupportedCipherSuite| selected.suite() == suite.suite()),
            "duplicate TLS cipher suite {name:?}"
        );
        suites.push(suite);
    }
    ensure!(
        versions
            .iter()
            .all(|version| suites.iter().any(|suite| suite.version() == *version)),
        "TLS cipher suites must cover every enabled TLS version"
    );
    provider.cipher_suites = suites;
    Ok(Arc::new(provider))
}

#[derive(Debug)]
struct SniDefault {
    named: ResolvesServerCertUsingSni,
    default: Arc<CertifiedKey>,
    managed: ManagedCertificates,
}

impl ResolvesServerCert for SniDefault {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(managed) = &self.managed {
            if let Some(certified) = managed.resolve_managed(&hello) {
                return Some(certified);
            }
        }
        self.named
            .resolve(hello)
            .or_else(|| Some(self.default.clone()))
    }
}

pub(crate) trait ManagedResolver: std::fmt::Debug + Send + Sync {
    fn resolve_managed(&self, hello: &ClientHello<'_>) -> Option<Arc<CertifiedKey>>;
}

pub(crate) type ManagedCertificates = Option<Arc<dyn ManagedResolver>>;

pub fn load_server(
    config: Option<&InboundTls>,
    http2: bool,
    managed: ManagedCertificates,
) -> Result<Option<Arc<ServerConfig>>> {
    let Some(config) = config else {
        return Ok(None);
    };
    let protocols = if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    build_server(
        config,
        versions(config.versions.as_deref()),
        protocols,
        managed,
    )
    .map(|server| Some(Arc::new(server)))
}

pub(crate) fn load_raw_server(config: &InboundTls, alpn: &[String]) -> Result<Arc<ServerConfig>> {
    build_server(
        config,
        versions(config.versions.as_deref()),
        alpn.iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect(),
        None,
    )
    .map(Arc::new)
}

#[cfg(feature = "quic")]
pub(crate) fn load_quic(config: &InboundTls, managed: ManagedCertificates) -> Result<ServerConfig> {
    let mut server = build_server(config, TLS13_ONLY, vec![b"h3".to_vec()], managed)?;
    server.max_early_data_size = 0;
    Ok(server)
}

fn build_server(
    config: &InboundTls,
    versions: &[&'static SupportedProtocolVersion],
    alpn_protocols: Vec<Vec<u8>>,
    managed: ManagedCertificates,
) -> Result<ServerConfig> {
    let certs = cert_chain(&config.cert_file).context("default inbound TLS certificate")?;
    let key = private_key(&config.key_file).context("default inbound TLS private key")?;
    let builder = if let Some(suites) = &config.cipher_suites {
        ServerConfig::builder_with_provider(cipher_provider(suites, versions)?)
            .with_protocol_versions(versions)?
    } else {
        ServerConfig::builder_with_protocol_versions(versions)
    };
    let builder = if let Some(ca) = &config.client_ca_file {
        let roots = trust_roots(ca).context("inbound client CA bundle")?;
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            builder.crypto_provider().clone(),
        )
        .build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut server = if config.sni.is_empty() && managed.is_none() {
        builder
            .with_single_cert(certs, key)
            .context("TLS certificate and private key do not match or are invalid")?
    } else {
        let provider = builder.crypto_provider();
        let default = Arc::new(
            CertifiedKey::from_der(certs, key, provider)
                .context("default TLS certificate and key are incompatible")?,
        );
        let mut named = ResolvesServerCertUsingSni::new();
        for (name, files) in &config.sni {
            let certs = cert_chain(&files.cert_file).context("SNI certificate")?;
            let key = private_key(&files.key_file).context("SNI private key")?;
            let certified = CertifiedKey::from_der(certs, key, provider)
                .context("SNI certificate and key are incompatible")?;
            named
                .add(name, certified)
                .context("SNI certificate does not cover its DNS name")?;
        }
        builder.with_cert_resolver(Arc::new(SniDefault {
            named,
            default,
            managed,
        }))
    };
    if config.session_resumption == Some(false) {
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
    }
    server.alpn_protocols = alpn_protocols;
    Ok(server)
}

pub fn load_client(config: &UpstreamTls, protocol: UpstreamProtocol) -> Result<Arc<ClientConfig>> {
    let mut client = build_client(config)?;
    match protocol {
        UpstreamProtocol::Http1 => client.alpn_protocols.push(b"http/1.1".to_vec()),
        UpstreamProtocol::Http2 => client.alpn_protocols.push(b"h2".to_vec()),
        UpstreamProtocol::Uwsgi => {}
        _ => anyhow::bail!("TLS is unavailable for this application protocol"),
    }
    Ok(Arc::new(client))
}

pub(crate) fn load_raw_client(config: &UpstreamTls, alpn: &[String]) -> Result<Arc<ClientConfig>> {
    let mut client = build_client(config)?;
    client.alpn_protocols = alpn
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    Ok(Arc::new(client))
}

fn build_client(config: &UpstreamTls) -> Result<ClientConfig> {
    let roots = trust_roots(&config.ca_file).context("upstream CA bundle")?;
    let versions = versions(config.versions.as_deref());
    let builder = if let Some(suites) = &config.cipher_suites {
        ClientConfig::builder_with_provider(cipher_provider(suites, versions)?)
            .with_protocol_versions(versions)?
    } else {
        ClientConfig::builder_with_protocol_versions(versions)
    }
    .with_root_certificates(roots);
    let mut client = if let Some(files) = &config.client_certificate {
        let certs = cert_chain(&files.cert_file).context("upstream client certificate")?;
        let key = private_key(&files.key_file).context("upstream client private key")?;
        builder
            .with_client_auth_cert(certs, key)
            .context("upstream client certificate and key are incompatible")?
    } else {
        builder.with_no_client_auth()
    };
    client.enable_sni = config.send_sni.unwrap_or(true);
    if config.session_resumption == Some(false) {
        client.resumption = Resumption::disabled();
    }
    Ok(client)
}

pub fn server_name(config: &UpstreamTls) -> Result<rustls::pki_types::ServerName<'static>> {
    config
        .server_name
        .clone()
        .try_into()
        .context("invalid TLS server_name")
}
