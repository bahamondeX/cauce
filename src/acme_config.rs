use crate::config::Config;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub directory: String,
    pub directory_ca_file: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub accept_terms: bool,
    pub contact: Option<String>,
    pub certificates: Vec<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns01: Option<Dns01>,
    #[serde(default = "renew_before")]
    pub renew_before_seconds: u64,
    #[serde(default = "interval")]
    pub check_interval_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dns01 {
    pub provider: SocketAddr,
    pub resolver: SocketAddr,
}

fn renew_before() -> u64 {
    30 * 86_400
}
fn interval() -> u64 {
    3600
}

impl Settings {
    pub(crate) fn validate(&self, config: &Config) -> Result<()> {
        let url = reqwest::Url::parse(&self.directory)
            .map_err(|_| anyhow::anyhow!("invalid ACME directory URL"))?;
        ensure!(
            self.directory.len() <= 2048
                && url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && self.accept_terms
                && self.state_dir.is_absolute()
                && self
                    .contact
                    .as_ref()
                    .is_none_or(|s| s.starts_with("mailto:")
                        && s.len() <= 256
                        && !s.chars().any(char::is_control))
                && (1..=90 * 86_400).contains(&self.renew_before_seconds)
                && (1..=86_400).contains(&self.check_interval_seconds),
            "invalid ACME directory, storage, acceptance or schedule"
        );
        if let Some(dns) = &self.dns01 {
            ensure!(
                [dns.provider, dns.resolver]
                    .into_iter()
                    .all(|address| address.ip().is_loopback() && address.port() != 0),
                "ACME DNS-01 requires explicit loopback provider and resolver addresses"
            );
        }
        ensure!(
            (1..=16).contains(&self.certificates.len())
                && self.certificates.iter().all(|group| {
                    let mut unique = HashSet::new();
                    (1..=16).contains(&group.len())
                        && group.iter().all(|name| {
                            let hostname = if self.dns01.is_some() {
                                name.strip_prefix("*.").unwrap_or(name)
                            } else {
                                name.as_str()
                            };
                            hostname == hostname.to_ascii_lowercase()
                                && !hostname.ends_with('.')
                                && hostname.contains('.')
                                && !hostname.contains('_')
                                && (self.dns01.is_none() || hostname.len() <= 237)
                                && matches!(
                                    rustls::pki_types::ServerName::try_from(hostname),
                                    Ok(rustls::pki_types::ServerName::DnsName(_))
                                )
                                && unique.insert(name)
                        })
                }),
            "ACME requires bounded DNS hostnames; wildcards require DNS-01"
        );
        let clear = config.listen.is_some() && config.tls.is_none()
            || config
                .listeners
                .iter()
                .any(|listener| listener.tls.is_none());
        let secure = config.tls.is_some()
            || config.http3.is_some()
            || config
                .listeners
                .iter()
                .any(|listener| listener.tls.is_some());
        ensure!(
            secure && (clear || self.dns01.is_some()),
            "ACME requires HTTPS or QUIC, and cleartext HTTP for HTTP-01"
        );
        Ok(())
    }
}
