//! ACME DNS-01 leases managed by an explicitly configured local DNS provider.
use crate::acme_config::Dns01;
use anyhow::{ensure, Result};
use futures_util::{stream::FuturesUnordered, StreamExt};
use hickory_resolver::{
    config::{NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::RData,
    TokioResolver,
};
use serde::Serialize;
use std::time::Duration;

const LEASE_SECONDS: u16 = 300;

#[derive(Serialize)]
pub(super) struct Lease {
    owner: String,
    value: String,
    lease_id: String,
    lease_seconds: u16,
}

pub(super) struct Provider {
    endpoint: String,
    http: reqwest::Client,
    dns: TokioResolver,
}

impl Provider {
    pub(super) fn new(settings: &Dns01) -> Result<Self> {
        let mut server = NameServerConfig::udp_and_tcp(settings.resolver.ip());
        for transport in &mut server.connections {
            transport.port = settings.resolver.port();
        }
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        let options = builder.options_mut();
        options.use_hosts_file = ResolveHosts::Never;
        options.cache_size = 0;
        options.timeout = Duration::from_secs(1);
        options.attempts = 1;
        Ok(Self {
            endpoint: format!("http://{}/acme-dns/v1/leases", settings.provider),
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()?,
            dns: builder.build()?,
        })
    }

    pub(super) async fn present(
        &self,
        domain: &str,
        value: String,
        leases: &mut Vec<Lease>,
    ) -> Result<()> {
        let lease = Lease {
            owner: format!(
                "_acme-challenge.{}.",
                domain.strip_prefix("*.").unwrap_or(domain)
            ),
            value,
            lease_id: uuid::Uuid::new_v4().to_string(),
            lease_seconds: LEASE_SECONDS,
        };
        // Record intent before the request. The provider may commit the PUT
        // even if the client times out while receiving the acknowledgement.
        leases.push(lease);
        let lease = leases.last().unwrap();
        self.update(reqwest::Method::PUT, lease).await?;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if self
                    .dns
                    .txt_lookup(&lease.owner)
                    .await
                    .is_ok_and(|records| {
                        records.answers().iter().any(|record| {
                            let RData::TXT(txt) = &record.data else {
                                return false;
                            };
                            txt.txt_data
                                .iter()
                                .flat_map(|part| part.iter().copied())
                                .eq(lease.value.bytes())
                        })
                    })
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await?;
        Ok(())
    }

    async fn update(&self, method: reqwest::Method, lease: &Lease) -> Result<()> {
        let deletion = method == reqwest::Method::DELETE;
        let status = self
            .http
            .request(method, format!("{}/{}", self.endpoint, lease.lease_id))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(lease)?)
            .send()
            .await?
            .status();
        ensure!(
            status.is_success() || (deletion && status == reqwest::StatusCode::NOT_FOUND),
            "ACME DNS provider rejected lease operation"
        );
        Ok(())
    }

    pub(super) async fn cleanup(&self, leases: &mut Vec<Lease>) {
        let mut jobs: FuturesUnordered<_> = std::mem::take(leases)
            .into_iter()
            .map(|lease| async {
                let result = self.update(reqwest::Method::DELETE, &lease).await;
                (lease, result)
            })
            .collect();
        while let Some((lease, result)) = jobs.next().await {
            if result.is_err() {
                leases.push(lease);
            }
        }
    }
}
