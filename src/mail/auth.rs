use super::{config::Protocol, wire::Credentials};
use anyhow::{ensure, Context, Result};
use hyper::header::{HeaderMap, HeaderValue};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub(super) enum Decision {
    Reject(Duration),
    Wait(Duration),
    Connect(SocketAddr, Option<Credentials>),
}

pub(super) struct Service {
    client: reqwest::Client,
    url: reqwest::Url,
}

impl Service {
    pub(super) fn new(
        url: reqwest::Url,
        timeout: Duration,
        resolver: Option<std::sync::Arc<crate::dns::Resolver>>,
    ) -> Result<Self> {
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(timeout)
            .pool_max_idle_per_host(0);
        if let Some(resolver) = resolver {
            client = client.dns_resolver(std::sync::Arc::new(crate::dns::HttpResolver(resolver)));
        }
        let client = client.build()?;
        Ok(Self { client, url })
    }

    pub(super) async fn check(
        &self,
        protocol: Protocol,
        peer: IpAddr,
        helo: Option<&str>,
        number: u8,
        credentials: &Credentials,
    ) -> Result<Decision> {
        let mut request = self
            .client
            .get(self.url.clone())
            .version(hyper::Version::HTTP_10)
            .header("Auth-Method", "plain")
            .header("Auth-User", sensitive(&credentials.user)?)
            .header("Auth-Pass", sensitive(&credentials.password)?)
            .header("Auth-Protocol", protocol.name())
            .header("Auth-Login-Attempt", number.to_string())
            .header("Client-IP", peer.to_string())
            .header("Auth-SSL", "on");
        if let Some(helo) = helo {
            request = request.header("Auth-SMTP-Helo", helo);
        }
        let response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("mail auth service request failed"))?;
        ensure!(
            response.status() == hyper::StatusCode::OK,
            "mail auth service HTTP status"
        );
        let headers = response.headers();
        ensure!(
            headers.len() <= 64
                && headers
                    .iter()
                    .map(|(name, value)| name.as_str().len() + value.len())
                    .sum::<usize>()
                    <= 8192,
            "mail auth service header limit"
        );
        let status = field(headers, "auth-status")?;
        if status != "OK" {
            let delay = if let Some(value) = optional_field(headers, "auth-wait")? {
                ensure!(
                    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
                    "invalid mail auth wait"
                );
                Duration::from_secs(u64::from(value.parse::<u32>()?))
            } else {
                Duration::ZERO
            };
            return Ok(if status == "WAIT" {
                Decision::Wait(delay)
            } else {
                Decision::Reject(delay)
            });
        }
        let ip: IpAddr = field(headers, "auth-server")?.parse()?;
        let port: u16 = field(headers, "auth-port")?.parse()?;
        ensure!(port != 0, "invalid mail backend port");
        let override_credentials = if headers.contains_key("auth-user")
            || headers.contains_key("auth-pass")
        {
            let user = optional_field(headers, "auth-user")?.unwrap_or(&credentials.user);
            let password = optional_field(headers, "auth-pass")?.unwrap_or(&credentials.password);
            Some(Credentials::new(user.to_owned(), password.to_owned())?)
        } else {
            None
        };
        Ok(Decision::Connect(
            SocketAddr::new(ip, port),
            override_credentials,
        ))
    }
}

fn optional_field<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>> {
    headers
        .contains_key(name)
        .then(|| field(headers, name))
        .transpose()
}

fn field<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .context("mail auth service field missing")?
        .to_str()?;
    ensure!(values.next().is_none(), "duplicate mail auth service field");
    Ok(value)
}

fn sensitive(value: &str) -> Result<HeaderValue> {
    // NGINX's mail auth escaping encodes space, percent and ASCII controls.
    // Credentials are already restricted to printable ASCII by the mail parser.
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            ' ' => escaped.push_str("%20"),
            '%' => escaped.push_str("%25"),
            _ => escaped.push(ch),
        }
    }
    let mut header = HeaderValue::from_str(&escaped)?;
    header.set_sensitive(true);
    Ok(header)
}
