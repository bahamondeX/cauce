//! Ordered HTTP access rules against the already resolved client identity.
use crate::identity::Peer;
use hyper::Method;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Decision {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Rule {
    action: Decision,
    network: Network,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(try_from = "String", into = "String")]
enum Network {
    All,
    Unix,
    Cidr(IpNet),
}

impl TryFrom<String> for Network {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == "all" {
            return Ok(Self::All);
        }
        if value == "unix:" {
            return Ok(Self::Unix);
        }
        let cidr = value
            .parse::<IpNet>()
            .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| "invalid access rule network")?;
        Ok(Self::Cidr(cidr.trunc()))
    }
}

impl From<Network> for String {
    fn from(value: Network) -> Self {
        match value {
            Network::All => "all".into(),
            Network::Unix => "unix:".into(),
            Network::Cidr(cidr) => cidr.to_string(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct MethodRules {
    method: String,
    rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct LimitExcept {
    methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<Vec<Rule>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<Vec<Rule>>,
    methods: Vec<MethodRules>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_except: Option<LimitExcept>,
}

impl Policy {
    pub(crate) fn inherit_rules(&mut self, parent: &Self) {
        if self.rules.is_none() && self.limit_except.is_some() {
            self.rules.clone_from(&parent.rules);
        }
    }

    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        let mut methods = HashSet::new();
        anyhow::ensure!(
            self.methods.len() <= 16
                && self.rules.as_ref().map_or(0, Vec::len)
                    + self
                        .methods
                        .iter()
                        .map(|item| item.rules.len())
                        .sum::<usize>()
                    + self
                        .limit_except
                        .as_ref()
                        .and_then(|group| group.rules.as_ref())
                        .map_or(0, Vec::len)
                    <= 256,
            "access policy exceeds its method or rule budget"
        );
        if let Some(group) = &self.limit_except {
            anyhow::ensure!(
                self.methods.is_empty()
                    && (1..=16).contains(&group.methods.len())
                    && group.methods.iter().all(|name| {
                        matches!(
                            name.as_str(),
                            "GET"
                                | "HEAD"
                                | "POST"
                                | "PUT"
                                | "DELETE"
                                | "MKCOL"
                                | "COPY"
                                | "MOVE"
                                | "OPTIONS"
                                | "PROPFIND"
                                | "PROPPATCH"
                                | "LOCK"
                                | "UNLOCK"
                                | "PATCH"
                        ) && methods.insert(name)
                    }),
                "invalid access limit_except methods"
            );
        }
        for group in &self.methods {
            anyhow::ensure!(
                group.method.len() <= 16
                    && group.method.bytes().all(|b| b.is_ascii_uppercase())
                    && !group.method.is_empty()
                    && methods.insert(&group.method),
                "invalid or duplicate access method"
            );
        }
        Ok(())
    }

    pub(crate) fn decide(&self, method: &Method, client: Peer) -> Option<Decision> {
        let base = self.rules.as_deref().unwrap_or_default();
        let mut rules = self
            .methods
            .iter()
            .find(|entry| entry.method == method.as_str())
            .map_or(base, |entry| &entry.rules);
        if let Some(group) = &self.limit_except {
            let exempt = group
                .methods
                .iter()
                .any(|name| name == method.as_str() || (method == Method::HEAD && name == "GET"));
            if let Some(exception) = group.rules.as_deref().filter(|_| !exempt) {
                rules = exception;
            }
        }
        let client = match client {
            Peer::Ip(IpAddr::V6(ip))
                if rules.iter().any(|rule| {
                    matches!(rule.network, Network::All | Network::Cidr(IpNet::V4(_)))
                }) =>
            {
                ip.to_ipv4_mapped().map_or(client, |ip| Peer::Ip(ip.into()))
            }
            _ => client,
        };
        rules
            .iter()
            .find(|rule| match &rule.network {
                Network::All => true,
                Network::Unix => client == Peer::Unix,
                Network::Cidr(cidr) => client.ip().is_some_and(|ip| cidr.contains(&ip)),
            })
            .map(|rule| rule.action)
    }
}
