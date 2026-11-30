//! Request-local, same-authority navigation under a shared transition budget.
use crate::config::Route;
use hyper::{header::HeaderValue, http::uri::PathAndQuery, StatusCode, Uri};
use serde::{Deserialize, Serialize};

const MAX_LOCATION_TRANSITIONS: u8 = 10;

#[derive(Clone, Copy)]
pub(crate) enum Transition {
    Rewrite,
    Named,
    ErrorPage,
    TryFiles,
    Index,
    Upstream,
}

enum Entry {
    External,
    ServerRewrite,
    Subrequest,
    Location(Transition),
}

pub(crate) struct Navigation {
    entry: Entry,
    remaining: u8,
    error_status: Option<StatusCode>,
    errors_disabled: bool,
}

impl Default for Navigation {
    fn default() -> Self {
        Self {
            entry: Entry::External,
            remaining: MAX_LOCATION_TRANSITIONS,
            error_status: None,
            errors_disabled: false,
        }
    }
}

impl Navigation {
    pub(crate) fn subrequest() -> Self {
        Self {
            entry: Entry::Subrequest,
            ..Self::default()
        }
    }
    pub(crate) fn external(&self) -> bool {
        matches!(self.entry, Entry::External)
    }

    pub(crate) fn server_rewrite(&mut self) {
        self.entry = Entry::ServerRewrite;
    }

    pub(crate) fn enter(&mut self, transition: Transition) -> bool {
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return false;
        };
        self.remaining = remaining;
        self.entry = Entry::Location(transition);
        true
    }

    pub(crate) fn allowed(&self, route: &Route) -> bool {
        match self.entry {
            Entry::External => route.internal != Some(true),
            Entry::Location(Transition::Upstream) => route.internal == Some(true),
            Entry::ServerRewrite | Entry::Subrequest | Entry::Location(_) => true,
        }
    }

    pub(crate) fn error_page(&mut self, route: &Route, status: StatusCode) -> Option<Page> {
        if self.errors_disabled {
            return None;
        }
        let page = route.http_policy.error_pages.as_ref()?.select(status)?;
        self.errors_disabled = !route.http_policy.recursive_error_pages.unwrap_or(false);
        self.error_status = page.status;
        Some(page)
    }

    pub(crate) fn response_status(&self, received: StatusCode, sent_response: bool) -> StatusCode {
        if sent_response || received.is_success() {
            self.error_status.unwrap_or(received)
        } else {
            received
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) enum Destination {
    Path(PathAndQuery),
    Named(Box<str>),
}

impl TryFrom<String> for Destination {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if let Some(name) = value.strip_prefix('@') {
            if crate::config::identifier(name) {
                return Ok(Self::Named(name.into()));
            }
            return Err("invalid named location");
        }
        Self::path(value.as_bytes(), None)
    }
}

impl From<Destination> for String {
    fn from(destination: Destination) -> Self {
        match destination {
            Destination::Path(path) => path.to_string(),
            Destination::Named(name) => format!("@{name}"),
        }
    }
}

impl Destination {
    pub(crate) fn path(value: &[u8], args: Option<&str>) -> Result<Self, &'static str> {
        let target = crate::actions::rewrite_target(value, args, crate::actions::Query::Preserve)
            .map_err(|()| "invalid internal destination")?;
        if target.path().split('%').skip(1).any(|part| {
            !part
                .as_bytes()
                .get(..2)
                .is_some_and(|octets| octets.iter().all(u8::is_ascii_hexdigit))
        }) {
            return Err("invalid encoded internal destination");
        }
        Ok(Self::Path(target))
    }

    pub(crate) fn named(&self) -> Option<&str> {
        match self {
            Self::Named(name) => Some(name),
            Self::Path(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "PageSpec", into = "PageSpec")]
pub(crate) struct ErrorPage {
    spec: PageSpec,
    target: PageTarget,
    status: Option<StatusCode>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PageSpec {
    statuses: Vec<u16>,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_status: Option<StatusOverride>,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
enum StatusOverride {
    Code(u16),
    Mode(StatusMode),
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum StatusMode {
    Destination,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PageTarget {
    Internal(Destination),
    External(HeaderValue),
}

pub(crate) struct Page {
    pub(crate) target: PageTarget,
    pub(crate) status: Option<StatusCode>,
}

impl ErrorPage {
    pub(crate) fn named(&self) -> Option<&str> {
        match &self.target {
            PageTarget::Internal(destination) => destination.named(),
            PageTarget::External(_) => None,
        }
    }
}

impl TryFrom<PageSpec> for ErrorPage {
    type Error = anyhow::Error;

    fn try_from(spec: PageSpec) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !spec.statuses.is_empty()
                && spec.statuses.len() <= 32
                && spec
                    .statuses
                    .iter()
                    .all(|status| (300..=599).contains(status)),
            "invalid error page source statuses"
        );
        let status = match spec.response_status {
            Some(StatusOverride::Code(code)) if (200..=599).contains(&code) => {
                Some(StatusCode::from_u16(code)?)
            }
            Some(StatusOverride::Code(_)) => anyhow::bail!("invalid error page response status"),
            _ => None,
        };
        let target = if spec.target.starts_with(['/', '@']) {
            PageTarget::Internal(
                Destination::try_from(spec.target.clone()).map_err(anyhow::Error::msg)?,
            )
        } else {
            let uri = spec.target.parse::<Uri>()?;
            anyhow::ensure!(
                spec.target.len() <= 4096
                    && !spec.target.contains('#')
                    && matches!(uri.scheme_str(), Some("http" | "https"))
                    && uri
                        .authority()
                        .is_some_and(|host| !host.as_str().contains('@')),
                "invalid external error page"
            );
            PageTarget::External(HeaderValue::from_str(&spec.target)?)
        };
        Ok(Self {
            spec,
            target,
            status,
        })
    }
}

impl From<ErrorPage> for PageSpec {
    fn from(page: ErrorPage) -> Self {
        page.spec
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct ErrorPages(Box<[ErrorPage]>);

impl ErrorPages {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.0.len() <= 32, "too many error page rules");
        Ok(())
    }

    pub(crate) fn named(&self) -> impl Iterator<Item = &str> {
        self.0.iter().filter_map(ErrorPage::named)
    }

    fn select(&self, status: StatusCode) -> Option<Page> {
        let rule = self
            .0
            .iter()
            .find(|page| page.spec.statuses.contains(&status.as_u16()))?;
        let status = match (&rule.target, rule.spec.response_status) {
            (PageTarget::External(_), _) => Some(
                rule.status
                    .filter(|value| matches!(value.as_u16(), 301 | 302 | 303 | 307 | 308))
                    .unwrap_or(StatusCode::FOUND),
            ),
            (_, None) => Some(status),
            (_, Some(_)) => rule.status,
        };
        Some(Page {
            target: rule.target.clone(),
            status,
        })
    }
}
