//! Bounded directory representations for explicitly enabled autoindex routes.
use super::{index_uri, open_child, Directory, Policy, MAX_LIST_BYTES, MAX_LIST_ENTRIES};
use serde::{Deserialize, Serialize};
use std::{fmt::Write, fs::File, io};
use time::OffsetDateTime;

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) enabled: Option<bool>,
    format: Option<Format>,
    exact_size: Option<bool>,
    localtime: Option<bool>,
}

impl Settings {
    pub(crate) fn inherit(self, parent: Self) -> Self {
        Self {
            enabled: self.enabled.or(parent.enabled),
            format: self.format.or(parent.format),
            exact_size: self.exact_size.or(parent.exact_size),
            localtime: self.localtime.or(parent.localtime),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Format {
    #[default]
    Html,
    Xml,
    Json,
    Jsonp,
}

pub(super) struct Listing {
    pub(super) data: String,
    pub(super) media_type: &'static str,
}

pub(super) struct Input {
    path: String,
    query: Option<String>,
    head: bool,
}

impl Input {
    pub(super) fn new(uri: &hyper::Uri, head: bool) -> Self {
        Self {
            path: uri.path().into(),
            query: uri.query().map(str::to_owned),
            head,
        }
    }
}

struct Entry {
    name: String,
    directory: bool,
    modified: OffsetDateTime,
    size: u64,
}

pub(super) fn render(policy: &Policy, file: &File, input: &Input) -> io::Result<Listing> {
    let settings = policy.autoindex;
    let mut format = settings.format.unwrap_or_default();
    let callback = if format == Format::Jsonp {
        let callback = input
            .query
            .as_deref()
            .unwrap_or("")
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find_map(|(key, value)| key.eq_ignore_ascii_case("callback").then_some(value))
            .unwrap_or("");
        if callback.is_empty() {
            format = Format::Json;
        } else if callback.len() > 128
            || !callback.split('.').all(|part| {
                let mut chars = part.bytes();
                chars
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                    && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        callback
    } else {
        ""
    };
    let media_type = match format {
        Format::Html => "text/html",
        Format::Xml => "text/xml; charset=utf-8",
        Format::Json => "application/json",
        Format::Jsonp => "application/javascript",
    };
    let mut data = String::new();
    if input.head {
        return Ok(Listing { data, media_type });
    }

    let dir = Directory::open(file)?;
    let mut entries = Vec::new();
    for i in 0..=4096 {
        let Some(name) = dir.next() else { break };
        if i == 4096 {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        if name.first() == Some(&b'.') || !policy.permitted(&name) {
            continue;
        }
        let Ok(name) = String::from_utf8(name) else {
            continue;
        };
        let Ok(entry) = open_child(file, name.as_bytes(), false) else {
            continue;
        };
        let metadata = entry.metadata()?;
        if metadata.is_dir() || metadata.is_file() {
            if entries.len() == MAX_LIST_ENTRIES {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            use std::os::unix::fs::MetadataExt;
            let timestamp = metadata.mtime();
            if !(0..253_402_300_800).contains(&timestamp) {
                continue;
            }
            let modified =
                OffsetDateTime::from_unix_timestamp(timestamp).map_err(io::Error::other)?;
            entries.push(Entry {
                name,
                directory: metadata.is_dir(),
                modified,
                size: metadata.len(),
            });
        }
    }
    entries.sort_unstable_by(|a, b| {
        b.directory
            .cmp(&a.directory)
            .then_with(|| a.name.cmp(&b.name))
    });

    match format {
        Format::Html => {
            let path = escape(&input.path);
            let _ = write!(data, "<html>\r\n<head><title>Index of {path}</title></head>\r\n<body>\r\n<h1>Index of {path}</h1><hr><pre><a href=\"../\">../</a>\r\n");
        }
        Format::Xml => data.push_str("<?xml version=\"1.0\"?>\r\n<list>\r\n"),
        Format::Json => data.push('['),
        Format::Jsonp => {
            let _ = write!(data, "/* callback */\r\n{callback}([");
        }
    }
    let timezone = if format == Format::Html && settings.localtime == Some(true) {
        local_offset()
    } else {
        time::Duration::ZERO
    };
    for (index, entry) in entries.iter().enumerate() {
        let kind = if entry.directory { "directory" } else { "file" };
        match format {
            Format::Html => html(
                &mut data,
                entry,
                settings.exact_size.unwrap_or(true),
                timezone,
            ),
            Format::Xml => {
                let dt = entry.modified;
                let _ = write!(
                    data,
                    "<{kind} mtime=\"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z\"",
                    dt.year(),
                    u8::from(dt.month()),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second()
                );
                if !entry.directory {
                    let _ = write!(data, " size=\"{}\"", entry.size);
                }
                let _ = write!(data, ">{}</{kind}>\r\n", escape(&entry.name));
            }
            Format::Json | Format::Jsonp => {
                if index > 0 {
                    data.push(',');
                }
                let name = serde_json::to_string(&entry.name).expect("JSON string");
                let date = httpdate::fmt_http_date(entry.modified.into());
                let _ = write!(
                    data,
                    "\r\n{{ \"name\":{name}, \"type\":\"{kind}\", \"mtime\":\"{date}\""
                );
                if !entry.directory {
                    let _ = write!(data, ", \"size\":{}", entry.size);
                }
                data.push_str(" }");
            }
        }
        if data.len() > MAX_LIST_BYTES - 32 {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
    }
    data.push_str(match format {
        Format::Html => "</pre><hr></body>\r\n</html>\r\n",
        Format::Xml => "</list>\r\n",
        Format::Json => "\r\n]",
        Format::Jsonp => "\r\n]);",
    });
    Ok(Listing { data, media_type })
}

fn escape(name: &str) -> String {
    let mut output = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            _ => output.push(ch),
        }
    }
    output
}

fn local_offset() -> time::Duration {
    // Match the current server offset used for the whole listing.
    let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    if unsafe { libc::localtime_r(&now, local.as_mut_ptr()) }.is_null() {
        return time::Duration::ZERO;
    }
    time::Duration::seconds(unsafe { local.assume_init() }.tm_gmtoff)
}

fn html(data: &mut String, entry: &Entry, exact: bool, timezone: time::Duration) {
    const WIDTH: usize = 50;
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let dt = entry.modified + timezone;
    let slash = if entry.directory { "/" } else { "" };
    let _ = write!(
        data,
        "<a href=\"{}{slash}\">",
        index_uri(entry.name.as_bytes())
    );
    let len = entry.name.chars().count();
    if len > WIDTH {
        let clipped = entry.name.char_indices().nth(WIDTH - 3).unwrap().0;
        let _ = write!(data, "{}..&gt;</a>", escape(&entry.name[..clipped]));
    } else {
        let slash = if len < WIDTH { slash } else { "" };
        let _ = write!(
            data,
            "{}{slash}</a>{:width$}",
            escape(&entry.name),
            "",
            width = WIDTH - len - slash.len()
        );
    }
    let month = MONTHS[usize::from(u8::from(dt.month()) - 1)];
    let _ = write!(
        data,
        " {:02}-{month}-{} {:02}:{:02} ",
        dt.day(),
        dt.year(),
        dt.hour(),
        dt.minute()
    );
    if exact {
        if entry.directory {
            let _ = write!(data, "{:>19}", "-");
        } else {
            let _ = write!(data, "{:>19}", entry.size);
        }
    } else if entry.directory {
        let _ = write!(data, "{:>7}", "-");
    } else if let Some((_, unit, scale)) = [
        (1 << 30, 1 << 30, 'G'),
        (1 << 20, 1 << 20, 'M'),
        (10_000, 1 << 10, 'K'),
    ]
    .into_iter()
    .find(|(threshold, _, _)| entry.size >= *threshold)
    {
        let size = entry.size / unit + u64::from(entry.size % unit >= unit / 2);
        let _ = write!(data, "{size:>6}{scale}");
    } else {
        let _ = write!(data, "{:>7}", entry.size);
    }
    data.push_str("\r\n");
}
