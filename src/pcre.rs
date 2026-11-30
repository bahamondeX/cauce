//! Explicit PCRE2 interpreter with aggregate request bounds and owned captures.
use bytes::Bytes;
use std::{
    cell::RefCell,
    ffi::{c_int, c_uint, c_void, CStr},
    ops::Range,
    ptr::NonNull,
    sync::Arc,
};

const CAPTURE_COUNT: usize = 17;
const MAX_INPUT: usize = 8_192;

unsafe extern "C" {
    fn cauce_pcre_compile(pattern: *const u8, length: usize, caseless: c_int) -> *mut c_void;
    fn cauce_pcre_free(code: *mut c_void);
    fn cauce_pcre_capture_count(code: *const c_void) -> c_uint;
    fn cauce_pcre_name(
        code: *const c_void,
        index: c_uint,
        group: *mut c_uint,
    ) -> *const libc::c_char;
    fn cauce_pcre_scratch_new() -> *mut c_void;
    fn cauce_pcre_scratch_free(scratch: *mut c_void);
    fn cauce_pcre_match_scratch(
        scratch: *mut c_void,
        code: *const c_void,
        subject: *const u8,
        length: usize,
        steps: *mut u32,
        ranges: *mut usize,
    ) -> c_int;
}

struct Code(NonNull<c_void>);

// PCRE2 permits concurrent matches against immutable compiled code. The C
// adapter uses separate interpreter scratch per executing thread.
unsafe impl Send for Code {}
unsafe impl Sync for Code {}

impl Drop for Code {
    fn drop(&mut self) {
        // The adapter returns one owned pcre2_code and never mutates it.
        unsafe { cauce_pcre_free(self.0.as_ptr()) }
    }
}

struct Scratch(NonNull<c_void>);

impl Drop for Scratch {
    fn drop(&mut self) {
        unsafe { cauce_pcre_scratch_free(self.0.as_ptr()) }
    }
}

thread_local! {
    static MATCH_SCRATCH: RefCell<Option<Scratch>> = const { RefCell::new(None) };
}

#[derive(Clone)]
pub(crate) struct Pattern {
    code: Arc<Code>,
    metadata: Arc<Metadata>,
}

#[derive(Debug, PartialEq)]
struct Metadata {
    source: Box<str>,
    insensitive: bool,
    groups: usize,
    names: Box<[(Box<str>, usize)]>,
}

impl std::fmt::Debug for Pattern {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pattern")
            .field("groups", &self.metadata.groups)
            .finish()
    }
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.metadata == other.metadata
    }
}

pub(crate) struct Budget {
    candidates: u8,
    input_bytes: usize,
    steps: u32,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            candidates: 64,
            input_bytes: 65_536,
            steps: 16_384,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MatchError {
    Limit,
    Engine,
}

#[derive(Clone)]
pub(crate) struct Captures {
    ranges: Box<[usize; CAPTURE_COUNT * 2]>,
    subject: Option<Bytes>,
    metadata: Arc<Metadata>,
}

impl Captures {
    pub(crate) fn bind(mut self, subject: &[u8]) -> Self {
        self.subject = Some(Bytes::copy_from_slice(subject));
        self
    }

    pub(crate) fn get<'a>(&'a self, subject: &'a [u8], key: &str) -> Option<&'a [u8]> {
        let index = key.parse::<usize>().ok().or_else(|| {
            self.metadata
                .names
                .iter()
                .find_map(|(name, index)| (name.as_ref() == key).then_some(*index))
        })?;
        let subject = self.subject.as_deref().unwrap_or(subject);
        self.range(index).and_then(|range| subject.get(range))
    }

    fn range(&self, index: usize) -> Option<Range<usize>> {
        if index > self.metadata.groups {
            return None;
        }
        let [start, end] = self.ranges[index * 2..index * 2 + 2] else {
            unreachable!()
        };
        (start != usize::MAX).then_some(start..end)
    }
}

impl Pattern {
    pub(crate) fn compile(pattern: &str, insensitive: bool) -> Result<Self, &'static str> {
        if pattern.is_empty() || pattern.len() > 256 {
            return Err("PCRE2 pattern must contain 1 to 256 bytes");
        }
        // The adapter reads the supplied bytes during compilation and owns
        // a separately allocated code object after successful compilation.
        let code =
            unsafe { cauce_pcre_compile(pattern.as_ptr(), pattern.len(), insensitive.into()) };
        let code = Arc::new(Code(
            NonNull::new(code).ok_or("invalid or oversized PCRE2 pattern")?,
        ));
        let mut names: Vec<(Box<str>, usize)> = Vec::new();
        // The name table belongs to the immutable code. Copy it during compilation.
        let groups = unsafe { cauce_pcre_capture_count(code.0.as_ptr()) } as usize;
        for index in 0..groups as c_uint {
            let mut group = 0;
            let name = unsafe { cauce_pcre_name(code.0.as_ptr(), index, &mut group) };
            if name.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr(name) }
                .to_str()
                .map_err(|_| "invalid PCRE2 capture name")?;
            if names.iter().any(|(known, _)| known.as_ref() == name) {
                return Err("duplicate PCRE2 capture names are unsupported");
            }
            names.push((name.into(), group as usize));
        }
        Ok(Self {
            code,
            metadata: Arc::new(Metadata {
                source: pattern.into(),
                insensitive,
                groups,
                names: names.into_boxed_slice(),
            }),
        })
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.metadata.names.iter().map(|(name, _)| name.as_ref())
    }

    pub(crate) fn matches(
        &self,
        input: &[u8],
        budget: &mut Budget,
    ) -> Result<Option<Captures>, MatchError> {
        if input.len() > MAX_INPUT
            || budget.candidates == 0
            || budget.steps == 0
            || budget.input_bytes < input.len()
        {
            return Err(MatchError::Limit);
        }
        budget.candidates -= 1;
        budget.input_bytes -= input.len();
        let mut ranges = [usize::MAX; CAPTURE_COUNT * 2];
        // The call is synchronous. No borrow, callout pointer or capture data
        // escapes the thread-local interpreter scratch.
        let result = MATCH_SCRATCH.with(|cell| {
            let mut slot = cell.try_borrow_mut().map_err(|_| MatchError::Engine)?;
            if slot.is_none() {
                let scratch =
                    NonNull::new(unsafe { cauce_pcre_scratch_new() }).ok_or(MatchError::Engine)?;
                *slot = Some(Scratch(scratch));
            }
            let scratch = slot.as_ref().expect("initialized interpreter scratch");
            Ok::<_, MatchError>(unsafe {
                cauce_pcre_match_scratch(
                    scratch.0.as_ptr(),
                    self.code.0.as_ptr(),
                    input.as_ptr(),
                    input.len(),
                    &mut budget.steps,
                    ranges.as_mut_ptr(),
                )
            })
        })?;
        match result {
            1 => Ok(Some(Captures {
                ranges: Box::new(ranges),
                subject: None,
                metadata: self.metadata.clone(),
            })),
            0 => Ok(None),
            -2 => Err(MatchError::Limit),
            _ => Err(MatchError::Engine),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_offsets_and_named_captures_survive_match_data_teardown() {
        let pattern = Pattern::compile(r"^/(?<word>[a-z]+)/(\k<word>)$", true).unwrap();
        let subject = b"/Example/example";
        let captures = pattern
            .matches(subject, &mut Budget::default())
            .unwrap()
            .unwrap();
        drop(pattern);
        assert_eq!(captures.get(subject, "word"), Some(&b"Example"[..]));
        assert_eq!(captures.get(subject, "2"), Some(&b"example"[..]));
        assert!(captures.get(subject, "missing").is_none());
    }

    #[test]
    fn bounded_backtracking_and_ordinary_no_match_have_distinct_outcomes() {
        let pattern = Pattern::compile(r"(*NO_START_OPT)^(a+)+$", false).unwrap();
        let subject = format!("{}!", "a".repeat(128));
        assert!(matches!(
            pattern.matches(subject.as_bytes(), &mut Budget::default()),
            Err(MatchError::Limit)
        ));
        assert!(matches!(
            pattern.matches(b"b", &mut Budget::default()),
            Ok(None)
        ));
        let mut budget = Budget::default();
        for _ in 0..64 {
            assert!(matches!(pattern.matches(b"b", &mut budget), Ok(None)));
        }
        assert!(matches!(
            pattern.matches(b"b", &mut budget),
            Err(MatchError::Limit)
        ));
    }
}
