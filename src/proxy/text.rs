//! Marker replacement towards a host and value masking on the way back. Both
//! work on plain bytes and never see a connection.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Every marker starts with this text, so that a leaked one is easy to recognize.
const PREFIX: &str = "AGENTSECRETS";
/// Prefix plus 160 random bits in hexadecimal. All markers have the same length.
pub(super) const MARKER: usize = PREFIX.len() + 40;
/// Characters that need no encoding in a query, path or form.
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Build one marker from fresh random bytes.
pub(super) fn marker(random: &[u8; 32]) -> String {
    let mut marker = PREFIX.to_owned();
    for byte in &random[..20] {
        marker.push_str(&format!("{byte:02x}"));
    }
    marker
}

/// The form a value takes at the place where its marker stood.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Encoding {
    Raw,
    Json,
    Percent,
}

/// Encode without leaving a copy in a reallocated buffer.
fn encode(value: &str, encoding: Encoding) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(6 * value.len() + 2));
    match encoding {
        Encoding::Raw => out.extend_from_slice(value.as_bytes()),
        Encoding::Percent => {
            for part in utf8_percent_encode(value, UNRESERVED) {
                out.extend_from_slice(part.as_bytes());
            }
        }
        Encoding::Json => {
            // Writing a string to memory cannot fail. The quotes are dropped.
            let _ = serde_json::to_writer(&mut *out, value);
            out.pop();
            if !out.is_empty() {
                out.remove(0);
            }
        }
    }
    out
}

/// A marker found at a byte offset, with the index of its key.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Hit {
    at: usize,
    pub(super) key: usize,
}

/// Find every marker of this run.
pub(super) fn find(text: &[u8], markers: &[String]) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut at = 0;
    while at + MARKER <= text.len() {
        let rest = &text[at..];
        if rest.starts_with(PREFIX.as_bytes())
            && let Some(key) = markers.iter().position(|m| rest.starts_with(m.as_bytes()))
        {
            hits.push(Hit { at, key });
            at += MARKER;
        } else {
            at += 1;
        }
    }
    hits
}

/// Bytes at the end that could still become a marker.
pub(super) fn unfinished(text: &[u8], markers: &[String]) -> usize {
    (1..MARKER.min(text.len() + 1))
        .rev()
        .find(|n| {
            let tail = &text[text.len() - n..];
            markers.iter().any(|m| m.as_bytes().starts_with(tail))
        })
        .unwrap_or(0)
}

/// Replace all hits in one exactly sized buffer. `None` means that the result
/// would exceed `limit` or that a value is missing.
pub(super) fn replace(
    text: &[u8],
    hits: &[Hit],
    values: &[Option<Zeroizing<String>>],
    encoding: Encoding,
    limit: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    let encoded: Vec<_> = values
        .iter()
        .map(|value| value.as_ref().map(|value| encode(value, encoding)))
        .collect();
    let mut size = text.len();
    for hit in hits {
        size = size - MARKER + encoded.get(hit.key)?.as_ref()?.len();
        if size > limit.saturating_add(text.len()) {
            return None;
        }
    }
    if size > limit {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    let mut start = 0;
    for hit in hits {
        out.extend_from_slice(&text[start..hit.at]);
        out.extend_from_slice(encoded[hit.key].as_ref()?);
        start = hit.at + MARKER;
    }
    out.extend_from_slice(&text[start..]);
    Some(out)
}

/// Texts that must not return to the client, each with its substitute.
pub(super) struct Secrets {
    items: Vec<(Zeroizing<String>, String)>,
    /// First bytes at which a match can start.
    starts: [bool; 256],
}

impl Secrets {
    /// Collect nonempty texts. The first substitute of a repeated text wins.
    pub(super) fn new(items: impl IntoIterator<Item = (Zeroizing<String>, String)>) -> Self {
        let mut secrets = Self {
            items: Vec::new(),
            starts: [false; 256],
        };
        for (text, substitute) in items {
            secrets.add(text, substitute);
        }
        secrets
    }

    /// Whether a text is already masked.
    pub(super) fn contains(&self, text: &str) -> bool {
        self.items.iter().any(|(known, _)| **known == text)
    }

    /// Extend a copy, for a value first used on an open connection.
    pub(super) fn with(&self, text: Zeroizing<String>, substitute: String) -> Self {
        let mut items = self.items.clone();
        items.push((text, substitute));
        Self::new(items)
    }

    fn add(&mut self, text: Zeroizing<String>, substitute: String) {
        let Some(first) = text.chars().next() else {
            return;
        };
        if self.contains(&text) {
            return;
        }
        spellings(first, |spelling, _| {
            self.starts[usize::from(spelling[0])] = true;
        });
        // Any byte can also be percent-encoded.
        self.starts[usize::from(b'%')] = true;
        self.items.push((text, substitute));
    }

    /// The longest match at `at`, and whether more input could change it.
    fn matches(&self, input: &[u8], at: usize) -> (Option<(usize, &str)>, bool) {
        let mut best: Option<(usize, &str)> = None;
        let mut open = false;
        if !self.starts[usize::from(input[at])] {
            return (best, open);
        }
        for (text, substitute) in &self.items {
            let mut ends = vec![at];
            for c in text.chars() {
                let mut next = Vec::new();
                spellings(c, |spelling, hex| {
                    for &from in &ends {
                        spelled(input, from, spelling, hex, &mut next, &mut open);
                    }
                });
                next.sort_unstable();
                next.dedup();
                ends = next;
                if ends.is_empty() {
                    break;
                }
            }
            if let Some(&end) = ends.last()
                && best.is_none_or(|(longest, _)| end > longest)
            {
                best = Some((end, substitute));
            }
        }
        (best, open)
    }

    /// Mask a complete text, such as a header value.
    pub(super) fn mask(self: &Arc<Self>, input: &[u8]) -> Vec<u8> {
        let mut masker = Masker::new(Arc::clone(self));
        let mut out = masker.push(input);
        out.extend_from_slice(&masker.finish());
        out
    }
}

/// Call `visit` with every byte string that can stand for one character, before
/// percent-encoding: itself, its JSON escapes and the form encoding of a space.
/// The flag marks an escape whose hexadecimal digits can have any case.
fn spellings(c: char, mut visit: impl FnMut(&[u8], bool)) {
    visit(c.encode_utf8(&mut [0; 4]).as_bytes(), false);
    let short = match c {
        '"' | '\\' | '/' => Some(c as u8),
        '\u{8}' => Some(b'b'),
        '\u{c}' => Some(b'f'),
        '\n' => Some(b'n'),
        '\r' => Some(b'r'),
        '\t' => Some(b't'),
        _ => None,
    };
    if let Some(short) = short {
        visit(&[b'\\', short], false);
    }
    if c == ' ' {
        visit(b"+", false);
    }
    let mut escape = [0; 12];
    let mut len = 0;
    for unit in c.encode_utf16(&mut [0; 2]) {
        escape[len..len + 2].copy_from_slice(b"\\u");
        for (i, shift) in [12, 8, 4, 0].into_iter().enumerate() {
            escape[len + 2 + i] = b"0123456789abcdef"[usize::from(*unit >> shift & 0xf)];
        }
        len += 6;
    }
    visit(&escape[..len], true);
}

/// Follow one spelling from `from`, where each byte may be percent-encoded.
/// Collect the ends of complete matches and note if the input ends too early.
fn spelled(
    input: &[u8],
    from: usize,
    spelling: &[u8],
    hex: bool,
    ends: &mut Vec<usize>,
    open: &mut bool,
) {
    let Some((&byte, rest)) = spelling.split_first() else {
        ends.push(from);
        return;
    };
    let Some(&actual) = input.get(from) else {
        *open = true;
        return;
    };
    let same = |found: u8| found == byte || hex && found.eq_ignore_ascii_case(&byte);
    if same(actual) {
        spelled(input, from + 1, rest, hex, ends, open);
    }
    if actual == b'%' {
        let digit = |at: usize| input.get(at).map(|&c| char::from(c).to_digit(16));
        match (digit(from + 1), digit(from + 2)) {
            (Some(Some(high)), Some(Some(low))) if same((high << 4 | low) as u8) => {
                spelled(input, from + 3, rest, hex, ends, open);
            }
            (None, _) | (Some(Some(_)), None) => *open = true,
            _ => {}
        }
    }
}

/// Masks one stream. Only text that may be the start of a match is held back.
pub(super) struct Masker {
    secrets: Arc<Secrets>,
    held: Zeroizing<Vec<u8>>,
}

impl Masker {
    pub(super) fn new(secrets: Arc<Secrets>) -> Self {
        Self {
            secrets,
            held: Zeroizing::default(),
        }
    }

    /// Return everything that later input cannot change.
    pub(super) fn push(&mut self, input: &[u8]) -> Vec<u8> {
        if self.held.is_empty() {
            return self.advance(input, false);
        }
        let mut joined = Zeroizing::new(Vec::with_capacity(self.held.len() + input.len()));
        joined.extend_from_slice(&self.held);
        joined.extend_from_slice(input);
        self.advance(&joined, false)
    }

    /// Resolve the held text at the end of the stream.
    pub(super) fn finish(&mut self) -> Vec<u8> {
        let held = std::mem::take(&mut self.held);
        self.advance(&held, true)
    }

    fn advance(&mut self, input: &[u8], last: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut at = 0;
        'input: while at < input.len() {
            let (found, open) = self.secrets.matches(input, at);
            if open && !last {
                break;
            }
            let Some((mut end, substitute)) = found else {
                out.push(input[at]);
                at += 1;
                continue;
            };
            // Cover matches that overlap this one, so that no tail of them remains.
            let mut inner = at + 1;
            while inner < end {
                let (found, open) = self.secrets.matches(input, inner);
                if open && !last {
                    break 'input;
                }
                end = found.map_or(end, |(other, _)| end.max(other));
                inner += 1;
            }
            out.extend_from_slice(substitute.as_bytes());
            at = end;
        }
        self.held = Zeroizing::new(input[at..].to_vec());
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "Test assertions")]
mod tests {
    use super::*;

    fn secrets(items: &[(&str, &str)]) -> Arc<Secrets> {
        Arc::new(Secrets::new(items.iter().map(|(text, substitute)| {
            (Zeroizing::new((*text).to_owned()), (*substitute).to_owned())
        })))
    }

    /// Mask with every possible split into three chunks.
    fn at_every_split(secrets: &Arc<Secrets>, input: &[u8]) -> Vec<u8> {
        let whole = secrets.mask(input);
        for a in 0..=input.len() {
            for b in a..=input.len() {
                let mut masker = Masker::new(Arc::clone(secrets));
                let mut out = masker.push(&input[..a]);
                out.extend(masker.push(&input[a..b]));
                out.extend(masker.push(&input[b..]));
                out.extend(masker.finish());
                assert_eq!(out, whole, "split at {a} and {b}");
            }
        }
        whole
    }

    /// Every encoding of one awkward value is masked, whichever escapes a host chose.
    #[test]
    fn masks_every_encoding_at_every_split() {
        let value = "a\"\\/%+ é😀z";
        let secrets = secrets(&[(value, "<M>")]);
        let json = serde_json::to_string(value).unwrap();
        for encoded in [
            value.to_owned(),
            json[1..json.len() - 1].to_owned(),
            "a\\u0022\\u005C\\/%+ \\u00e9\\uD83D\\ude00z".to_owned(),
            utf8_percent_encode(value, UNRESERVED).to_string(),
            "a%22%5c%2f%25%2b+%c3%a9%f0%9f%98%80z".to_owned(),
            "a%5C%22%5C%5C/%25%2B%20%5Cu00e9%F0%9F%98%80z".to_owned(),
        ] {
            let input = format!("x{encoded}y");
            assert_eq!(
                at_every_split(&secrets, input.as_bytes()),
                b"x<M>y",
                "{encoded}"
            );
        }
        let near = "xa\"\\/%+ é😀Zy a%2";
        assert_eq!(at_every_split(&secrets, near.as_bytes()), near.as_bytes());
    }

    /// The longest match wins, overlaps leave no tail and unrelated bytes survive.
    #[test]
    fn longest_match_and_overlaps() {
        let nested = secrets(&[("key", "<1>"), ("key-long", "<2>"), ("", "<3>")]);
        assert_eq!(
            at_every_split(&nested, b"key-lon key-long key"),
            b"<1>-lon <2> <1>"
        );
        let overlapping = secrets(&[("abcd", "<1>"), ("cdef", "<2>")]);
        assert_eq!(
            at_every_split(&overlapping, b"\xffabcdefg\0"),
            b"\xff<1>g\0"
        );
        let repeated = secrets(&[("abab", "<1>")]);
        assert_eq!(at_every_split(&repeated, b"abababab-aba"), b"<1>-aba");
        // A percent sign in the value is not confused with an encoded byte.
        let percent = secrets(&[("%41b", "<1>")]);
        assert_eq!(at_every_split(&percent, b"%41b %2541b Ab"), b"<1> <1> Ab");
    }

    /// Text without a possible match leaves at once.
    #[test]
    fn holds_back_only_a_possible_match() {
        let mut masker = Masker::new(secrets(&[("secret", "<M>")]));
        assert_eq!(masker.push(b"data: hello\n\n"), b"data: hello\n\n");
        assert_eq!(masker.push(b"data: sec"), b"data: ");
        assert_eq!(masker.push(b"ond\n\n"), b"second\n\n");
        assert_eq!(masker.push(b"sec"), b"");
        assert_eq!(masker.push(b"ret"), b"<M>");
        assert_eq!(masker.push(b"sec"), b"");
        assert_eq!(masker.finish(), b"sec");
    }

    /// Markers are found, encoded for their place and bounded after replacement.
    #[test]
    fn replaces_markers() {
        let markers = [marker(&[1; 32]), marker(&[2; 32])];
        assert!(
            markers
                .iter()
                .all(|m| m.len() == MARKER && m.bytes().all(|b| b.is_ascii_alphanumeric()))
        );
        let text = format!("a={}&b={}!{}", markers[1], markers[0], marker(&[3; 32]));
        let hits = find(text.as_bytes(), &markers);
        assert_eq!(hits.iter().map(|h| h.key).collect::<Vec<_>>(), [1, 0]);
        let values = [
            Some(Zeroizing::new("x\"\\ é".to_owned())),
            Some(Zeroizing::new("%+".to_owned())),
        ];
        let replaced = |encoding| {
            let out = replace(text.as_bytes(), &hits, &values, encoding, 1000).unwrap();
            String::from_utf8(out.to_vec())
                .unwrap()
                .replace(&marker(&[3; 32]), "other")
        };
        assert_eq!(replaced(Encoding::Raw), "a=%+&b=x\"\\ é!other");
        assert_eq!(replaced(Encoding::Json), "a=%+&b=x\\\"\\\\ é!other");
        assert_eq!(
            replaced(Encoding::Percent),
            "a=%25%2B&b=x%22%5C%20%C3%A9!other"
        );
        assert!(replace(text.as_bytes(), &hits, &values, Encoding::Raw, 20).is_none());
        assert!(replace(text.as_bytes(), &hits, &[None, None], Encoding::Raw, 1000).is_none());
        assert_eq!(unfinished(b"xxAGENT", &markers), 5);
        assert_eq!(unfinished(markers[0].as_bytes(), &markers), 0);
        assert_eq!(unfinished(b"AGENTx", &markers), 0);
    }
}
