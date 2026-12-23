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

/// How many times JSON may have been quoted inside JSON around a value.
const JSON_DEPTH: u8 = 3;
/// Bytes that [`Masker::step`] looks at before the caller can let others run.
pub(super) const STEP: usize = 8 * 1024;

/// Texts that must not return to the client, each with its substitute. They contain
/// no control characters, so no spelling of one contains a raw newline.
pub(super) struct Secrets {
    items: Vec<(Zeroizing<String>, String)>,
    /// First bytes at which a match can start.
    starts: [bool; 256],
    /// No match is longer than this. It is rounded up, because its effect is visible.
    longest: usize,
}

impl Secrets {
    /// Collect nonempty texts. The first substitute of a repeated text wins.
    pub(super) fn new(items: impl IntoIterator<Item = (Zeroizing<String>, String)>) -> Self {
        let mut secrets = Self {
            items: Vec::new(),
            starts: [false; 256],
            longest: 0,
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
        let Some(first) = text.bytes().next() else {
            return;
        };
        if self.contains(&text) {
            return;
        }
        // Any character can also be escaped or percent-encoded.
        for start in [first, b'\\', b'%'] {
            self.starts[usize::from(start)] = true;
        }
        if first == b' ' {
            self.starts[usize::from(b'+')] = true;
        }
        let length: usize = text.chars().map(|c| longest_spelling(c, JSON_DEPTH)).sum();
        self.longest = self.longest.max(length.next_power_of_two());
        self.items.push((text, substitute));
    }

    /// The end of the longest match at `at` and its substitute.
    fn find(&self, input: &[u8], at: usize) -> Option<(usize, &str)> {
        if !self.starts[usize::from(input[at])] {
            return None;
        }
        // Every escape starts with a backslash, whatever the text.
        let slashes = backslash(input, at, JSON_DEPTH);
        let mut best: Option<(usize, &str)> = None;
        let mut ends = Vec::new();
        let mut next = Vec::new();
        for (text, substitute) in &self.items {
            let mut chars = text.chars();
            ends.clear();
            if let Some(first) = chars.next() {
                plain(input, at, first, &mut ends);
                escaped(input, &slashes, first, JSON_DEPTH, &mut ends);
            }
            for c in chars {
                if ends.is_empty() {
                    break;
                }
                next.clear();
                for &from in &ends {
                    follow(input, from, c, JSON_DEPTH, &mut next);
                }
                tidy(&mut next);
                std::mem::swap(&mut ends, &mut next);
            }
            if let Some(&end) = ends.iter().max()
                && best.is_none_or(|(longest, _)| end > longest)
            {
                best = Some((end, substitute));
            }
        }
        best
    }
}

/// Keep each position once, so that ambiguous spellings do not multiply.
fn tidy(ends: &mut Vec<usize>) {
    if ends.len() > 1 {
        ends.sort_unstable();
        ends.dedup();
    }
}

/// The longest text that [`follow`] accepts for one character.
fn longest_spelling(c: char, depth: u8) -> usize {
    let plain = 3 * c.len_utf8();
    if depth == 0 {
        return plain;
    }
    let slash = longest_spelling('\\', depth - 1);
    let unicode = c.len_utf16() * (slash + 3 * 5);
    let short = if matches!(c, '"' | '\\' | '/') {
        slash + longest_spelling(c, depth - 1)
    } else {
        0
    };
    plain.max(unicode).max(short)
}

/// Collect the ends of every spelling of one character that starts at `from`: the
/// character itself or a JSON escape whose own backslashes and quotes were escaped
/// again, up to `depth` times. Each byte may also be percent-encoded.
fn follow(input: &[u8], from: usize, c: char, depth: u8, ends: &mut Vec<usize>) {
    plain(input, from, c, ends);
    escaped(input, &backslash(input, from, depth), c, depth, ends);
}

/// The ends of the backslash that starts an escape at this depth.
fn backslash(input: &[u8], from: usize, depth: u8) -> Vec<usize> {
    let mut ends = Vec::new();
    if depth > 0 && matches!(input.get(from), Some(b'\\' | b'%')) {
        follow(input, from, '\\', depth - 1, &mut ends);
        tidy(&mut ends);
    }
    ends
}

/// Continue after the backslash of an escape.
fn escaped(input: &[u8], slashes: &[usize], c: char, depth: u8, ends: &mut Vec<usize>) {
    for &from in slashes {
        if matches!(c, '"' | '\\' | '/') {
            follow(input, from, c, depth - 1, ends);
        }
        let mut units = [0; 2];
        let (first, second) = match c.encode_utf16(&mut units) {
            [first, second] => (*first, Some(*second)),
            units => (units.first().copied().unwrap_or_default(), None),
        };
        let Some(end) = unicode(input, from, first) else {
            continue;
        };
        match second {
            None => ends.push(end),
            Some(second) => ends.extend(
                backslash(input, end, depth)
                    .into_iter()
                    .filter_map(|from| unicode(input, from, second)),
            ),
        }
    }
}

/// Match `uXXXX` with digits in any case.
fn unicode(input: &[u8], from: usize, unit: u16) -> Option<usize> {
    let mut at = byte(input, from, |b| b == b'u')?;
    for shift in [12, 8, 4, 0] {
        let digit = b"0123456789abcdef"[usize::from(unit >> shift & 0xf)];
        at = byte(input, at, |b| b.eq_ignore_ascii_case(&digit))?;
    }
    Some(at)
}

/// Match a character without JSON escapes. A form encodes a space as a plus sign.
fn plain(input: &[u8], from: usize, c: char, ends: &mut Vec<usize>) {
    if c == '%' && input.get(from) == Some(&b'%') {
        // The byte after a raw percent sign can also complete its encoded form.
        ends.push(from + 1);
        ends.extend(
            percent(input, from)
                .filter(|b| *b == b'%')
                .map(|_| from + 3),
        );
        return;
    }
    let mut at = from;
    for &wanted in c.encode_utf8(&mut [0; 4]).as_bytes() {
        let same = |b| b == wanted || wanted == b' ' && b == b'+';
        match byte(input, at, same) {
            Some(end) => at = end,
            None => return,
        }
    }
    ends.push(at);
}

/// Match one byte, raw or percent-encoded.
fn byte(input: &[u8], from: usize, wanted: impl Fn(u8) -> bool) -> Option<usize> {
    let actual = *input.get(from)?;
    if wanted(actual) {
        Some(from + 1)
    } else if percent(input, from).is_some_and(wanted) {
        Some(from + 3)
    } else {
        None
    }
}

/// Decode `%XX`.
fn percent(input: &[u8], from: usize) -> Option<u8> {
    let &[b'%', high, low] = input.get(from..from + 3)? else {
        return None;
    };
    let digit = |c: u8| char::from(c).to_digit(16);
    u8::try_from(digit(high)? << 4 | digit(low)?).ok()
}

/// What remains after a call of [`Masker::step`].
#[derive(Debug, PartialEq)]
pub(super) enum Progress {
    /// Call it again, after letting other tasks run.
    More,
    /// Everything that may be forwarded is in the output.
    Done,
    /// The output would exceed its limit.
    Full,
}

/// Masks one stream. The amount it holds back depends only on the length of the input
/// and its raw newlines. Otherwise the end of the forwarded text would tell the reader
/// whether it resembles a value.
pub(super) struct Masker {
    secrets: Arc<Secrets>,
    /// Input from `at` on is still needed.
    buffer: Zeroizing<Vec<u8>>,
    at: usize,
    /// Input before this position can be settled, whatever follows.
    ready: usize,
    /// Input before this position belongs to a substitute that was already written.
    covered: usize,
}

impl Masker {
    pub(super) fn new(secrets: Arc<Secrets>) -> Self {
        Self {
            secrets,
            buffer: Zeroizing::default(),
            at: 0,
            ready: 0,
            covered: 0,
        }
    }

    /// Add input. Call [`Self::step`] until it is done before adding more.
    pub(super) fn feed(&mut self, input: &[u8]) {
        if self.buffer.len() + input.len() > self.buffer.capacity() {
            // Move the rest to a new buffer, so that the old one is wiped.
            let rest = &self.buffer[self.at..];
            let mut buffer = Zeroizing::new(Vec::with_capacity(2 * (rest.len() + input.len())));
            buffer.extend_from_slice(rest);
            self.buffer = buffer;
            self.ready = self.ready.saturating_sub(self.at);
            self.covered = self.covered.saturating_sub(self.at);
            self.at = 0;
        }
        let start = self.buffer.len();
        self.buffer.extend_from_slice(input);
        // A match cannot cross a newline, and cannot reach beyond the fixed distance.
        let line = input.iter().rposition(|b| *b == b'\n');
        let line = line.map_or(0, |at| start + at + 1);
        let distant = self.buffer.len().saturating_sub(self.secrets.longest);
        self.ready = self.ready.max(line).max(distant);
    }

    /// Settle all input at the end of the stream.
    pub(super) fn end(&mut self) {
        self.ready = self.buffer.len();
    }

    /// Append a bounded amount of settled text to an output of at most `limit` bytes.
    /// Every input position is examined once.
    pub(super) fn step(&mut self, out: &mut Vec<u8>, limit: usize) -> Progress {
        let stop = self.ready.min(self.at + STEP);
        while self.at < stop {
            let found = self.secrets.find(&self.buffer, self.at);
            let text = match &found {
                // Overlapping matches share one substitute, so that no tail remains.
                _ if self.at < self.covered => &[],
                Some((_, substitute)) => substitute.as_bytes(),
                None => &self.buffer[self.at..=self.at],
            };
            if out.len() + text.len() > limit {
                return Progress::Full;
            }
            out.extend_from_slice(text);
            if let Some((end, _)) = found {
                self.covered = self.covered.max(end);
            }
            self.at += 1;
        }
        if self.at < self.ready {
            Progress::More
        } else {
            Progress::Done
        }
    }
}

/// Mask a short complete text, such as a header value.
pub(super) fn mask(secrets: &Arc<Secrets>, input: &[u8]) -> Vec<u8> {
    let mut masker = Masker::new(Arc::clone(secrets));
    let mut out = Vec::with_capacity(input.len());
    masker.feed(input);
    masker.end();
    while masker.step(&mut out, usize::MAX) == Progress::More {}
    out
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

    /// Add input and return everything that is forwarded.
    fn push(masker: &mut Masker, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if !input.is_empty() {
            masker.feed(input);
        }
        while masker.step(&mut out, usize::MAX) == Progress::More {}
        out
    }

    /// Mask with every possible split into three chunks.
    fn at_every_split(secrets: &Arc<Secrets>, input: &[u8]) -> Vec<u8> {
        let whole = mask(secrets, input);
        for a in 0..=input.len() {
            for b in a..=input.len() {
                let mut masker = Masker::new(Arc::clone(secrets));
                let mut out = push(&mut masker, &input[..a]);
                out.extend(push(&mut masker, &input[a..b]));
                out.extend(push(&mut masker, &input[b..]));
                masker.end();
                out.extend(push(&mut masker, b""));
                assert_eq!(out, whole, "split at {a} and {b}");
            }
        }
        whole
    }

    /// Quote as JSON inside JSON.
    fn quoted(value: &str, depth: usize) -> String {
        (0..depth).fold(value.to_owned(), |text, _| {
            let json = serde_json::to_string(&text).unwrap();
            json[1..json.len() - 1].to_owned()
        })
    }

    /// Escapes at any level of quoted JSON are recognized within the promised length.
    #[test]
    fn nested_json_escapes_at_every_level() {
        let value = "q\"b\\s/é😀";
        let secrets = secrets(&[(value, "<M>")]);
        // Each level either uses short escapes or writes selected characters as \uXXXX.
        let level = |text: &str, special: bool, letters: bool| -> String {
            text.chars()
                .map(|c| match c {
                    '"' | '\\' if special => format!("\\u{:04X}", u32::from(c)),
                    '"' | '\\' => format!("\\{c}"),
                    '/' if letters => "\\/".to_owned(),
                    c if letters && (!c.is_ascii() || matches!(c, 'q' | 's')) => c
                        .encode_utf16(&mut [0; 2])
                        .iter()
                        .map(|unit| format!("\\u{unit:04x}"))
                        .collect(),
                    c => c.to_string(),
                })
                .collect()
        };
        let mut texts = vec![value.to_owned()];
        for depth in 1..=usize::from(JSON_DEPTH) {
            texts = texts
                .iter()
                .flat_map(|text| {
                    [(false, false), (false, true), (true, false), (true, true)]
                        .map(|(special, letters)| level(text, special, letters))
                })
                .collect();
            for text in &texts {
                let every: String = text.bytes().map(|b| format!("%{b:02X}")).collect();
                for text in [
                    text,
                    &utf8_percent_encode(text, UNRESERVED).to_string(),
                    &every,
                ] {
                    assert!(text.len() <= secrets.longest);
                    let input = format!("[{text}]");
                    let out = mask(&secrets, input.as_bytes());
                    assert_eq!(out, b"[<M>]", "depth {depth}: {text}");
                }
            }
        }
        // The bound is reached by the longest spelling of a quote.
        let longest = "\\u005c".repeat(3) + "\\u0022";
        let longest: String = longest.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(longest.len(), longest_spelling('"', JSON_DEPTH));
        let quote = self::secrets(&[("\"", "<M>")]);
        assert_eq!(mask(&quote, longest.as_bytes()), b"<M>");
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
            quoted(value, 2),
            quoted(value, 3),
            utf8_percent_encode(&quoted(value, 3), UNRESERVED).to_string(),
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

    /// The forwarded amount depends on lengths and newlines, not on a resemblance.
    #[test]
    fn output_boundaries_reveal_nothing() {
        let secrets = secrets(&[("secret-value", "<M>"), ("other", "<N>")]);
        let hold = secrets.longest;
        let sizes = |text: &[u8], chunk: usize| {
            let mut masker = Masker::new(Arc::clone(&secrets));
            let pushed = text.chunks(chunk).map(|part| push(&mut masker, part).len());
            pushed.collect::<Vec<_>>()
        };
        for near in [
            "secret-valu",
            "s",
            "othe",
            "x secret-val",
            "%73ecre",
            "\\\\u0073e",
            "\\",
            "%",
        ] {
            for lines in [false, true] {
                let near = format!("{near}{}", if lines { "\nab" } else { "" })
                    .repeat(2 * hold / near.len());
                let far = near.replace(|c: char| c != '\n', "z");
                for chunk in [1, 7, 100, near.len()] {
                    assert_eq!(sizes(near.as_bytes(), chunk), sizes(far.as_bytes(), chunk));
                }
            }
        }
        // Lines leave at once, and other text after a fixed distance.
        let mut masker = Masker::new(Arc::clone(&secrets));
        assert_eq!(
            push(&mut masker, b"data: secret-valu\n\n"),
            b"data: secret-valu\n\n"
        );
        assert_eq!(push(&mut masker, b"data: secret-value"), b"");
        assert_eq!(push(&mut masker, &vec![b'z'; hold - 18]), b"");
        assert_eq!(push(&mut masker, b"zz"), b"da");
        masker.end();
        assert!(push(&mut masker, b"").starts_with(b"ta: <M>zz"));
    }

    /// A chain of overlapping matches is one marker, and leaves the buffer as it grows.
    #[test]
    fn overlapping_stream_makes_progress() {
        let secrets = secrets(&[("abab", "M")]);
        let hold = secrets.longest;
        let mut masker = Masker::new(secrets);
        let mut out = Vec::new();
        let mut settled = 0;
        for i in 1..=10_000 {
            out.extend(push(&mut masker, b"abab"));
            // Each position is settled once, when it is old enough.
            assert_eq!(masker.buffer.len() - masker.at, hold.min(4 * i));
            assert!(masker.buffer.capacity() <= 2 * hold + 8);
            settled = 4 * i - hold.min(4 * i);
        }
        assert!(settled > 9 * hold);
        assert_eq!(out, b"M");
        assert_eq!(push(&mut masker, b" end\n"), b" end\n");
    }

    /// Output stops at its limit instead of being checked afterwards.
    #[test]
    fn output_never_exceeds_its_limit() {
        let secrets = secrets(&[("x", "<MARKER>")]);
        let mut masker = Masker::new(secrets);
        masker.feed(&[b'x'; 100]);
        masker.end();
        let mut out = Vec::new();
        assert_eq!(masker.step(&mut out, 100), Progress::Full);
        assert_eq!(out.len(), 96);
        let mut out = Vec::new();
        let mut masker = Masker::new(self::secrets(&[("x", "<MARKER>")]));
        masker.feed(b"x-x-x\n");
        assert_eq!(masker.step(&mut out, 20), Progress::Full);
        assert_eq!(out, b"<MARKER>-<MARKER>-");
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
