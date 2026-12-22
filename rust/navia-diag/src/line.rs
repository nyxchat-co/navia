//! The line grammar, `diag/1`.
//!
//! One event is one JSON line with its keys in a fixed order and nothing else:
//!
//! ```text
//! {"v":1,"n":412,"t":1765540800,"d":4,"r":7,"c":"ws.close","f":{"close":1006,"by":1}}
//! ```
//!
//! `t` is UTC seconds floored to 600, `d` the bucket of the time since the previous event
//! ([`delta_bucket`]), `r` the process run. `f` holds the fields of the code's row ([`Code::fields`])
//! in the row's order, every value an integer inside its range. A crash code may add `"st":[...]`,
//! at most [`MAX_FRAMES`] frames of [`MAX_STACK_BYTES`] bytes in all, each a run of the characters
//! in [`frame_char_ok`].
//!
//! [`event`] writes a line and [`parse`] reads one, and both go through the same canonical
//! writer, so a line is valid exactly when parsing it and writing it again gives the same bytes:
//! no extra space, key, reordered key, string value or unknown code survives.

use std::fmt;

use crate::codes::{Code, Key, Kind};

/// The schema version in a line and a header.
pub const VERSION: u8 = 1;
/// A timestamp is floored to this many seconds.
pub const TIME_STEP: u64 = 600;
/// The most frames a crash line carries.
pub const MAX_FRAMES: usize = 24;
/// The most bytes the `st` array may take, brackets, quotes and commas included.
pub const MAX_STACK_BYTES: usize = 1024;
/// The most bytes of one frame.
pub const MAX_FRAME_BYTES: usize = 160;
/// Timestamps stay below this (year 5138): a millisecond clock passed by mistake is refused.
pub const MAX_TIME: u64 = 100_000_000_000;
/// The longest line, in bytes.
pub const MAX_LINE_BYTES: usize = 2048;
/// The bucket of a gap over ten minutes.
pub const MAX_DELTA_BUCKET: u8 = 7;

/// Why a line does not fit the grammar. The text is fixed; it never repeats the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineError {
    /// Not the canonical shape.
    Syntax,
    /// The code is not in the table.
    UnknownCode,
    /// The fields are not the row's: one missing, one extra, one twice or out of order.
    Fields,
    /// A value is outside its range.
    Range,
    /// The timestamp is not a multiple of 600, or a bucket is above 7.
    Time,
    /// A stack on a code that takes none, or one that is too long or has a bad character.
    Stack,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LineError::Syntax => "not a diag/1 line",
            LineError::UnknownCode => "unknown event code",
            LineError::Fields => "fields do not match the code",
            LineError::Range => "field value out of range",
            LineError::Time => "bad timestamp or delta bucket",
            LineError::Stack => "bad stack",
        })
    }
}

impl std::error::Error for LineError {}

/// One parsed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Sequence number.
    pub n: u32,
    /// UTC seconds, a multiple of 600.
    pub t: u64,
    /// Delta bucket, 0 to 7.
    pub d: u8,
    /// Process run.
    pub r: u32,
    /// The code.
    pub code: Code,
    /// The fields in the row's order.
    pub fields: Vec<(Key, u16)>,
    /// The stack frames of a crash, possibly none.
    pub frames: Vec<String>,
}

/// The bucket of a gap of `ms` milliseconds: 0 under 10 ms, then 100 ms, 1 s, 10 s, 1 min, 5 min,
/// 10 min, and 7 above.
#[must_use]
pub const fn delta_bucket(ms: u64) -> u8 {
    const EDGES: [u64; 7] = [10, 100, 1_000, 10_000, 60_000, 300_000, 600_000];
    let mut i = 0;
    while i < EDGES.len() {
        if ms < EDGES[i] {
            return i as u8;
        }
        i += 1;
    }
    MAX_DELTA_BUCKET
}

/// Whether a stack frame may hold this byte: letters, digits and `_ . $ < > : + / -`. No space,
/// quote, backslash, comma or bracket, so a frame needs no escaping and reads as a symbol.
#[must_use]
pub const fn frame_char_ok(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'.' | b'$' | b'<' | b'>' | b':' | b'+' | b'/' | b'-'
        )
}

/// A frame is a symbol with a position: it ends in `:<digits>` (a line) or `+0x<hex>` (an offset),
/// so a bare host name, DID or address cannot pass as one.
#[must_use]
pub fn frame_shape_ok(frame: &str) -> bool {
    let tail_ok = |tail: &str, ok: fn(u8) -> bool| !tail.is_empty() && tail.bytes().all(ok);
    if let Some((head, tail)) = frame.rsplit_once(":") {
        return !head.is_empty()
            && tail_ok(tail, |b| b.is_ascii_digit())
            && !head.contains("://")
            && !head.starts_with("did:");
    }
    frame
        .rsplit_once("+0x")
        .is_some_and(|(head, tail)| !head.is_empty() && tail_ok(tail, |b| b.is_ascii_hexdigit()))
}

fn check_frames(frames: &[impl AsRef<str>]) -> Result<(), LineError> {
    if frames.len() > MAX_FRAMES {
        return Err(LineError::Stack);
    }
    // The array as written: brackets, a pair of quotes per frame and a comma between two.
    let mut bytes = 2 + frames.len().saturating_sub(1);
    for frame in frames {
        let frame = frame.as_ref().as_bytes();
        if frame.is_empty()
            || frame.len() > MAX_FRAME_BYTES
            || !frame.iter().copied().all(frame_char_ok)
        {
            return Err(LineError::Stack);
        }
        bytes += frame.len() + 2;
    }
    if bytes > MAX_STACK_BYTES {
        return Err(LineError::Stack);
    }
    Ok(())
}

impl Event {
    /// Checks the event against the table and the limits.
    ///
    /// # Errors
    /// The first rule it breaks.
    pub fn check(&self) -> Result<(), LineError> {
        if !self.t.is_multiple_of(TIME_STEP) || self.t >= MAX_TIME || self.d > MAX_DELTA_BUCKET {
            return Err(LineError::Time);
        }
        let row = self.code.fields();
        if row.len() != self.fields.len()
            || row.iter().zip(&self.fields).any(|(f, (k, _))| f.key != *k)
        {
            return Err(LineError::Fields);
        }
        for (f, (_, v)) in row.iter().zip(&self.fields) {
            if *v > f.max || (f.kind == Kind::Flag && *v > 1) {
                return Err(LineError::Range);
            }
        }
        if !self.frames.is_empty() && !self.code.is_crash() {
            return Err(LineError::Stack);
        }
        check_frames(&self.frames)
    }

    /// The canonical line, or the rule the event breaks.
    ///
    /// # Errors
    /// See [`Event::check`], and [`LineError::Syntax`] for a line over [`MAX_LINE_BYTES`].
    pub fn render(&self) -> Result<String, LineError> {
        self.check()?;
        let mut out = format!(
            "{{\"v\":{VERSION},\"n\":{},\"t\":{},\"d\":{},\"r\":{},\"c\":\"{}\",\"f\":{{",
            self.n,
            self.t,
            self.d,
            self.r,
            self.code.name()
        );
        for (i, (k, v)) in self.fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("\"{}\":{v}", k.name()));
        }
        out.push('}');
        if !self.frames.is_empty() {
            out.push_str(",\"st\":[");
            for (i, frame) in self.frames.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(frame);
                out.push('"');
            }
            out.push(']');
        }
        out.push('}');
        if out.len() > MAX_LINE_BYTES {
            return Err(LineError::Syntax);
        }
        Ok(out)
    }
}

/// Builds the line of an event as the store writes it. The fields come in any order and leave in
/// the row's; `t` is floored to 600 seconds; `since_prev_ms` becomes the delta bucket.
///
/// # Errors
/// A field missing, extra or repeated ([`LineError::Fields`]), a value out of range, a stack on a
/// code that takes none, or a frame with a bad character.
pub fn event(
    code: Code,
    fields: &[(Key, u16)],
    frames: &[&str],
    n: u32,
    t_secs: u64,
    since_prev_ms: u64,
    run: u32,
) -> Result<String, LineError> {
    let mut ordered = Vec::with_capacity(fields.len());
    for f in code.fields() {
        let mut found = fields.iter().filter(|(k, _)| *k == f.key);
        let Some((_, v)) = found.next() else {
            return Err(LineError::Fields);
        };
        if found.next().is_some() {
            return Err(LineError::Fields);
        }
        ordered.push((f.key, *v));
    }
    if fields.len() != ordered.len() {
        return Err(LineError::Fields);
    }
    Event {
        n,
        t: t_secs - t_secs % TIME_STEP,
        d: delta_bucket(since_prev_ms),
        r: run,
        code,
        fields: ordered,
        frames: frames.iter().map(|s| (*s).to_owned()).collect(),
    }
    .render()
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn lit(&mut self, text: &str) -> Result<(), LineError> {
        self.rest = self
            .rest
            .strip_prefix(text.as_bytes())
            .ok_or(LineError::Syntax)?;
        Ok(())
    }

    fn peek(&self, byte: u8) -> bool {
        self.rest.first() == Some(&byte)
    }

    /// Digits up to the first other byte; the canonical writer rejects leading zeros afterwards.
    fn number(&mut self) -> Result<u64, LineError> {
        let len = self.rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 || len > 12 {
            return Err(LineError::Syntax);
        }
        let (digits, rest) = self.rest.split_at(len);
        self.rest = rest;
        let mut value = 0u64;
        for d in digits {
            value = value * 10 + u64::from(d - b'0');
        }
        Ok(value)
    }

    /// Bytes up to the next `"`, which is consumed.
    fn quoted(&mut self) -> Result<&'a str, LineError> {
        let len = self.rest.iter().take_while(|b| **b != b'"').count();
        if len == self.rest.len() {
            return Err(LineError::Syntax);
        }
        let (text, rest) = self.rest.split_at(len);
        self.rest = &rest[1..];
        std::str::from_utf8(text).map_err(|_| LineError::Syntax)
    }
}

/// Reads a line.
///
/// # Errors
/// [`LineError`] for anything that is not exactly what [`event`] writes.
pub fn parse(line: &str) -> Result<Event, LineError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(LineError::Syntax);
    }
    let mut c = Cursor {
        rest: line.as_bytes(),
    };
    c.lit("{\"v\":1,\"n\":")?;
    let n = u32::try_from(c.number()?).map_err(|_| LineError::Syntax)?;
    c.lit(",\"t\":")?;
    let t = c.number()?;
    c.lit(",\"d\":")?;
    let d = u8::try_from(c.number()?).map_err(|_| LineError::Syntax)?;
    c.lit(",\"r\":")?;
    let r = u32::try_from(c.number()?).map_err(|_| LineError::Syntax)?;
    c.lit(",\"c\":\"")?;
    let code = Code::from_name(c.quoted()?).ok_or(LineError::UnknownCode)?;
    c.lit(",\"f\":{")?;
    let mut fields = Vec::new();
    while !c.peek(b'}') {
        if !fields.is_empty() {
            c.lit(",")?;
        }
        c.lit("\"")?;
        let key = Key::from_name(c.quoted()?).ok_or(LineError::Fields)?;
        c.lit(":")?;
        let value = u16::try_from(c.number()?).map_err(|_| LineError::Range)?;
        fields.push((key, value));
        if fields.len() > code.fields().len() {
            return Err(LineError::Fields);
        }
    }
    c.lit("}")?;
    let mut frames = Vec::new();
    if c.peek(b',') {
        c.lit(",\"st\":[")?;
        while !c.peek(b']') {
            if !frames.is_empty() {
                c.lit(",")?;
            }
            c.lit("\"")?;
            frames.push(c.quoted()?.to_owned());
            if frames.len() > MAX_FRAMES {
                return Err(LineError::Stack);
            }
        }
        c.lit("]")?;
    }
    c.lit("}")?;
    if !c.rest.is_empty() {
        return Err(LineError::Syntax);
    }
    let parsed = Event {
        n,
        t,
        d,
        r,
        code,
        fields,
        frames,
    };
    // Canonical form: this rejects leading zeros, an empty `st`, and every other variant.
    if parsed.render().as_deref() != Ok(line) {
        parsed.check()?;
        return Err(LineError::Syntax);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str =
        r#"{"v":1,"n":412,"t":1765540800,"d":4,"r":7,"c":"ws.close","f":{"close":1006,"by":1}}"#;

    #[test]
    fn the_spec_sample_parses_and_renders_back() {
        let e = parse(SAMPLE).unwrap();
        assert_eq!(e.code, Code::WsClose);
        assert_eq!(e.render().unwrap(), SAMPLE);
        let built = event(
            Code::WsClose,
            &[(Key::By, 1), (Key::Close, 1006)],
            &[],
            412,
            1_765_540_800 + 599,
            12_000,
            7,
        )
        .unwrap();
        assert_eq!(built, SAMPLE);
    }

    #[test]
    fn a_stack_rides_on_a_crash_code_only() {
        let ok = event(
            Code::CrashJvm,
            &[],
            &["com.nyx.A.b:12", "java.lang.Thread.run:1"],
            0,
            0,
            0,
            0,
        )
        .unwrap();
        assert!(ok.contains(r#","st":["com.nyx.A.b:12","java.lang.Thread.run:1"]}"#));
        assert_eq!(parse(&ok).unwrap().frames.len(), 2);
        assert_eq!(
            event(Code::WsOpen, &[], &["a"], 0, 0, 0, 0),
            Err(LineError::Stack)
        );
        assert_eq!(
            event(Code::CrashJvm, &[], &["has space"], 0, 0, 0, 0),
            Err(LineError::Stack)
        );
        assert_eq!(
            event(Code::CrashJvm, &[], &["a\"b"], 0, 0, 0, 0),
            Err(LineError::Stack)
        );
        let long = vec!["x"; MAX_FRAMES + 1];
        assert_eq!(
            event(Code::CrashJvm, &[], &long, 0, 0, 0, 0),
            Err(LineError::Stack)
        );
    }

    #[test]
    fn the_stack_is_capped_at_1024_bytes() {
        let frame = format!("{}:1", "a".repeat(48));
        let frames: Vec<&str> = (0..21).map(|_| frame.as_str()).collect();
        // 21 x (50 + 3) + 2 - 1 = 1114 bytes
        assert_eq!(
            event(Code::CrashNative, &[(Key::Kind, 1)], &frames, 0, 0, 0, 0),
            Err(LineError::Stack)
        );
        let frames: Vec<&str> = (0..19).map(|_| frame.as_str()).collect();
        assert!(event(Code::CrashNative, &[(Key::Kind, 1)], &frames, 0, 0, 0, 0).is_ok());
    }

    #[test]
    fn what_is_not_canonical_is_refused() {
        let bad = [
            SAMPLE.replace("\"d\":4", "\"d\":04"),
            SAMPLE.replace("1765540800", "1765540801"),
            SAMPLE.replace("ws.close", "ws.closed"),
            SAMPLE.replace("\"by\":1", "\"by\":\"x\""),
            SAMPLE.replace("\"close\":1006,\"by\":1", "\"by\":1,\"close\":1006"),
            SAMPLE.replace("\"close\":1006,\"by\":1", "\"close\":1006"),
            SAMPLE.replace("\"close\":1006,\"by\":1", "\"close\":1006,\"by\":1,\"x\":1"),
            SAMPLE.replace("\"by\":1", "\"by\":2"),
            SAMPLE.replace("\"close\":1006", "\"close\":65536"),
            SAMPLE.replace("\"d\":4", "\"d\":8"),
            SAMPLE.replace(",\"d\"", ", \"d\""),
            format!("{SAMPLE}\n"),
            format!(" {SAMPLE}"),
            SAMPLE.replace("{\"v\":1", "{\"v\":2"),
            String::new(),
        ];
        for line in bad {
            assert!(parse(&line).is_err(), "{line}");
        }
    }

    #[test]
    fn the_delta_buckets() {
        let cases = [
            (0, 0),
            (9, 0),
            (10, 1),
            (999, 2),
            (1_000, 3),
            (59_999, 4),
            (60_000, 5),
            (299_999, 5),
            (300_000, 6),
            (599_999, 6),
            (600_000, 7),
            (u64::MAX, 7),
        ];
        for (ms, bucket) in cases {
            assert_eq!(delta_bucket(ms), bucket, "{ms}");
        }
    }

    #[test]
    fn a_row_needs_its_exact_fields() {
        assert_eq!(
            event(Code::WsClose, &[(Key::Close, 1)], &[], 0, 0, 0, 0),
            Err(LineError::Fields)
        );
        assert_eq!(
            event(
                Code::WsClose,
                &[(Key::Close, 1), (Key::By, 1), (Key::Op, 1)],
                &[],
                0,
                0,
                0,
                0
            ),
            Err(LineError::Fields)
        );
        assert_eq!(
            event(
                Code::WsClose,
                &[(Key::Close, 1), (Key::Close, 2)],
                &[],
                0,
                0,
                0,
                0
            ),
            Err(LineError::Fields)
        );
        assert_eq!(
            event(
                Code::WsClose,
                &[(Key::Close, 1), (Key::By, 2)],
                &[],
                0,
                0,
                0,
                0
            ),
            Err(LineError::Range)
        );
        assert_eq!(
            event(Code::ClockSkew, &[(Key::Bucket, 41)], &[], 0, 0, 0, 0),
            Err(LineError::Range)
        );
    }
}
