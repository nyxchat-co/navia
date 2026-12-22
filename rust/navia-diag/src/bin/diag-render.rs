//! `diag-render`: a decrypted report as text.
//!
//! ```text
//! age -d -i support.key report.age | diag-render
//! diag-render --ts     # the event table as TypeScript unions, for the web build
//! ```
//!
//! Reads the plaintext on stdin. Every line is checked against the grammar again; one that fails
//! is printed as `invalid` with the rule it broke and never echoed.

use std::io::{self, Read, Write};
use std::process::ExitCode;

use navia_diag::codes::{Code, Key, Kind};
use navia_diag::line;

const PLATFORMS: [&str; 5] = ["android", "ios", "web", "desktop", "other"];

/// `YYYY-MM-DD HH:MM` in UTC from seconds since the epoch.
fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rem / 3_600,
        rem % 3_600 / 60
    )
}

fn typescript() -> String {
    let codes: Vec<String> = Code::ALL
        .iter()
        .map(|c| format!("\"{}\"", c.name()))
        .collect();
    let keys: Vec<String> = Key::ALL
        .iter()
        .map(|k| format!("\"{}\"", k.name()))
        .collect();
    let mut out = format!(
        "export type DiagCode = {};\nexport type DiagKey = {};\n",
        codes.join(" | "),
        keys.join(" | ")
    );
    out.push_str(
        "export const DIAG_ROWS: Record<DiagCode, readonly (readonly [DiagKey, number])[]> = {\n",
    );
    for c in Code::ALL {
        let row: Vec<String> = c
            .fields()
            .iter()
            .map(|f| format!("[\"{}\", {}]", f.key.name(), f.max))
            .collect();
        out.push_str(&format!("  \"{}\": [{}],\n", c.name(), row.join(", ")));
    }
    out.push_str("};\n");
    out
}

fn render(report: &str, out: &mut impl Write) -> io::Result<bool> {
    let mut all_ok = true;
    let mut rows = report.lines().filter(|l| !l.trim().is_empty());
    match rows.next() {
        Some(header) if header.starts_with("{\"v\":1,\"id\":\"") => {
            let field = |name: &str| -> Option<&str> {
                let at = header.find(&format!("\"{name}\":"))? + name.len() + 3;
                let rest = &header[at..];
                let value = rest[..rest.find([',', '}'])?].trim_matches('"');
                // The header comes from an uploaded file, so only plain values are printed.
                let plain = !value.is_empty()
                    && value.len() <= 16
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.');
                plain.then_some(value)
            };
            let platform = field("platform")
                .and_then(|p| p.parse::<usize>().ok())
                .and_then(|p| PLATFORMS.get(p).copied());
            writeln!(
                out,
                "report {}  {}  build {}  navia {}  os {}  level {}  events {}  dropped {}",
                field("id").unwrap_or("?"),
                platform.unwrap_or("?"),
                field("build").unwrap_or("?"),
                field("navia").unwrap_or("?"),
                field("os").unwrap_or("?"),
                field("level").unwrap_or("?"),
                field("events").unwrap_or("?"),
                field("dropped").unwrap_or("?"),
            )?;
        }
        _ => {
            writeln!(out, "invalid header")?;
            all_ok = false;
        }
    }
    for text in rows {
        match line::parse(text) {
            Ok(e) => {
                let fields: Vec<String> = e
                    .fields
                    .iter()
                    .map(|(k, v)| {
                        let kind = e.code.fields().iter().find(|f| f.key == *k).map(|f| f.kind);
                        match kind {
                            Some(Kind::Bucket) => format!("{}=2^{v}", k.name()),
                            _ => format!("{}={v}", k.name()),
                        }
                    })
                    .collect();
                writeln!(
                    out,
                    "{:>5}  {} UTC  d{}  run {}  {:<18} {}",
                    e.n,
                    utc(e.t),
                    e.d,
                    e.r,
                    e.code.name(),
                    fields.join(" ")
                )?;
                for frame in &e.frames {
                    writeln!(out, "         at {frame}")?;
                }
            }
            Err(err) => {
                all_ok = false;
                writeln!(out, "invalid: {err}")?;
            }
        }
    }
    Ok(all_ok)
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    let stdout = io::stdout();
    let mut out = stdout.lock();
    match arg.as_deref() {
        Some("--ts") => {
            let _ = out.write_all(typescript().as_bytes());
            ExitCode::SUCCESS
        }
        None => {
            let mut input = Vec::new();
            if io::stdin().read_to_end(&mut input).is_err() {
                return ExitCode::FAILURE;
            }
            let Ok(text) = String::from_utf8(input) else {
                eprintln!("diag-render: not UTF-8");
                return ExitCode::FAILURE;
            };
            match render(&text, &mut out) {
                Ok(true) => ExitCode::SUCCESS,
                _ => ExitCode::FAILURE,
            }
        }
        Some(_) => {
            eprintln!("usage: diag-render [--ts] < report");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock() {
        assert_eq!(utc(0), "1970-01-01 00:00");
        assert_eq!(utc(1_765_540_800), "2025-12-12 12:00");
        assert_eq!(utc(951_782_400 + 3_600 * 5 + 60 * 7), "2000-02-29 05:07");
    }

    #[test]
    fn a_report_renders_and_a_bad_line_is_not_echoed() {
        let report = format!(
            "{}\n{}\n{}\n   \n",
            r#"{"v":1,"id":"ABCDE12345","platform":0,"build":9,"navia":"6.4.0","os":15,"level":1,"events":2,"dropped":0}"#,
            r#"{"v":1,"n":0,"t":1765540800,"d":4,"r":0,"c":"ws.close","f":{"close":1006,"by":1}}"#,
            "did:peer:2.secret",
        );
        let mut out = Vec::new();
        assert!(!render(&report, &mut out).unwrap());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("report ABCDE12345  android"));
        assert!(text.contains("ws.close") && text.contains("close=1006 by=1"));
        assert!(text.contains("invalid:") && !text.contains("secret"));
    }
}
