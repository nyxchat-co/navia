//! The diagnostic log for the web apps: `navia-diag` behind wasm-bindgen, the same calls the phones
//! have in `navia-core/src/ffi/diag.rs`.
//!
//! A code and a key cross as the ordinal of their table row (`diag_codes` and `diag_keys` list the
//! names in that order, and the build's TypeScript union is made from the same table with
//! `diag-render --ts`), a field list as a flat array of `key, value` pairs. Nothing here takes a
//! string that could hold an identifier except the stack frames of a crash, which the grammar
//! limits to symbol characters. No network, no storage: the page's store keeps the lines and the
//! upload goes out only when the user presses the button.
//!
//! A failed call throws an `Error` whose message is `[diag] ` and a fixed text.

use js_sys::{Array, Uint8Array};
use navia_diag::{line, panic as diag_panic, seal, Code, Key, LineError, SealError};
use wasm_bindgen::prelude::*;

fn diag_err(text: impl std::fmt::Display) -> JsError {
    JsError::new(&format!("[diag] {text}"))
}

/// The pairs `key, value, key, value, ...` as fields.
fn pairs(flat: &[u16]) -> Result<Vec<(Key, u16)>, LineError> {
    if !flat.len().is_multiple_of(2) {
        return Err(LineError::Fields);
    }
    flat.iter()
        .step_by(2)
        .zip(flat.iter().skip(1).step_by(2))
        .map(|(k, v)| Ok((Key::from_ordinal(*k).ok_or(LineError::Fields)?, *v)))
        .collect()
}

/// A JS number as whole seconds or milliseconds: finite, not negative, inside what a double holds exactly.
fn whole(value: f64) -> Result<u64, LineError> {
    if value.is_finite() && (0.0..9_007_199_254_740_992.0).contains(&value) {
        Ok(value as u64)
    } else {
        Err(LineError::Time)
    }
}

fn build(
    code: u16,
    flat: &[u16],
    frames: &[String],
    n: u32,
    t_secs: f64,
    since_prev_ms: f64,
    run: u32,
) -> Result<String, LineError> {
    let code = Code::from_ordinal(code).ok_or(LineError::UnknownCode)?;
    let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
    line::event(
        code,
        &pairs(flat)?,
        &frames,
        n,
        whole(t_secs)?,
        whole(since_prev_ms)?,
        run,
    )
}

/// The event names, one per line, in ordinal order.
#[wasm_bindgen]
#[must_use]
pub fn diag_codes() -> String {
    Code::ALL
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The field names, one per line, in ordinal order.
#[wasm_bindgen]
#[must_use]
pub fn diag_keys() -> String {
    Key::ALL
        .iter()
        .map(|k| k.name())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The line of an event: `code` and the keys in `fields` are table ordinals, `fields` is
/// `[key, value, ...]`, `t_secs` the UTC time (floored to 600 here) and `since_prev_ms` the time since the
/// previous event of the run (kept as a bucket only).
///
/// # Errors
/// Throws for an unknown code, a field the code does not take, a missing or repeated one, a value
/// out of range. A crash code without a stack is valid; use `diag_crash_line` to add one.
#[wasm_bindgen]
pub fn diag_line(
    code: u16,
    fields: &[u16],
    n: u32,
    t_secs: f64,
    since_prev_ms: f64,
    run: u32,
) -> Result<String, JsError> {
    build(code, fields, &[], n, t_secs, since_prev_ms, run).map_err(diag_err)
}

/// The line of a crash event with its stack: `frames` is an array of strings, at most 24 and 1,024
/// bytes in all, each a symbol of letters, digits and `_ . $ < > : + / -` that ends in `:<line>` or
/// `+0x<offset>`.
///
/// # Errors
/// Throws as `diag_line`, and for a code that takes no stack or a bad frame.
#[wasm_bindgen]
pub fn diag_crash_line(
    code: u16,
    fields: &[u16],
    frames: &Array,
    n: u32,
    t_secs: f64,
    since_prev_ms: f64,
    run: u32,
) -> Result<String, JsError> {
    let frames: Vec<String> = frames
        .iter()
        .map(|f| f.as_string().ok_or(LineError::Stack))
        .collect::<Result<_, _>>()
        .map_err(diag_err)?;
    if !Code::from_ordinal(code).is_some_and(Code::is_crash) {
        return Err(diag_err(LineError::Stack));
    }
    build(code, fields, &frames, n, t_secs, since_prev_ms, run).map_err(diag_err)
}

/// Whether a line is exactly what `diag_line` writes.
#[wasm_bindgen]
#[must_use]
pub fn diag_line_valid(text: &str) -> bool {
    line::parse(text).is_ok()
}

/// A sealed report.
#[wasm_bindgen]
pub struct DiagSealed(seal::Sealed);

#[wasm_bindgen]
impl DiagSealed {
    /// The report id, 10 Crockford base32 characters.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn id(&self) -> String {
        self.0.id.clone()
    }

    /// The id as the screen shows it, `XXXXX-XXXXX`.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn display_id(&self) -> String {
        seal::display_id(&self.0.id)
    }

    /// The age file, always 131,386 bytes.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn ciphertext(&self) -> Uint8Array {
        Uint8Array::from(&self.0.ciphertext[..])
    }

    /// Lines in the report.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn events(&self) -> u32 {
        self.0.events
    }

    /// Events dropped, by the store and by the seal.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn dropped(&self) -> u32 {
        self.0.dropped
    }
}

/// Seals a report to the support keys: the stored `lines` (an array of strings, oldest first) that
/// fit the grammar, padded to 128 KiB and encrypted as an age file of a constant length. A line
/// that does not fit is dropped and counted.
///
/// # Errors
/// Throws for a platform above 4 or a level above 2, or when the browser has no randomness.
#[wasm_bindgen]
pub fn diag_seal(
    platform: u8,
    build: u32,
    os: u16,
    level: u8,
    dropped: u32,
    lines: &Array,
) -> Result<DiagSealed, JsError> {
    // A value that is not a string is a line that does not fit.
    let lines: Vec<String> = lines
        .iter()
        .map(|l| l.as_string().unwrap_or_default())
        .collect();
    let meta = seal::Meta {
        platform,
        build,
        os,
        level,
        dropped,
    };
    seal::seal(&meta, &lines)
        .map(DiagSealed)
        .map_err(|e: SealError| diag_err(e))
}

/// Installs the panic hook that records where this module panics, once. In this build a panic
/// aborts, and the hook runs first.
#[wasm_bindgen]
pub fn diag_install_panic_hook() {
    diag_panic::install();
}

/// The `file:line` of each panic since the last call, and clears them.
#[wasm_bindgen]
#[must_use]
pub fn diag_take_panics() -> Array {
    diag_panic::take()
        .into_iter()
        .map(|s| JsValue::from_str(&s))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_field_list_becomes_a_row() {
        let close = Key::Close as u16;
        let by = Key::By as u16;
        let text = build(
            Code::WsClose as u16,
            &[by, 1, close, 1006],
            &[],
            412,
            1_765_540_800.0,
            12_000.0,
            7,
        )
        .unwrap();
        assert_eq!(
            text,
            r#"{"v":1,"n":412,"t":1765540800,"d":4,"r":7,"c":"ws.close","f":{"close":1006,"by":1}}"#
        );
        assert_eq!(
            build(Code::WsClose as u16, &[close], &[], 0, 0.0, 0.0, 0),
            Err(LineError::Fields)
        );
        assert_eq!(
            build(Code::WsClose as u16, &[close, 1, by], &[], 0, 0.0, 0.0, 0),
            Err(LineError::Fields)
        );
        assert_eq!(
            build(999, &[], &[], 0, 0.0, 0.0, 0),
            Err(LineError::UnknownCode)
        );
        assert_eq!(
            build(Code::WsOpen as u16, &[], &[], 0, f64::NAN, 0.0, 0),
            Err(LineError::Time)
        );
        assert_eq!(
            build(Code::WsOpen as u16, &[], &[], 0, -1.0, 0.0, 0),
            Err(LineError::Time)
        );
    }

    #[test]
    fn the_names_list_the_table() {
        assert_eq!(diag_codes().lines().count(), Code::ALL.len());
        assert_eq!(diag_keys().lines().count(), Key::ALL.len());
        assert!(diag_codes().lines().nth(Code::WsClose as usize) == Some("ws.close"));
    }
}
