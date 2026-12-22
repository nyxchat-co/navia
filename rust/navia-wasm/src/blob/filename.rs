//! The filename rules of the Android app's `FilenameSanitizer`, applied to a descriptor's
//! `filename` before it is stored: every receiver sanitises again and never trusts the sender's
//! pass.
//!
//! 1. Remove every code point of general category Cc, Cf, Zl or Zp and every
//!    `Default_Ignorable_Code_Point`: the C0 and C1 controls, the bidi
//!    controls, the zero-width characters, the tag characters, the Hangul
//!    fillers and the variation selectors.
//! 2. Replace `/ \ : * ? " < > |` with `_`.
//! 3. Trim whitespace and dots from both ends.
//! 4. Replace an empty name, or a Windows-reserved stem in any case, with
//!    `file`.
//! 5. Keep at most 128 code points and 255 UTF-8 bytes, cutting the stem and
//!    keeping an extension of up to 16 characters.
//! 6. Apply step 4 again: the cut can leave a bare reserved stem.
//!
//! Where the rules leave room, the app's readings are taken here too: the reserved stem is the
//! part before the first dot, trailing whitespace ignored; the kept extension is the part after
//! the last dot; a cut that ends the stem in whitespace or a dot is trimmed again.
//!
//! The first step of the app's rules, Unicode NFC, is not applied here: no normalisation crate is
//! a dependency of this one. A name the app sends is NFC already, as the app normalises before
//! packing; a decomposed name from another sender is stored as it came, which can cut it shorter
//! than NFC would. The result is a display string and a `Content-Disposition` stem, never a path.

/// The most code points a sanitised name keeps.
pub const MAX_CODE_POINTS: usize = 128;

/// The most UTF-8 bytes a sanitised name keeps.
pub const MAX_UTF8_BYTES: usize = 255;

/// An extension of up to this many characters survives truncation.
pub const MAX_KEPT_EXTENSION: usize = 16;

/// What an empty or reserved name becomes.
pub const FALLBACK: &str = "file";

/// What step 2 replaces with `_`.
const REPLACED: [char; 9] = ['/', '\\', ':', '*', '?', '"', '<', '>', '|'];

/// Stems Windows reserves, in upper case.
const RESERVED_STEMS: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// General category Cf (Unicode 16), which Rust's `char` has no test for.
const FORMAT: [(u32, u32); 21] = [
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// `Default_Ignorable_Code_Point` (Unicode `DerivedCoreProperties.txt`), the
/// list the Android app's sanitiser carries.
const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// The sanitised form of `name`: never empty, never a path, never invisible.
#[must_use]
pub fn sanitize(name: &str) -> String {
    let visible: String = name
        .chars()
        .filter(|ch| !is_removed(*ch))
        .map(|ch| if REPLACED.contains(&ch) { '_' } else { ch })
        .collect();
    let trimmed = visible.trim_matches(is_trimmed);
    without_reserved_stem(&truncate(&without_reserved_stem(trimmed)))
}

/// The stem of a sanitised name: the part before its last dot, trailing
/// whitespace and dots trimmed, or the whole name when it has no extension.
/// What a download's `Content-Disposition` puts before the extension of the
/// sniffed type, so a name's own extension never reaches the
/// operator's disk.
#[must_use]
pub fn stem(name: &str) -> &str {
    let stem = match name.rfind('.') {
        Some(dot) if dot > 0 => name[..dot].trim_end_matches(is_trimmed),
        _ => name,
    };
    if stem.is_empty() {
        FALLBACK
    } else {
        stem
    }
}

/// Step 1: Cc, Cf, Zl, Zp and `Default_Ignorable_Code_Point`.
fn is_removed(ch: char) -> bool {
    let code = u32::from(ch);
    ch.is_control()
        || matches!(ch, '\u{2028}' | '\u{2029}')
        || in_ranges(code, &FORMAT)
        || in_ranges(code, &DEFAULT_IGNORABLE)
}

fn in_ranges(code: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&code))
}

/// Whitespace (after step 1 that is the space separators) or a dot.
fn is_trimmed(ch: char) -> bool {
    ch == '.' || ch.is_whitespace()
}

/// Steps 4 and 6: `file` for an empty name, and in place of a reserved stem,
/// the part before the first dot with trailing whitespace ignored.
fn without_reserved_stem(name: &str) -> String {
    if name.is_empty() {
        return FALLBACK.to_string();
    }
    let stem = name.split('.').next().unwrap_or(name);
    let reserved = RESERVED_STEMS.contains(&stem.trim_end().to_uppercase().as_str());
    if reserved {
        format!("{FALLBACK}{}", &name[stem.len()..])
    } else {
        name.to_string()
    }
}

/// Step 5: within both limits, keeping an extension of up to 16 characters.
fn truncate(name: &str) -> String {
    if fits(name, MAX_CODE_POINTS, MAX_UTF8_BYTES) {
        return name.to_string();
    }
    if let Some(dot) = name.rfind('.').filter(|dot| *dot > 0) {
        let extension = &name[dot + 1..];
        let kept = extension.chars().count();
        if kept > 0 && kept <= MAX_KEPT_EXTENSION {
            let suffix = &name[dot..];
            let stem = prefix(
                &name[..dot],
                MAX_CODE_POINTS - suffix.chars().count(),
                MAX_UTF8_BYTES - suffix.len(),
            );
            return format!("{}{suffix}", stem.trim_end_matches(is_trimmed));
        }
    }
    prefix(name, MAX_CODE_POINTS, MAX_UTF8_BYTES)
        .trim_end_matches(is_trimmed)
        .to_string()
}

fn fits(text: &str, max_code_points: usize, max_bytes: usize) -> bool {
    text.len() <= max_bytes && text.chars().count() <= max_code_points
}

/// The longest prefix of `text`, in whole code points, within both limits.
fn prefix(text: &str, max_code_points: usize, max_bytes: usize) -> &str {
    let mut end = 0;
    for (count, (index, ch)) in text.char_indices().enumerate() {
        if count + 1 > max_code_points || index + ch.len_utf8() > max_bytes {
            break;
        }
        end = index + ch.len_utf8();
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ordinary_name_is_kept() {
        assert_eq!(sanitize("Q3 report.pdf"), "Q3 report.pdf");
        assert_eq!(sanitize("izveštaj — mart.docx"), "izveštaj — mart.docx");
    }

    #[test]
    fn invisible_and_control_characters_are_removed() {
        for (raw, clean) in [
            ("re\u{0}port.pdf", "report.pdf"),
            ("tab\there.txt", "tabhere.txt"),
            ("c1\u{85}control.txt", "c1control.txt"),
            ("del\u{7f}.txt", "del.txt"),
            // The classic: an RLO that turns `fdp.exe` into `exe.pdf` on screen.
            ("invoice\u{202e}fdp.exe", "invoicefdp.exe"),
            (
                "bidi\u{2066}\u{2069}\u{200e}\u{200f}\u{61c}.txt",
                "bidi.txt",
            ),
            (
                "zero\u{200b}\u{200c}\u{200d}\u{2060}\u{feff}width.txt",
                "zerowidth.txt",
            ),
            ("line\u{2028}para\u{2029}.txt", "linepara.txt"),
            ("mongolian\u{180e}.txt", "mongolian.txt"),
            ("anchors\u{fff9}\u{fffa}\u{fffb}.txt", "anchors.txt"),
            ("tag\u{e0001}\u{e0041}\u{e007f}.txt", "tag.txt"),
            ("filler\u{115f}\u{1160}\u{3164}\u{ffa0}.txt", "filler.txt"),
            ("selector\u{fe0f}\u{e0100}.txt", "selector.txt"),
            ("soft\u{ad}hyphen.txt", "softhyphen.txt"),
            ("arabic\u{600}\u{6dd}.txt", "arabic.txt"),
        ] {
            assert_eq!(sanitize(raw), clean, "{raw:?}");
        }
    }

    #[test]
    fn path_and_shell_characters_become_underscores() {
        assert_eq!(
            sanitize("../../etc/passwd"),
            "_.._etc_passwd",
            "leading dots are trimmed after the replacement"
        );
        assert_eq!(
            sanitize("a/b\\c:d*e?f\"g<h>i|j.txt"),
            "a_b_c_d_e_f_g_h_i_j.txt"
        );
    }

    #[test]
    fn whitespace_and_dots_are_trimmed_from_both_ends() {
        assert_eq!(sanitize("  .hidden.txt. "), "hidden.txt");
        assert_eq!(sanitize("\u{a0}\u{3000}name.txt\u{2003}"), "name.txt");
    }

    #[test]
    fn an_empty_or_reserved_name_becomes_file() {
        for (raw, clean) in [
            ("", "file"),
            ("   ", "file"),
            ("...", "file"),
            ("\u{200b}", "file"),
            ("CON", "file"),
            ("con.txt", "file.txt"),
            ("Nul.tar.gz", "file.tar.gz"),
            ("COM1.log", "file.log"),
            ("lpt9", "file"),
            ("CON .txt", "file.txt"),
            ("CONSOLE.txt", "CONSOLE.txt"),
            ("COM10.txt", "COM10.txt"),
        ] {
            assert_eq!(sanitize(raw), clean, "{raw:?}");
        }
    }

    #[test]
    fn a_long_name_keeps_its_extension_within_both_limits() {
        let long = format!("{}.pdf", "a".repeat(300));
        let cut = sanitize(&long);
        assert_eq!(cut.chars().count(), MAX_CODE_POINTS);
        assert!(cut.ends_with(".pdf"), "{cut}");

        // Four-byte characters: the byte limit binds first.
        let wide = format!("{}.txt", "😀".repeat(100));
        let cut = sanitize(&wide);
        assert!(cut.len() <= MAX_UTF8_BYTES, "{}", cut.len());
        assert!(cut.ends_with(".txt"), "{cut}");
        assert_eq!(cut, format!("{}.txt", "😀".repeat(62)));

        // An extension longer than 16 characters is cut with the rest.
        let odd = format!("{}.{}", "b".repeat(100), "x".repeat(40));
        let cut = sanitize(&odd);
        assert_eq!(cut.chars().count(), MAX_CODE_POINTS);
        assert!(cut.starts_with("bbb"), "{cut}");
    }

    #[test]
    fn a_cut_that_leaves_a_reserved_stem_is_replaced_again() {
        let name = format!("AUX{}y.pdf", " ".repeat(130));

        assert_eq!(sanitize(&name), "file.pdf");
    }

    #[test]
    fn a_cut_stem_is_trimmed_again() {
        let name = format!("{}{}.pdf", "c".repeat(120), " ".repeat(20));

        assert_eq!(sanitize(&name), format!("{}.pdf", "c".repeat(120)));
    }

    #[test]
    fn a_stem_is_the_name_without_its_last_extension() {
        for (name, expected) in [
            ("Q3 report.pdf", "Q3 report"),
            ("report.pdf.exe", "report.pdf"),
            ("archive.tar.gz", "archive.tar"),
            ("README", "README"),
            ("report .pdf", "report"),
            ("a..pdf", "a"),
            ("file", "file"),
        ] {
            assert_eq!(stem(name), expected, "{name:?}");
        }
    }

    #[test]
    fn sanitising_twice_changes_nothing() {
        for raw in [
            "Q3 report.pdf",
            "invoice\u{202e}fdp.exe",
            "../../etc/passwd",
            "  .hidden.txt. ",
            "CON .txt",
            &format!("{}.pdf", "a".repeat(300)),
            &format!("AUX{}y.pdf", " ".repeat(130)),
        ] {
            let once = sanitize(raw);
            assert_eq!(sanitize(&once), once, "{raw:?}");
        }
    }
}
