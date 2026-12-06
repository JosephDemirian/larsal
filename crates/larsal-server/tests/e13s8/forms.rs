//! E13-S8 (LD-340), ruling (3): the needle forms and the byte search, shared
//! by larsal-server's `tests/e13s8.rs` and larsal-ffi's `e13s8` harness (one
//! copy, so both parts search the same forms). It names no crate but
//! larsal-crypto and std.
//!
//! Forms of a secret and of its SHA-256 alike: raw; hex in both cases;
//! base64 standard and URL-safe, each with and without padding, at each of
//! the three byte alignments (the secret after 0, 1 and 2 leading bytes,
//! edge characters dropped); base32 upper and lower case, flat and in groups
//! of 4 joined by `-`, at each of the five alignments; and for a text, its
//! UTF-16 LE and BE, its JSON string form with `\u` escapes, with the short
//! escapes (`\n`, `\r`, `\t`) and with `\/` too, and its lines ended by CRLF
//! (round 2, ruling R1). [`runs`] decodes every base64url and base32 run of 16
//! or more characters, so its bytes can be searched for the raw forms. The
//! known answers ([`check_forms`]) and the literal control ([`LITERAL_FORMS`])
//! come from published vectors and from Python's standard library, never from
//! this encoder (ruling R3).
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use larsal_crypto::base64::{Form, encode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The base32 alphabet of RFC 4648 section 6.
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Every form name a text secret gets, in order, without the `sha256:`
/// forms (the same list again, less UTF-16 and JSON). Fixed here, apart from
/// [`forms`], so an encoder that drops a form fails [`check_forms`].
pub fn form_names(text: bool) -> Vec<String> {
    let mut out = vec!["raw".to_owned(), "hex".to_owned(), "HEX".to_owned()];
    for alphabet in ["b64", "b64url"] {
        for a in 0..3 {
            for end in ["core", "pad", "nopad"] {
                out.push(format!("{alphabet}-a{a}-{end}"));
            }
        }
    }
    for a in 0..5 {
        for case in ["upper", "lower"] {
            for group in ["flat", "dash4"] {
                out.push(format!("b32-a{a}-{case}-{group}"));
            }
        }
    }
    if text {
        out.extend(
            [
                "utf16le",
                "utf16be",
                "json",
                "json-short",
                "json-slash",
                "crlf",
            ]
            .map(str::to_owned),
        );
    }
    out
}

/// The hex of `bytes` in lower case.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of lower or upper case hex text; `None` for anything else.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let t = text.trim();
    if !t.len().is_multiple_of(2) {
        return None;
    }
    (0..t.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Base32 (RFC 4648 section 6), upper case, no padding.
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The characters of an encoding with `bits` bits a character whose bits
/// lie wholly inside the secret: it starts after `lead` bytes and has `len`
/// bytes.
fn inner(text: &str, bits: usize, lead: usize, len: usize) -> String {
    let first = (8 * lead).div_ceil(bits);
    let end = (8 * (lead + len)) / bits;
    text.get(first..end.max(first)).unwrap_or("").to_owned()
}

fn url(text: &str) -> String {
    text.replace('+', "-").replace('/', "_")
}

fn dash4(text: &str) -> String {
    text.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

/// The JSON string form of a text: quoted, with `"`, `\` and controls
/// escaped as RFC 8259 section 7 says: every control as `\u00xx`, or with
/// `short` the two-character escapes `\b`, `\f`, `\n`, `\r` and `\t` where
/// they exist (what most encoders write), and with `slash` `/` as `\/` too.
pub fn json_with(text: &str, short: bool, slash: bool) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if slash => out.push_str("\\/"),
            '\n' if short => out.push_str("\\n"),
            '\r' if short => out.push_str("\\r"),
            '\t' if short => out.push_str("\\t"),
            '\u{8}' if short => out.push_str("\\b"),
            '\u{c}' if short => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// [`json_with`] with every control as `\u00xx`.
pub fn json(text: &str) -> String {
    json_with(text, false, false)
}

/// A text with each line ended by CRLF.
pub fn crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// Every form of `value`, named as [`form_names`] names them; the text forms
/// when `value` is UTF-8 text.
pub fn forms(value: &[u8], text: bool) -> Vec<(String, Vec<u8>)> {
    let n = value.len();
    let h = hex(value);
    let mut out = vec![
        ("raw".to_owned(), value.to_vec()),
        ("hex".to_owned(), h.clone().into_bytes()),
        ("HEX".to_owned(), h.to_uppercase().into_bytes()),
    ];
    for (alphabet, is_url) in [("b64", false), ("b64url", true)] {
        for a in 0..3 {
            let mut lead = vec![0u8; a];
            lead.extend_from_slice(value);
            let ended = encode(Form::Padded, &lead);
            let mut padded = vec![0u8; a];
            padded.extend_from_slice(value);
            padded.extend_from_slice(&[0, 0, 0]);
            let core = inner(&encode(Form::Unpadded, &padded), 6, a, n);
            let first = (8 * a).div_ceil(6);
            let pad = ended.get(first..).unwrap_or("").to_owned();
            let nopad = pad.trim_end_matches('=').to_owned();
            for (end, t) in [("core", core), ("pad", pad), ("nopad", nopad)] {
                let t = if is_url { url(&t) } else { t };
                out.push((format!("{alphabet}-a{a}-{end}"), t.into_bytes()));
            }
        }
    }
    for a in 0..5 {
        let mut padded = vec![0u8; a];
        padded.extend_from_slice(value);
        padded.extend_from_slice(&[0; 5]);
        let core = inner(&base32(&padded), 5, a, n);
        for (case, t) in [("upper", core.clone()), ("lower", core.to_lowercase())] {
            out.push((format!("b32-a{a}-{case}-flat"), t.clone().into_bytes()));
            out.push((format!("b32-a{a}-{case}-dash4"), dash4(&t).into_bytes()));
        }
    }
    if text {
        let s = std::str::from_utf8(value).expect("a text needle is UTF-8");
        out.push((
            "utf16le".to_owned(),
            s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ));
        out.push((
            "utf16be".to_owned(),
            s.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        ));
        out.push(("json".to_owned(), json(s).into_bytes()));
        out.push((
            "json-short".to_owned(),
            json_with(s, true, false).into_bytes(),
        ));
        out.push((
            "json-slash".to_owned(),
            json_with(s, true, true).into_bytes(),
        ));
        out.push(("crlf".to_owned(), crlf(s).into_bytes()));
    }
    out
}

/// The forms of `value` and, prefixed `sha256:`, of its SHA-256.
pub fn all_forms(value: &[u8], text: bool) -> Vec<(String, Vec<u8>)> {
    let mut out = forms(value, text);
    let sha = larsal_crypto::hash::sha256(&[value]);
    for (name, f) in forms(sha.expose(), false) {
        out.push((format!("sha256:{name}"), f));
    }
    out
}

/// C1R2-07, ruling (2b): the one form in which a client sends an approval
/// code's SHA-256 in `POST /v1/approvals`'s body: larsal-proto's `b64` of the
/// digest (base64url, no padding).
pub const SENT_FORM: &str = "sha256:b64url-a0-nopad";

/// C1R2-07: of one place's hits in the approvals body, as (needle, form,
/// start, end), whether each stays allowed: it lies inside a span where
/// [`SENT_FORM`] of the same needle was found (that form itself, its core,
/// the run it decodes as). The digest in any other form there is a hit.
pub fn sent_form_only(body: &[(usize, &str, usize, usize)]) -> Vec<bool> {
    body.iter()
        .map(|&(n, _, start, end)| {
            body.iter()
                .any(|&(m, f, s, e)| m == n && f == SENT_FORM && s <= start && end <= e)
        })
        .collect()
}

/// The known answers of the encoder (`one form dropped` turns this red):
/// every name of [`form_names`] once, in order; RFC 4648 section 10's vectors
/// for base64, base32 and base16 ('f' to 'foobar'); base64url on bytes where
/// the two alphabets differ; FIPS 180's 'abc' for SHA-256; UTF-16 LE and BE
/// of a text beyond ASCII; the JSON escapes and CRLF of ruling R1; and every
/// form of [`LITERAL_CONTROL`] as [`LITERAL_FORMS`] writes it. Each answer is
/// a literal (ruling R3), not this encoder's output.
pub fn check_forms() -> Result<usize, String> {
    let made = forms(b"foobar", true);
    let names: Vec<String> = made.iter().map(|(n, _)| n.clone()).collect();
    if names != form_names(true) {
        return Err(format!("the encoder's forms are {names:?}"));
    }
    let form = |value: &[u8], text: bool, name: &str| -> Vec<u8> {
        all_forms(value, text)
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, f)| f)
            .unwrap_or_default()
    };
    type Answer = (&'static [u8], bool, &'static str, &'static [u8]);
    let mut want: Vec<Answer> = Vec::new();
    let mut add = |value: &'static [u8], text: bool, name: &'static str, answer: &'static [u8]| {
        want.push((value, text, name, answer));
    };
    // RFC 4648 section 10: BASE64, BASE32 and BASE16 of 'f' to 'foobar'. The
    // encoder's base32 drops the last part character (it holds bits after the
    // secret), so its flat form is the vector up to 8n/5 characters.
    type Vector = (&'static [u8], &'static [u8], &'static [u8], &'static [u8]);
    let rfc: [Vector; 6] = [
        (b"f", b"Zg==", b"MY======", b"66"),
        (b"fo", b"Zm8=", b"MZXQ====", b"666F"),
        (b"foo", b"Zm9v", b"MZXW6===", b"666F6F"),
        (b"foob", b"Zm9vYg==", b"MZXW6YQ=", b"666F6F62"),
        (b"fooba", b"Zm9vYmE=", b"MZXW6YTB", b"666F6F6261"),
        (b"foobar", b"Zm9vYmFy", b"MZXW6YTBOI======", b"666F6F626172"),
    ];
    for (value, b64, b32, b16) in rfc {
        add(value, false, "b64-a0-pad", b64);
        add(value, false, "HEX", b16);
        add(
            value,
            false,
            "b32-a0-upper-flat",
            &b32[..value.len() * 8 / 5],
        );
    }
    add(b"foobar", false, "b64-a0-nopad", b"Zm9vYmFy");
    add(b"fooba", false, "b64-a0-nopad", b"Zm9vYmE");
    add(b"foobar", false, "hex", b"666f6f626172");
    add(b"foobar", false, "b32-a0-lower-flat", b"mzxw6ytbo");
    add(b"foobar", false, "b32-a0-upper-dash4", b"MZXW-6YTB-O");
    // base64url where the alphabets differ.
    add(b"\xfb\xff\xbf", false, "b64-a0-pad", b"+/+/");
    add(b"\xfb\xff\xbf", false, "b64url-a0-pad", b"-_-_");
    add(
        b"\xfb\xff\xbf\xfb\xff",
        false,
        "b64url-a0-nopad",
        b"-_-_-_8",
    );
    // FIPS 180-4's example 'abc'.
    add(
        b"abc",
        false,
        "sha256:hex",
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    // UTF-16 of "\u{e9}\u{20ac}\u{1d11e}" (a surrogate pair at the end).
    let beyond = "\u{e9}\u{20ac}\u{1d11e}".as_bytes();
    add(beyond, true, "utf16le", b"\xe9\x00\xac\x20\x34\xd8\x1e\xdd");
    add(beyond, true, "utf16be", b"\x00\xe9\x20\xac\xd8\x34\xdd\x1e");
    // Ruling R1's escapes.
    let escapes = b"a\"b\\c/d\ne\rf\tg";
    add(
        escapes,
        true,
        "json",
        br#""a\"b\\c/d\u000ae\u000df\u0009g""#,
    );
    add(escapes, true, "json-short", br#""a\"b\\c/d\ne\rf\tg""#);
    add(escapes, true, "json-slash", br#""a\"b\\c\/d\ne\rf\tg""#);
    add(b"a\nb\r\nc\n", true, "crlf", b"a\r\nb\r\nc\r\n");
    for (name, bytes) in LITERAL_FORMS {
        add(LITERAL_CONTROL.as_bytes(), true, name, bytes);
    }
    for (value, text, name, answer) in &want {
        let got = form(value, *text, name);
        if got != *answer {
            return Err(format!(
                "{name} of {:?}: {:?}, not {:?}",
                String::from_utf8_lossy(value),
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(answer)
            ));
        }
    }
    let mut every = form_names(true);
    every.extend(form_names(false).into_iter().map(|f| format!("sha256:{f}")));
    let literal: Vec<&str> = LITERAL_FORMS.iter().map(|(n, _)| *n).collect();
    if literal != every {
        return Err(format!("the literal control's forms are {literal:?}"));
    }
    Ok(names.len())
}

/// The literal control (ruling R3): a fixed text, with a quote, a slash, a newline, a
/// backslash and non-ASCII letters, so every form differs from its raw bytes.
pub const LITERAL_CONTROL: &str = "e13s8 literal control/\"7f3a9c21\"\n\u{e9}\u{20ac}\u{e9} end\\";

/// Every form of [`LITERAL_CONTROL`], written by scratch/r2/literals.py from Python's
/// standard library (base64, hashlib, json), not by this file's encoder.
pub const LITERAL_FORMS: [(&str, &[u8]); 88] = [
    ("raw", b"e13s8 literal control/\x227f3a9c21\x22\x0a\xc3\xa9\xe2\x82\xac\xc3\xa9 end\x5c"),
    ("hex", b"6531337338206c69746572616c20636f6e74726f6c2f223766336139633231220ac3a9e282acc3a920656e645c"),
    ("HEX", b"6531337338206C69746572616C20636F6E74726F6C2F223766336139633231220AC3A9E282ACC3A920656E645C"),
    ("b64-a0-core", b"ZTEzczggbGl0ZXJhbCBjb250cm9sLyI3ZjNhOWMyMSIKw6nigqzDqSBlbmRc"),
    ("b64-a0-pad", b"ZTEzczggbGl0ZXJhbCBjb250cm9sLyI3ZjNhOWMyMSIKw6nigqzDqSBlbmRc"),
    ("b64-a0-nopad", b"ZTEzczggbGl0ZXJhbCBjb250cm9sLyI3ZjNhOWMyMSIKw6nigqzDqSBlbmRc"),
    ("b64-a1-core", b"UxM3M4IGxpdGVyYWwgY29udHJvbC8iN2YzYTljMjEiCsOp4oKsw6kgZW5kX"),
    ("b64-a1-pad", b"UxM3M4IGxpdGVyYWwgY29udHJvbC8iN2YzYTljMjEiCsOp4oKsw6kgZW5kXA=="),
    ("b64-a1-nopad", b"UxM3M4IGxpdGVyYWwgY29udHJvbC8iN2YzYTljMjEiCsOp4oKsw6kgZW5kXA"),
    ("b64-a2-core", b"lMTNzOCBsaXRlcmFsIGNvbnRyb2wvIjdmM2E5YzIxIgrDqeKCrMOpIGVuZF"),
    ("b64-a2-pad", b"lMTNzOCBsaXRlcmFsIGNvbnRyb2wvIjdmM2E5YzIxIgrDqeKCrMOpIGVuZFw="),
    ("b64-a2-nopad", b"lMTNzOCBsaXRlcmFsIGNvbnRyb2wvIjdmM2E5YzIxIgrDqeKCrMOpIGVuZFw"),
    ("b64url-a0-core", b"ZTEzczggbGl0ZXJhbCBjb250cm9sLyI3ZjNhOWMyMSIKw6nigqzDqSBlbmRc"),
    ("b64url-a0-pad", b"ZTEzczggbGl0ZXJhbCBjb250cm9sLyI3ZjNhOWMyMSIKw6nigqzDqSBlbmRc"),
    ("b64url-a0-nopad", b"ZTEzczggbGl0ZXJhbCBjb250cm9sLyI3ZjNhOWMyMSIKw6nigqzDqSBlbmRc"),
    ("b64url-a1-core", b"UxM3M4IGxpdGVyYWwgY29udHJvbC8iN2YzYTljMjEiCsOp4oKsw6kgZW5kX"),
    ("b64url-a1-pad", b"UxM3M4IGxpdGVyYWwgY29udHJvbC8iN2YzYTljMjEiCsOp4oKsw6kgZW5kXA=="),
    ("b64url-a1-nopad", b"UxM3M4IGxpdGVyYWwgY29udHJvbC8iN2YzYTljMjEiCsOp4oKsw6kgZW5kXA"),
    ("b64url-a2-core", b"lMTNzOCBsaXRlcmFsIGNvbnRyb2wvIjdmM2E5YzIxIgrDqeKCrMOpIGVuZF"),
    ("b64url-a2-pad", b"lMTNzOCBsaXRlcmFsIGNvbnRyb2wvIjdmM2E5YzIxIgrDqeKCrMOpIGVuZFw="),
    ("b64url-a2-nopad", b"lMTNzOCBsaXRlcmFsIGNvbnRyb2wvIjdmM2E5YzIxIgrDqeKCrMOpIGVuZFw"),
    ("b32-a0-upper-flat", b"MUYTG4ZYEBWGS5DFOJQWYIDDN5XHI4TPNQXSEN3GGNQTSYZSGERAVQ5J4KBKZQ5JEBSW4ZC4"),
    ("b32-a0-upper-dash4", b"MUYT-G4ZY-EBWG-S5DF-OJQW-YIDD-N5XH-I4TP-NQXS-EN3G-GNQT-SYZS-GERA-VQ5J-4KBK-ZQ5J-EBSW-4ZC4"),
    ("b32-a0-lower-flat", b"muytg4zyebwgs5dfojqwyiddn5xhi4tpnqxsen3ggnqtsyzsgeravq5j4kbkzq5jebsw4zc4"),
    ("b32-a0-lower-dash4", b"muyt-g4zy-ebwg-s5df-ojqw-yidd-n5xh-i4tp-nqxs-en3g-gnqt-syzs-gera-vq5j-4kbk-zq5j-ebsw-4zc4"),
    ("b32-a1-upper-flat", b"STCM3THAQGY2LUMVZGC3BAMNXW45DSN5WC6IRXMYZWCOLDGIYSECWDVHRIFLGDVEQGK3TEL"),
    ("b32-a1-upper-dash4", b"STCM-3THA-QGY2-LUMV-ZGC3-BAMN-XW45-DSN5-WC6I-RXMY-ZWCO-LDGI-YSEC-WDVH-RIFL-GDVE-QGK3-TEL"),
    ("b32-a1-lower-flat", b"stcm3thaqgy2lumvzgc3bamnxw45dsn5wc6irxmyzwcoldgiysecwdvhriflgdveqgk3tel"),
    ("b32-a1-lower-dash4", b"stcm-3tha-qgy2-lumv-zgc3-bamn-xw45-dsn5-wc6i-rxmy-zwco-ldgi-ysec-wdvh-rifl-gdve-qgk3-tel"),
    ("b32-a2-upper-flat", b"KMJTOM4CA3DJORSXEYLMEBRW63TUOJXWYLZCG5TDGYJZMMZDCIQKYOU6FAVMYOUSAZLOMRO"),
    ("b32-a2-upper-dash4", b"KMJT-OM4C-A3DJ-ORSX-EYLM-EBRW-63TU-OJXW-YLZC-G5TD-GYJZ-MMZD-CIQK-YOU6-FAVM-YOUS-AZLO-MRO"),
    ("b32-a2-lower-flat", b"kmjtom4ca3djorsxeylmebrw63tuojxwylzcg5tdgyjzmmzdciqkyou6favmyousazlomro"),
    ("b32-a2-lower-dash4", b"kmjt-om4c-a3dj-orsx-eylm-ebrw-63tu-ojxw-ylzc-g5td-gyjz-mmzd-ciqk-you6-favm-yous-azlo-mro"),
    ("b32-a3-upper-flat", b"ZJRGNZTQIDMNF2GK4TBNQQGG33OORZG63BPEI3WMM3BHFRTEMJCBLB2TYUCVTB2SIDFNZSF"),
    ("b32-a3-upper-dash4", b"ZJRG-NZTQ-IDMN-F2GK-4TBN-QQGG-33OO-RZG6-3BPE-I3WM-M3BH-FRTE-MJCB-LB2T-YUCV-TB2S-IDFN-ZSF"),
    ("b32-a3-lower-flat", b"zjrgnztqidmnf2gk4tbnqqgg33oorzg63bpei3wmm3bhfrtemjcblb2tyucvtb2sidfnzsf"),
    ("b32-a3-lower-dash4", b"zjrg-nztq-idmn-f2gk-4tbn-qqgg-33oo-rzg6-3bpe-i3wm-m3bh-frte-mjcb-lb2t-yucv-tb2s-idfn-zsf"),
    ("b32-a4-upper-flat", b"FGEZXGOBANRUXIZLSMFWCAY3PNZ2HE33MF4RDOZRTME4WGMRREIFMHKPCQKWMHKJAMVXGIX"),
    ("b32-a4-upper-dash4", b"FGEZ-XGOB-ANRU-XIZL-SMFW-CAY3-PNZ2-HE33-MF4R-DOZR-TME4-WGMR-REIF-MHKP-CQKW-MHKJ-AMVX-GIX"),
    ("b32-a4-lower-flat", b"fgezxgobanruxizlsmfwcay3pnz2he33mf4rdozrtme4wgmrreifmhkpcqkwmhkjamvxgix"),
    ("b32-a4-lower-dash4", b"fgez-xgob-anru-xizl-smfw-cay3-pnz2-he33-mf4r-dozr-tme4-wgmr-reif-mhkp-cqkw-mhkj-amvx-gix"),
    ("utf16le", b"e\x001\x003\x00s\x008\x00 \x00l\x00i\x00t\x00e\x00r\x00a\x00l\x00 \x00c\x00o\x00n\x00t\x00r\x00o\x00l\x00/\x00\x22\x007\x00f\x003\x00a\x009\x00c\x002\x001\x00\x22\x00\x0a\x00\xe9\x00\xac \xe9\x00 \x00e\x00n\x00d\x00\x5c\x00"),
    ("utf16be", b"\x00e\x001\x003\x00s\x008\x00 \x00l\x00i\x00t\x00e\x00r\x00a\x00l\x00 \x00c\x00o\x00n\x00t\x00r\x00o\x00l\x00/\x00\x22\x007\x00f\x003\x00a\x009\x00c\x002\x001\x00\x22\x00\x0a\x00\xe9 \xac\x00\xe9\x00 \x00e\x00n\x00d\x00\x5c"),
    ("json", b"\x22e13s8 literal control/\x5c\x227f3a9c21\x5c\x22\x5cu000a\xc3\xa9\xe2\x82\xac\xc3\xa9 end\x5c\x5c\x22"),
    ("json-short", b"\x22e13s8 literal control/\x5c\x227f3a9c21\x5c\x22\x5cn\xc3\xa9\xe2\x82\xac\xc3\xa9 end\x5c\x5c\x22"),
    ("json-slash", b"\x22e13s8 literal control\x5c/\x5c\x227f3a9c21\x5c\x22\x5cn\xc3\xa9\xe2\x82\xac\xc3\xa9 end\x5c\x5c\x22"),
    ("crlf", b"e13s8 literal control/\x227f3a9c21\x22\x0d\x0a\xc3\xa9\xe2\x82\xac\xc3\xa9 end\x5c"),
    ("sha256:raw", b"5\xec\x11\x1e\xed<\x80\xa0\x14\x5c\x01.c\xb2\x93\xbdn\x96\xc3\xe3\xca\xeb\x05}\x9c\x90\x03\x00|\xd27\xc1"),
    ("sha256:hex", b"35ec111eed3c80a0145c012e63b293bd6e96c3e3caeb057d9c9003007cd237c1"),
    ("sha256:HEX", b"35EC111EED3C80A0145C012E63B293BD6E96C3E3CAEB057D9C9003007CD237C1"),
    ("sha256:b64-a0-core", b"NewRHu08gKAUXAEuY7KTvW6Ww+PK6wV9nJADAHzSN8"),
    ("sha256:b64-a0-pad", b"NewRHu08gKAUXAEuY7KTvW6Ww+PK6wV9nJADAHzSN8E="),
    ("sha256:b64-a0-nopad", b"NewRHu08gKAUXAEuY7KTvW6Ww+PK6wV9nJADAHzSN8E"),
    ("sha256:b64-a1-core", b"XsER7tPICgFFwBLmOyk71ulsPjyusFfZyQAwB80jfB"),
    ("sha256:b64-a1-pad", b"XsER7tPICgFFwBLmOyk71ulsPjyusFfZyQAwB80jfB"),
    ("sha256:b64-a1-nopad", b"XsER7tPICgFFwBLmOyk71ulsPjyusFfZyQAwB80jfB"),
    ("sha256:b64-a2-core", b"17BEe7TyAoBRcAS5jspO9bpbD48rrBX2ckAMAfNI3w"),
    ("sha256:b64-a2-pad", b"17BEe7TyAoBRcAS5jspO9bpbD48rrBX2ckAMAfNI3wQ=="),
    ("sha256:b64-a2-nopad", b"17BEe7TyAoBRcAS5jspO9bpbD48rrBX2ckAMAfNI3wQ"),
    ("sha256:b64url-a0-core", b"NewRHu08gKAUXAEuY7KTvW6Ww-PK6wV9nJADAHzSN8"),
    ("sha256:b64url-a0-pad", b"NewRHu08gKAUXAEuY7KTvW6Ww-PK6wV9nJADAHzSN8E="),
    ("sha256:b64url-a0-nopad", b"NewRHu08gKAUXAEuY7KTvW6Ww-PK6wV9nJADAHzSN8E"),
    ("sha256:b64url-a1-core", b"XsER7tPICgFFwBLmOyk71ulsPjyusFfZyQAwB80jfB"),
    ("sha256:b64url-a1-pad", b"XsER7tPICgFFwBLmOyk71ulsPjyusFfZyQAwB80jfB"),
    ("sha256:b64url-a1-nopad", b"XsER7tPICgFFwBLmOyk71ulsPjyusFfZyQAwB80jfB"),
    ("sha256:b64url-a2-core", b"17BEe7TyAoBRcAS5jspO9bpbD48rrBX2ckAMAfNI3w"),
    ("sha256:b64url-a2-pad", b"17BEe7TyAoBRcAS5jspO9bpbD48rrBX2ckAMAfNI3wQ=="),
    ("sha256:b64url-a2-nopad", b"17BEe7TyAoBRcAS5jspO9bpbD48rrBX2ckAMAfNI3wQ"),
    ("sha256:b32-a0-upper-flat", b"GXWBCHXNHSAKAFC4AEXGHMUTXVXJNQ7DZLVQK7M4SABQA7GSG7A"),
    ("sha256:b32-a0-upper-dash4", b"GXWB-CHXN-HSAK-AFC4-AEXG-HMUT-XVXJ-NQ7D-ZLVQ-K7M4-SABQ-A7GS-G7A"),
    ("sha256:b32-a0-lower-flat", b"gxwbchxnhsakafc4aexghmutxvxjnq7dzlvqk7m4sabqa7gsg7a"),
    ("sha256:b32-a0-lower-dash4", b"gxwb-chxn-hsak-afc4-aexg-hmut-xvxj-nq7d-zlvq-k7m4-sabq-a7gs-g7a"),
    ("sha256:b32-a1-upper-flat", b"26YEI65U6IBIAULQAS4Y5SSO6W5FWD4PFOWBL5TSIAGAD42I34"),
    ("sha256:b32-a1-upper-dash4", b"26YE-I65U-6IBI-AULQ-AS4Y-5SSO-6W5F-WD4P-FOWB-L5TS-IAGA-D42I-34"),
    ("sha256:b32-a1-lower-flat", b"26yei65u6ibiaulqas4y5sso6w5fwd4pfowbl5tsiagad42i34"),
    ("sha256:b32-a1-lower-dash4", b"26ye-i65u-6ibi-aulq-as4y-5sso-6w5f-wd4p-fowb-l5ts-iaga-d42i-34"),
    ("sha256:b32-a2-upper-flat", b"L3ARD3WTZAFACROACLTDWKJ323UWYPR4V2YFPWOJAAYAPTJDPQ"),
    ("sha256:b32-a2-upper-dash4", b"L3AR-D3WT-ZAFA-CROA-CLTD-WKJ3-23UW-YPR4-V2YF-PWOJ-AAYA-PTJD-PQ"),
    ("sha256:b32-a2-lower-flat", b"l3ard3wtzafacroacltdwkj323uwypr4v2yfpwojaayaptjdpq"),
    ("sha256:b32-a2-lower-dash4", b"l3ar-d3wt-zafa-croa-cltd-wkj3-23uw-ypr4-v2yf-pwoj-aaya-ptjd-pq"),
    ("sha256:b32-a3-upper-flat", b"NPMCEPO2PEAUAKFYAJOMOZJHPLOS3B6HSXLAV6ZZEADAB6NEN6B"),
    ("sha256:b32-a3-upper-dash4", b"NPMC-EPO2-PEAU-AKFY-AJOM-OZJH-PLOS-3B6H-SXLA-V6ZZ-EADA-B6NE-N6B"),
    ("sha256:b32-a3-lower-flat", b"npmcepo2peauakfyajomozjhplos3b6hsxlav6zzeadab6nen6b"),
    ("sha256:b32-a3-lower-dash4", b"npmc-epo2-peau-akfy-ajom-ozjh-plos-3b6h-sxla-v6zz-eada-b6ne-n6b"),
    ("sha256:b32-a4-upper-flat", b"V5QIR53J4QCQBIXABFZR3FE55N2LMHY6K5MCX3HEQAMAHZURXY"),
    ("sha256:b32-a4-upper-dash4", b"V5QI-R53J-4QCQ-BIXA-BFZR-3FE5-5N2L-MHY6-K5MC-X3HE-QAMA-HZUR-XY"),
    ("sha256:b32-a4-lower-flat", b"v5qir53j4qcqbixabfzr3fe55n2lmhy6k5mcx3heqamahzurxy"),
    ("sha256:b32-a4-lower-dash4", b"v5qi-r53j-4qcq-bixa-bfzr-3fe5-5n2l-mhy6-k5mc-x3he-qama-hzur-xy"),
];

/// Every literal form of [`LITERAL_CONTROL`] joined with a byte no form
/// holds, with each form's offset: the planted literal values (ruling R3).
pub fn literal_planted() -> (Vec<u8>, Vec<(&'static str, usize)>) {
    let mut out = Vec::new();
    let mut at = Vec::new();
    for (name, bytes) in LITERAL_FORMS {
        at.push((name, out.len()));
        out.extend_from_slice(bytes);
        out.push(0xff);
    }
    (out, at)
}

/// One searched byte string of the needle table.
#[derive(Debug, Clone)]
pub struct Needle {
    /// The secret's index in the caller's list.
    pub secret: usize,
    /// The form's name.
    pub form: String,
    pub bytes: Vec<u8>,
}

/// Many needles, searched in one pass over each haystack: a map from each
/// needle's first 6 bytes to the needles that start so.
pub struct Index {
    pub needles: Vec<Needle>,
    map: HashMap<[u8; 6], Vec<usize>>,
}

impl Index {
    /// Every needle must be at least 6 bytes long.
    pub fn new(needles: Vec<Needle>) -> Self {
        let mut map: HashMap<[u8; 6], Vec<usize>> = HashMap::new();
        for (i, n) in needles.iter().enumerate() {
            assert!(n.bytes.len() >= 6, "a needle under 6 bytes: {}", n.form);
            map.entry(n.bytes[..6].try_into().unwrap())
                .or_default()
                .push(i);
        }
        Self { needles, map }
    }

    /// Calls `hit` with each needle found in `hay` and the offset it starts
    /// at, once per place.
    pub fn search(&self, hay: &[u8], mut hit: impl FnMut(usize, usize)) {
        if hay.len() < 6 {
            return;
        }
        for at in 0..=hay.len() - 6 {
            let key: [u8; 6] = hay[at..at + 6].try_into().unwrap();
            if let Some(list) = self.map.get(&key) {
                for &i in list {
                    if hay[at..].starts_with(&self.needles[i].bytes) {
                        hit(i, at);
                    }
                }
            }
        }
    }
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' | b'+' => Some(62),
        b'_' | b'/' => Some(63),
        _ => None,
    }
}

fn b32_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a'),
        b'2'..=b'7' => Some(c - b'2' + 26),
        _ => None,
    }
}

/// The bytes of `chars` read `bits` at a time, leftover bits dropped.
fn unpack(chars: &[u8], bits: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut have) = (0u32, 0u32);
    for &v in chars {
        acc = (acc << bits) | u32::from(v);
        have += bits;
        if have >= 8 {
            have -= 8;
            out.push(((acc >> have) & 0xff) as u8);
        }
        acc &= (1 << have) - 1;
    }
    out
}

/// Ruling (3): every base64url (or standard base64) and base32 run of 16 or
/// more characters in `hay`, decoded from each of its character offsets
/// (4 for base64, 8 for base32), so the decoded bytes can be searched for
/// the raw forms; each with the run's start and end in `hay`.
pub fn runs(hay: &[u8]) -> Vec<(usize, usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut scan = |value: fn(u8) -> Option<u8>, bits: u32, offsets: usize| {
        let mut at = 0;
        while at < hay.len() {
            if value(hay[at]).is_none() {
                at += 1;
                continue;
            }
            let start = at;
            while at < hay.len() && value(hay[at]).is_some() {
                at += 1;
            }
            if at - start >= 16 {
                let vals: Vec<u8> = hay[start..at].iter().map(|&c| value(c).unwrap()).collect();
                for skip in 0..offsets.min(vals.len()) {
                    out.push((start, at, unpack(&vals[skip..], bits)));
                }
            }
        }
    };
    scan(b64_value, 6, 4);
    scan(b32_value, 5, 8);
    out
}

/// SYN-01.13's request line (larsal-server tests/syn04.rs `is_request_line`):
/// `larsal-server: `, a method, a route name of `a` to `z` and `_`, a status,
/// a size in bytes and the time in ms; nothing else.
pub fn is_request_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("larsal-server: ") else {
        return false;
    };
    let digits = |w: &str| !w.is_empty() && w.bytes().all(|c| c.is_ascii_digit());
    match rest.split(' ').collect::<Vec<_>>()[..] {
        [method, route, status, size, "bytes", ms, "ms"] => {
            ["GET", "POST", "PUT", "DELETE", "other"].contains(&method)
                && !route.is_empty()
                && route.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                && status.len() == 3
                && digits(status)
                && digits(size)
                && digits(ms)
        }
        _ => false,
    }
}

/// The other two lines larsal-server writes: blobs.rs's two sweep lines and
/// http.rs's "a route failed" line.
pub fn is_other_server_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("larsal-server: ") else {
        return false;
    };
    rest.ends_with(" files in blobs/ are not named by a hash; left alone")
        || rest.starts_with("an unused vault file stays until the next start: ")
        || rest.starts_with("a route failed: ")
}

/// The route name the log gives `method` `path` (larsal-proto routes.rs
/// `find` and `Route::name`; the server part checks it against `find`).
pub fn route_name(method: &str, path: &str) -> &'static str {
    let path = path.split('?').next().unwrap_or("");
    let id = |s: &str| s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let simple: [(&str, &str, &str); 12] = [
        ("/v1/health", "GET", "health"),
        ("/v1/vaults", "GET", "vaults"),
        ("/v1/accounts", "POST", "accounts"),
        ("/v1/signin/challenge", "POST", "challenge"),
        ("/v1/signin", "POST", "signin"),
        ("/v1/signout", "POST", "signout"),
        ("/v1/recovery/challenge", "POST", "recovery_challenge"),
        ("/v1/recovery/signin", "POST", "recovery_signin"),
        ("/v1/approvals", "POST", "approvals"),
        ("/v1/approvals/claim", "POST", "approval_claim"),
        ("/v1/account/keys", "GET", "keys_get"),
        ("/v1/account/keys", "PUT", "keys_put"),
    ];
    if let Some((_, _, name)) = simple.iter().find(|(p, m, _)| *p == path && *m == method) {
        return name;
    }
    if simple.iter().any(|(p, _, _)| *p == path) {
        return "method_not_allowed";
    }
    if let Some(rest) = path.strip_prefix("/v1/approvals/") {
        let (a, tail) = rest
            .split_once('/')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        if !id(a) {
            return "not_found";
        }
        return match (tail, method) {
            (None, "GET") => "approval_get",
            (None, "DELETE") => "approval_delete",
            (Some("commit"), "POST") => "approval_commit",
            (Some("keys"), "POST") => "approval_keys",
            (Some("reveal"), "POST") => "approval_reveal",
            (Some("seal"), "POST") => "approval_seal",
            (None | Some("commit" | "keys" | "reveal" | "seal"), _) => "method_not_allowed",
            _ => "not_found",
        };
    }
    if let Some(d) = path.strip_prefix("/v1/devices/") {
        return match (id(d), method) {
            (true, "DELETE") => "device_delete",
            (true, _) => "method_not_allowed",
            _ => "not_found",
        };
    }
    if let Some(rest) = path.strip_prefix("/v1/vaults/") {
        let (v, part) = match rest.strip_suffix("/keypart") {
            Some(v) => (v, true),
            None => (rest, false),
        };
        return match (id(v), part, method) {
            (true, true, "GET") => "keypart_get",
            (true, true, "PUT") => "keypart_put",
            (true, false, "GET") => "vault_get",
            (true, false, "PUT") => "vault_put",
            (true, _, _) => "method_not_allowed",
            _ => "not_found",
        };
    }
    "not_found"
}

/// The 23 routes of larsal-proto routes.rs `find`, by their log names.
pub const ROUTES: [&str; 23] = [
    "health",
    "vaults",
    "vault_get",
    "vault_put",
    "accounts",
    "challenge",
    "signin",
    "signout",
    "device_delete",
    "keys_put",
    "keys_get",
    "keypart_put",
    "keypart_get",
    "recovery_challenge",
    "recovery_signin",
    "approvals",
    "approval_claim",
    "approval_get",
    "approval_commit",
    "approval_keys",
    "approval_reveal",
    "approval_seal",
    "approval_delete",
];

/// Every file under `dir` with its bytes, sorted by path.
pub fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(list) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in list.flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if let Ok(b) = std::fs::read(&p) {
                out.push((p, b));
            }
        }
    }
    out.sort();
    out
}

/// Ruling (3): a snapshot is a copy of the whole data folder (store.sqlite,
/// its -wal and -shm, blobs/, tmp/ and tls/): every file and folder of
/// `from`, copied into `to`.
pub fn snapshot(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (p, q) = (e.path(), to.join(e.file_name()));
        if p.is_dir() {
            snapshot(&p, &q);
        } else {
            // A file the server removes meanwhile is simply not in the copy.
            let _ = std::fs::copy(&p, &q);
        }
    }
}

/// Every planted form of `control` joined with a byte no form holds, for a
/// place that gets them all.
pub fn planted(control: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (_, f) in all_forms(control, true) {
        out.extend_from_slice(&f);
        out.push(0xff);
    }
    out
}

#[cfg(test)]
mod self_check {
    /// C1-03, ruling R3: the encoder's forms match published vectors (RFC
    /// 4648, FIPS 180, UTF-16, ruling R1's escapes) and the literal control
    /// written by Python's standard library.
    #[test]
    fn e13s8_c1_03_r3_forms_match_published_vectors_and_literals() {
        assert_eq!(super::check_forms(), Ok(super::form_names(true).len()));
    }
}
