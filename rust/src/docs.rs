//! Static exploit and macro checks for documents (PDF, legacy Office, RTF, OneNote), on the bytes only.
//! Returns "Document: <rule>" (threat) or "Suspicious document: <rule>".

const OLE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const ONENOTE: &[u8] = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d";
// FileDataStoreObject GUID {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}: an embedded file's data follows 36 bytes later
const ONE_FILE: &[u8] = b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac";
const RUN_EXT: &[&str] = &[".exe", ".scr", ".hta", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".ps1", ".lnk"];
const AUTORUN: &[&str] = &["autoopen", "auto_open", "document_open", "workbook_open"];
const DANGER: &[&str] = &["shell", "urldownloadtofile", "createobject", "powershell", "xmlhttp"]; // "shell" covers WScript.Shell

pub const MACROS: &str = "Suspicious document: Office file with macros";
pub const AUTORUN_MACRO: &str = "Document: Auto-run macro runs commands";

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle))
}

fn has(hay: &[u8], needle: &str) -> bool {
    find(hay, needle.as_bytes()).is_some()
}

fn utf16(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

/// A file name ending in a runnable extension, as ASCII `(x.exe)` (PDF strings) or UTF-16 (OneNote properties).
fn names_program(data: &[u8], wide: bool) -> bool {
    RUN_EXT.iter().any(|e| {
        let n = if wide { utf16(e) } else { e.as_bytes().to_vec() };
        let step = if wide { 2 } else { 1 };
        let mut from = 0;
        while let Some(i) = find(&data[from..], &n) {
            let end = from + i + n.len();
            // the extension must end the name: ".js" but not ".json"
            if !data.get(end).is_some_and(|c| c.is_ascii_alphanumeric()) {
                return true;
            }
            from += i + step;
        }
        false
    })
}

// --- PDF -----------------------------------------------------------------------------

const PDF_KEYS: [&[u8]; 6] = [b"OpenAction", b"AA", b"JavaScript", b"JS", b"Launch", b"EmbeddedFile"];

/// Which of PDF_KEYS appear as names outside streams (with `#xx` escapes decoded, so /J#61vaScript counts),
/// and whether an uncompressed stream starts with an MZ header.
fn pdf_scan(data: &[u8]) -> ([bool; 6], bool) {
    let (mut seen, mut mz) = ([false; 6], false);
    let mut name = Vec::with_capacity(32);
    let hex = |c: Option<&u8>| c.and_then(|&c| (c as char).to_digit(16));
    let mut i = 0;
    while i < data.len() {
        // stream bodies are binary: skipping them avoids chance matches like "/JS " inside compressed data
        if data[i] == b's' && data[i..].starts_with(b"stream") && (i == 0 || !data[i - 1].is_ascii_alphabetic()) && matches!(data.get(i + 6), Some(b'\r' | b'\n')) {
            let body = i + 6 + if data[i + 6..].starts_with(b"\r\n") { 2 } else { 1 };
            mz |= data[body.min(data.len())..].starts_with(b"MZ");
            i = data[body.min(data.len())..].windows(9).position(|w| w == b"endstream").map_or(data.len(), |p| body + p + 9);
            continue;
        }
        if data[i] != b'/' {
            i += 1;
            continue;
        }
        i += 1;
        name.clear();
        while i < data.len() && !b" \t\r\n\x0c\0/()<>[]{}%".contains(&data[i]) && name.len() < 32 {
            if let (b'#', Some(a), Some(b)) = (data[i], hex(data.get(i + 1)), hex(data.get(i + 2))) {
                name.push((a * 16 + b) as u8);
                i += 3;
            } else {
                name.push(data[i]);
                i += 1;
            }
        }
        if let Some(k) = PDF_KEYS.iter().position(|k| *k == name.as_slice()) {
            seen[k] = true;
        }
    }
    (seen, mz)
}

fn pdf(data: &[u8]) -> Vec<String> {
    let ([open, aa, js1, js2, launch, embedded], mz) = pdf_scan(data);
    let mut out = vec![];
    if (open || aa) && (js1 || js2) {
        out.push("Document: PDF runs JavaScript on open".into());
    }
    if launch {
        out.push("Document: PDF launches a program".into());
    }
    if embedded && (mz || names_program(data, false)) {
        out.push("Suspicious document: PDF carries a program".into());
    }
    out
}

// --- Office macros -------------------------------------------------------------------

/// MS-OVBA decompression of one compressed container (VBA module source). Stops at the first bad chunk, so a
/// container cut off by the OLE sector layout still yields its first part.
fn ovba(data: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    if data.first() != Some(&1) {
        return out;
    }
    let mut p = 1;
    while p + 2 <= data.len() && out.len() < 1 << 20 {
        let h = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
        if (h >> 12) & 7 != 3 {
            break;
        }
        let end = (p + (h & 0xfff) + 3).min(data.len());
        p += 2;
        let start = out.len();
        if h & 0x8000 == 0 {
            out.extend_from_slice(&data[p..(p + 4096).min(data.len())]);
            p += 4096;
            continue;
        }
        while p < end {
            let flags = data[p];
            p += 1;
            for bit in 0..8 {
                if p >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(data[p]);
                    p += 1;
                    continue;
                }
                let Some(t) = data.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize) else { return out };
                p += 2;
                let d = out.len() - start;
                let mut bits = 4;
                while (1 << bits) < d && bits < 12 {
                    bits += 1;
                }
                let (len, off) = ((t & (0xffff >> bits)) + 3, (t >> (16 - bits)) + 1);
                if off > d {
                    return out; // corrupt
                }
                for _ in 0..len {
                    out.push(out[out.len() - off]);
                }
            }
        }
        p = end;
    }
    out
}

fn has_vba(data: &[u8]) -> bool {
    find(data, &utf16("_VBA_PROJECT")).is_some() || has(data, "_VBA_PROJECT") || find(data, b"\x00Attribut").is_some()
}

/// An OLE2 file (legacy .doc/.xls/.ppt or an OOXML vbaProject.bin) with an auto-run macro that runs commands
/// or downloads. Module source is compressed; each container starts `01 hh hh 00 "Attribut"`.
pub fn vba_autorun(data: &[u8]) -> bool {
    let mut text: Vec<u8> = data.iter().filter(|&&b| b != 0).copied().collect();
    let mut from = 0;
    while let Some(i) = data[from..].windows(9).position(|w| w == b"\x00Attribut") {
        let at = from + i;
        if at >= 3 && data[at - 3] == 1 {
            text.extend(ovba(&data[at - 3..]));
        }
        from = at + 1;
    }
    AUTORUN.iter().any(|a| has(&text, a)) && DANGER.iter().any(|d| has(&text, d))
}

// --- entry ----------------------------------------------------------------------------

/// Findings for a document's bytes; picks the format by its magic, so a renamed file is still checked.
pub fn check(data: &[u8]) -> Vec<String> {
    if data[..data.len().min(1024)].windows(5).any(|w| w == b"%PDF-") {
        pdf(data)
    } else if data.starts_with(OLE) {
        if !has_vba(data) {
            vec![]
        } else if vba_autorun(data) {
            vec![AUTORUN_MACRO.into()]
        } else {
            vec![MACROS.into()]
        }
    } else if data.starts_with(b"{\\rt") {
        // Word accepts any "{\rt..." header, so exploits often drop the "f"
        let obj = has(data, "\\objdata");
        let eq = ["equation.3", "equation native", "4571756174696f6e2e33", "4571756174696f6e204e6174697665"];
        if obj && eq.iter().any(|e| has(data, e)) {
            vec!["Document: RTF Equation Editor exploit (CVE-2017-11882 family)".into()]
        } else if obj && has(data, "\\objupdate") {
            vec!["Suspicious document: RTF object updates itself on open".into()]
        } else {
            vec![]
        }
    } else if data.starts_with(ONENOTE) {
        let mut mz = false;
        let mut from = 0;
        while let Some(i) = data[from..].windows(16).position(|w| w == ONE_FILE) {
            from += i + 16;
            mz |= data.get(from + 20..).is_some_and(|d| d.starts_with(b"MZ"));
        }
        if from > 0 && (mz || names_program(data, true)) {
            vec!["Document: OneNote with embedded program".into()]
        } else {
            vec![]
        }
    } else {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MS-OVBA container holding `text` as literals only (enough for tests; real files use copy tokens too).
    fn ovba_literal(text: &[u8]) -> Vec<u8> {
        let mut body = vec![];
        for c in text.chunks(8) {
            body.push(0);
            body.extend_from_slice(c);
        }
        let h = (body.len() + 2 - 3) as u16 | 0b011 << 12 | 0x8000;
        let mut out = vec![1];
        out.extend(h.to_le_bytes());
        out.extend(body);
        out
    }

    fn ole(body: &[u8]) -> Vec<u8> {
        let mut v = OLE.to_vec();
        v.extend(vec![0; 500]);
        v.extend(utf16("_VBA_PROJECT"));
        v.extend(body);
        v
    }

    #[test]
    fn pdf_rules() {
        assert_eq!(check(b"%PDF-1.7\n1 0 obj<</OpenAction 2 0 R>>\n2 0 obj<</S/JavaScript/JS(app.alert(1))>>"),
                   ["Document: PDF runs JavaScript on open"]);
        // hex-escaped names
        assert_eq!(check(b"%PDF-1.4\n<</AA<</O<</S/J#61vaScript/J#53 (x)>>>>>>"), ["Document: PDF runs JavaScript on open"]);
        assert_eq!(check(b"%PDF-1.4\n<</OpenAction<</S/Launch/F(cmd.exe)>>>>"), ["Document: PDF launches a program"]);
        assert_eq!(check(b"%PDF-1.4\n<</Type/EmbeddedFile/Length 4>>stream\nMZ\x90\0endstream"),
                   ["Suspicious document: PDF carries a program"]);
        assert_eq!(check(b"%PDF-1.4\n<</Type/Filespec/F(invoice.js)/EF<</F 3 0 R>>>>3 0 obj<</Type/EmbeddedFile>>"),
                   ["Suspicious document: PDF carries a program"]);
        // a normal PDF: OpenAction for the first view, JavaScript-looking bytes only inside a stream, a .json attachment
        assert!(check(b"%PDF-1.4\n<</OpenAction[3 0 R/Fit]>>stream\n/JS /JavaScript endstream<</Type/EmbeddedFile/F(data.json)>>").is_empty());
    }

    #[test]
    fn ovba_copy_tokens() {
        // literals "abc", then a copy token: offset 3, length 6
        assert_eq!(ovba(&[1, 0x05, 0xb0, 0x08, b'a', b'b', b'c', 0x03, 0x20]), b"abcabcabc");
        assert_eq!(ovba(&ovba_literal(b"Attribute VB_Name")), b"Attribute VB_Name");
    }

    #[test]
    fn office_macros() {
        assert!(check(&OLE.repeat(10)).is_empty());
        assert_eq!(check(&ole(&ovba_literal(b"Attribute VB_Name = \"M\"\r\nSub Hello()\r\nEnd Sub"))), [MACROS]);
        let src = b"Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\nShell \"calc\"\r\nEnd Sub";
        assert_eq!(check(&ole(&ovba_literal(src))), [AUTORUN_MACRO]);
        // auto-run without a dangerous call stays "macros"
        assert_eq!(check(&ole(&ovba_literal(b"Attribute VB_Name = \"A\"\r\nSub Document_Open()\r\nMsgBox 1\r\nEnd Sub"))), [MACROS]);
    }

    #[test]
    fn rtf_rules() {
        assert_eq!(check(b"{\\rtf1{\\object\\objemb{\\*\\objclass Equation.3}{\\*\\objdata 0105}}}"),
                   ["Document: RTF Equation Editor exploit (CVE-2017-11882 family)"]);
        assert_eq!(check(b"{\\rtx{\\object\\objemb{\\*\\objdata 01050000020000000b0000004571756174696f6e2e3300}}}"),
                   ["Document: RTF Equation Editor exploit (CVE-2017-11882 family)"]);
        assert_eq!(check(b"{\\rtf1{\\object\\objautlink\\objupdate{\\*\\objdata 0105}}}"),
                   ["Suspicious document: RTF object updates itself on open"]);
        assert!(check(b"{\\rtf1\\ansi Hello {\\b world}}").is_empty());
    }

    #[test]
    fn onenote_rules() {
        let one = |payload: &[u8], name: &str| {
            let mut v = ONENOTE.to_vec();
            v.extend(vec![0; 100]);
            v.extend(utf16(name));
            v.extend(ONE_FILE);
            v.extend(vec![0; 20]);
            v.extend(payload);
            v
        };
        assert_eq!(check(&one(b"MZ\x90\0", "photo.png")), ["Document: OneNote with embedded program"]);
        assert_eq!(check(&one(b"<html>", "Open.hta")), ["Document: OneNote with embedded program"]);
        assert!(check(&one(b"\x89PNG", "photo.png")).is_empty());
        assert!(check(&one(b"{}", "data.json")).is_empty());
    }
}
