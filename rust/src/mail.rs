//! Mail files (.eml, .mbox, an Outlook .msg saved as text): MIME parts are decoded (base64, quoted-printable,
//! nested multipart, attached messages) so attachments get scanned like archive members and text parts reach the
//! normalizer. A real Outlook .msg (OLE, binary) isn't parsed.

pub const MAIL_EXT: &[&str] = &[".eml", ".msg", ".mbox"];
const MAX_PARTS: usize = 256; // per file, mbox included
const MAX_NEST: u32 = 8; // multipart / attached-message depth

pub struct Part {
    pub name: Option<String>, // attachment file name, if the mail gives one
    pub ctype: String,        // lowercase, e.g. "text/html"
    pub body: Vec<u8>,        // decoded
}

/// A text mail: by extension or by its first header; never an OLE (binary Outlook) file.
pub fn is_mail(data: &[u8], ext: &str) -> bool {
    if data.starts_with(b"\xd0\xcf\x11\xe0") { return false }
    let head = data[..data.len().min(64)].to_ascii_lowercase();
    MAIL_EXT.contains(&ext) || [&b"received:"[..], b"return-path:", b"mime-version:", b"from:", b"from "].iter().any(|h| head.starts_with(h))
}

/// Every leaf part of every message in the file, decoded.
pub fn parts(data: &[u8]) -> Vec<Part> {
    let mut out = vec![];
    for msg in split_mbox(data) {
        message(msg, 0, &mut out);
    }
    out
}

// an mbox is messages, each starting with a "From " line
fn split_mbox(data: &[u8]) -> Vec<&[u8]> {
    if !data.starts_with(b"From ") { return vec![data] }
    let mut starts: Vec<usize> = vec![0];
    starts.extend(data.windows(6).enumerate().filter(|(_, w)| w == b"\nFrom ").map(|(i, _)| i + 1));
    starts.iter().enumerate().map(|(k, &s)| {
        let end = starts.get(k + 1).copied().unwrap_or(data.len());
        let msg = &data[s..end];
        &msg[msg.iter().position(|&b| b == b'\n').map_or(msg.len(), |i| i + 1)..] // drop the "From " line
    }).collect()
}

fn message(data: &[u8], depth: u32, out: &mut Vec<Part>) {
    let (head, body) = split_head(data);
    entity(&headers(head), body, depth, out);
}

fn entity(h: &[(String, String)], body: &[u8], depth: u32, out: &mut Vec<Part>) {
    if out.len() >= MAX_PARTS || depth > MAX_NEST { return }
    let get = |n: &str| h.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let full = get("content-type").unwrap_or("text/plain");
    let ctype = full.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if ctype.starts_with("multipart/") && let Some(b) = param(full, "boundary") {
        for p in split_multipart(body, b.as_bytes()) {
            let (hh, bb) = split_head(p);
            entity(&headers(hh), bb, depth + 1, out);
        }
        return;
    }
    let body = match get("content-transfer-encoding").map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        Some("base64") => base64(body),
        Some("quoted-printable") => qp(body),
        _ => body.to_vec(),
    };
    if ctype == "message/rfc822" {
        return message(&body, depth + 1, out);
    }
    let name = get("content-disposition").and_then(|d| param(d, "filename")).or_else(|| param(full, "name")).map(|n| words(&n));
    out.push(Part { name, ctype, body });
}

// headers end at the first empty line
fn split_head(data: &[u8]) -> (&[u8], &[u8]) {
    let crlf = data.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, i + 4));
    let lf = data.windows(2).position(|w| w == b"\n\n").map(|i| (i, i + 2));
    match crlf.into_iter().chain(lf).min() {
        Some((a, b)) => (&data[..a], &data[b..]),
        None => (data, &[]),
    }
}

/// (lowercase name, value) of each header, folded lines joined.
fn headers(head: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    for line in String::from_utf8_lossy(head).lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() { last.1.push_str(line) }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

/// A header parameter (`name="x.exe"`, `filename*=utf-8''x%20y.exe`); continued RFC 2231 values: first piece only.
fn param(v: &str, key: &str) -> Option<String> {
    let lower = v.to_ascii_lowercase();
    for (i, _) in lower.match_indices(key) {
        if !lower[..i].trim_end().ends_with(';') { continue } // "name" inside "filename"
        let rest = &v[i + key.len()..];
        let (ext, rest) = match rest.strip_prefix('*') {
            Some(r) => (true, r.trim_start_matches(|c: char| c.is_ascii_digit() || c == '*')),
            None => (false, rest),
        };
        let Some(rest) = rest.trim_start().strip_prefix('=') else { continue };
        let rest = rest.trim_start();
        let val = match rest.strip_prefix('"') {
            Some(q) => q.split('"').next().unwrap_or(""),
            None => rest.split([';', ' ', '\t']).next().unwrap_or(""),
        };
        if !ext { return Some(val.to_string()) }
        let enc = val.rsplit('\'').next().unwrap_or(val).as_bytes();
        let mut out = vec![];
        let mut k = 0;
        while k < enc.len() {
            match (enc[k], enc.get(k + 1..k + 3).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())) {
                (b'%', Some(b)) => { out.push(b); k += 3 }
                (c, _) => { out.push(c); k += 1 }
            }
        }
        return Some(String::from_utf8_lossy(&out).into());
    }
    None
}

/// RFC 2047 encoded words (`=?utf-8?B?...?=`, `=?...?Q?...?=`) decoded; the rest kept.
fn words(s: &str) -> String {
    let (mut out, mut rest, mut after_word) = (String::new(), s, false);
    while let Some(a) = rest.find("=?") {
        let mut it = rest[a + 2..].splitn(3, '?');
        let (Some(_), Some(enc), Some(tail)) = (it.next(), it.next(), it.next()) else { break };
        let Some(end) = tail.find("?=") else { break };
        let gap = &rest[..a];
        if !(after_word && gap.trim().is_empty()) { out.push_str(gap) } // space between two encoded words is dropped
        let text = &tail[..end];
        let bytes = if enc.eq_ignore_ascii_case("b") { base64(text.as_bytes()) } else { qp(text.replace('_', " ").as_bytes()) };
        out.push_str(&String::from_utf8_lossy(&bytes));
        after_word = true;
        rest = &tail[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Bodies between `--boundary` lines, up to `--boundary--` (or the end, if it's cut off).
fn split_multipart<'a>(body: &'a [u8], boundary: &[u8]) -> Vec<&'a [u8]> {
    let delim = [b"--", boundary].concat();
    let mut marks = vec![]; // (start of the delimiter line, start of the part after it, closing?)
    let mut i = 0;
    while let Some(p) = body[i..].windows(delim.len()).position(|w| w == delim.as_slice()).map(|p| p + i) {
        i = p + delim.len();
        if p > 0 && body[p - 1] != b'\n' { continue }
        let closing = body[i..].starts_with(b"--");
        let next = body[i..].iter().position(|&b| b == b'\n').map_or(body.len(), |n| i + n + 1);
        marks.push((p, next, closing));
        if closing || marks.len() > MAX_PARTS { break }
    }
    let mut out = vec![];
    for (k, &(_, start, closing)) in marks.iter().enumerate() {
        if closing { break }
        let end = marks.get(k + 1).map_or(body.len(), |m| m.0);
        let part = &body[start..end.max(start)];
        out.push(part.strip_suffix(b"\r\n").or_else(|| part.strip_suffix(b"\n")).unwrap_or(part));
    }
    out
}

/// Lenient base64: characters outside the alphabet (line breaks) are skipped; stops at padding.
pub fn base64(s: &[u8]) -> Vec<u8> {
    let (mut out, mut acc, mut n) = (Vec::with_capacity(s.len() / 4 * 3), 0u32, 0);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = acc << 6 | v as u32;
        n += 1;
        if n == 4 {
            out.extend_from_slice(&acc.to_be_bytes()[1..]);
            (acc, n) = (0, 0);
        }
    }
    if n >= 2 { out.push((acc >> (6 * n - 8)) as u8) }
    if n == 3 { out.push((acc >> 2) as u8) }
    out
}

/// Quoted-printable: `=XX` is a byte, `=` at a line end joins lines.
pub fn qp(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let hex = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match (s[i], hex) {
            (b'=', Some(b)) => { out.push(b); i += 3 }
            (b'=', None) if s[i + 1..].starts_with(b"\r\n") => i += 3,
            (b'=', None) if s[i + 1..].starts_with(b"\n") => i += 2,
            (c, _) => { out.push(c); i += 1 }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIL: &[u8] = b"From: a@example.com\r\nSubject: =?utf-8?B?SW52b2ljZQ==?=\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed;\r\n boundary=\"XX\"\r\n\r\npreamble\r\n--XX\r\n\
Content-Type: multipart/alternative; boundary=YY\r\n\r\n--YY\r\nContent-Type: text/plain\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\nHi =3D there, soft=\r\nbreak\r\n--YY\r\n\
Content-Type: text/html\r\n\r\n<p>Hi</p>\r\n--YY--\r\n--XX\r\nContent-Type: application/octet-stream; name=\"ignored.bin\"\r\n\
Content-Disposition: attachment; filename*=utf-8''invoice%20x.exe\r\nContent-Transfer-Encoding: base64\r\n\r\n\
TVqQAAMAAAAE\r\nAAAA//8AAA==\r\n--XX\r\nContent-Type: message/rfc822\r\n\r\nSubject: fwd\r\n\
Content-Type: text/plain; name=\"=?utf-8?Q?r=C3=A9sum=C3=A9?= .txt\"\r\n\r\ninner\r\n--XX--\r\nepilogue";

    #[test]
    fn decodes_nested_parts() {
        let p = parts(MAIL);
        let got: Vec<(Option<&str>, &str, &[u8])> = p.iter().map(|p| (p.name.as_deref(), p.ctype.as_str(), p.body.as_slice())).collect();
        assert_eq!(got, [
            (None, "text/plain", &b"Hi = there, softbreak"[..]),
            (None, "text/html", b"<p>Hi</p>"),
            (Some("invoice x.exe"), "application/octet-stream", b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0"),
            (Some("r\u{e9}sum\u{e9} .txt"), "text/plain", b"inner"),
        ]);
        assert!(is_mail(MAIL, ".txt") && is_mail(b"x", ".eml") && !is_mail(b"\xd0\xcf\x11\xe0", ".msg") && !is_mail(b"hello", ".txt"));
    }

    #[test]
    fn mbox_holds_many_messages_and_parts_are_capped() {
        let one = "From: a\nContent-Type: text/plain; name=a.txt\n\nbody\n";
        let mbox = format!("From x Mon\n{one}\nFrom y Tue\n{one}");
        assert_eq!(parts(mbox.as_bytes()).len(), 2);
        let mut many = String::from("Content-Type: multipart/mixed; boundary=b\n\n");
        for _ in 0..1000 { many += "--b\nContent-Type: text/plain\n\nx\n" }
        assert!(parts(many.as_bytes()).len() <= MAX_PARTS);
        let deep = "Content-Type: message/rfc822\n\n".repeat(50) + "deep";
        assert!(parts(deep.as_bytes()).is_empty()); // past MAX_NEST: dropped, no stack overflow
    }

    #[test]
    fn garbage_never_panics() {
        let mut x: u32 = 3;
        let alphabet = b"-\r\n:;=\"?*%'aB0 \tboundary=Content-Type: multipart/base64quoted-printable";
        for len in 0..800 {
            let mut junk = b"Content-Type: multipart/mixed; boundary=a\r\nContent-Transfer-Encoding: base64\r\n\r\n--a\r\n".to_vec();
            junk.extend((0..len).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; alphabet[x as usize % alphabet.len()] }));
            let _ = parts(&junk);
            let _ = words(&String::from_utf8_lossy(&junk));
            let _ = qp(&junk);
        }
    }
}
