//! UPX-packed Windows programs: the code is compressed, so signatures can't see it. This undoes UPX's NRV2B/2D/2E
//! compression (UCL, what UPX uses unless --lzma) so the real code gets scanned too.
//! shortcut: no LZMA (`upx --lzma`), and UPX's call/jump filter isn't undone (strings and data match, some code
//! patterns don't); add both if packed samples slip through.

const MAX_OUT: usize = 64 << 20;

struct Bits<'a> { src: &'a [u8], i: usize, bb: u32, bc: u32 }

impl Bits<'_> {
    // little-endian 32-bit bit buffer, as UPX's *_le32 variants read it
    fn bit(&mut self) -> Option<u32> {
        if self.bc == 0 {
            self.bb = u32::from_le_bytes(self.src.get(self.i..self.i + 4)?.try_into().ok()?);
            self.i += 4;
            self.bc = 32;
        }
        self.bc -= 1;
        Some((self.bb >> self.bc) & 1)
    }
    fn byte(&mut self) -> Option<u32> {
        let b = *self.src.get(self.i)?;
        self.i += 1;
        Some(b as u32)
    }
}

/// NRV2B (method 2), NRV2D (5) or NRV2E (8), little-endian 32-bit variants. None on corrupt input.
pub fn nrv(method: u8, src: &[u8], out_len: usize) -> Option<Vec<u8>> {
    if out_len > MAX_OUT || ![2, 5, 8].contains(&method) { return None }
    let (mut b, mut out, mut last_off) = (Bits { src, i: 0, bb: 0, bc: 0 }, Vec::with_capacity(out_len), 1u32);
    loop {
        while b.bit()? == 1 {
            out.push(b.byte()? as u8);
            if out.len() > out_len { return None }
        }
        let mut off: u32 = 1;
        if method == 2 {
            loop { off = off.checked_mul(2)? + b.bit()?; if b.bit()? == 1 { break } }
        } else {
            loop { off = off.checked_mul(2)? + b.bit()?; if b.bit()? == 1 { break } off = (off - 1).checked_mul(2)? + b.bit()?; }
        }
        let mut len: u32;
        if off == 2 {
            off = last_off;
            len = if method == 2 { 0 } else { b.bit()? };
        } else {
            off = (off - 3).checked_mul(256)? + b.byte()?;
            if off == u32::MAX { break } // end marker
            if method == 2 {
                len = 0;
                off += 1;
            } else {
                len = (off ^ u32::MAX) & 1;
                off = (off >> 1) + 1;
            }
            last_off = off;
        }
        if method == 2 {
            len = b.bit()? * 2 + b.bit()?;
            if len == 0 { len = gamma(&mut b, 1)? + 2 }
            len += (off > 0xd00) as u32;
        } else if method == 5 {
            len = len * 2 + b.bit()?;
            if len == 0 { len = gamma(&mut b, 1)? + 2 }
            len += (off > 0x500) as u32;
        } else {
            len = if len == 1 { 1 + b.bit()? } else if b.bit()? == 1 { 3 + b.bit()? } else { gamma(&mut b, 1)? + 3 };
            len += (off > 0x500) as u32;
        }
        let from = out.len().checked_sub(off as usize)?;
        if out.len() + len as usize + 1 > out_len { return None }
        for k in 0..=len as usize {
            out.push(out[from + k]); // may overlap what it writes: byte by byte on purpose
        }
    }
    Some(out)
}

// m_len = m_len*2 + bit, until a stop bit
fn gamma(b: &mut Bits, start: u32) -> Option<u32> {
    let mut v = start;
    loop {
        v = v.checked_mul(2)? + b.bit()?;
        if b.bit()? == 1 { return Some(v) }
    }
}

/// The unpacked content of a UPX-packed PE, from its (section name, raw bytes); None if it isn't one.
pub fn upx(data: &[u8], sections: &[(&str, &[u8])]) -> Option<Vec<u8>> {
    let upx1 = sections.iter().find(|s| s.0.eq_ignore_ascii_case("UPX1"))?.1;
    sections.iter().find(|s| s.0.eq_ignore_ascii_case("UPX0"))?;
    // the PackHeader ("UPX!") sits right after the section table
    let head = &data[..data.len().min(0x1000)];
    let at = head.windows(4).position(|w| w == b"UPX!")?;
    let h = head.get(at..at + 24)?;
    let method = h[6];
    let u_len = u32::from_le_bytes(h[16..20].try_into().ok()?) as usize;
    let c_len = u32::from_le_bytes(h[20..24].try_into().ok()?) as usize;
    nrv(method, &upx1[..c_len.min(upx1.len())], u_len)
}

/// NRV2B encoder for tests: literals, back-references, end marker (what UPX's compressor emits, minus search).
#[cfg(test)]
pub struct W { out: Vec<u8>, word_at: usize, nbits: u32, word: u32 }
#[cfg(test)]
impl W {
    fn new() -> Self { W { out: vec![], word_at: 0, nbits: 32, word: 0 } }
    fn bit(&mut self, v: u32) {
        if self.nbits == 32 { self.flush(); self.word_at = self.out.len(); self.out.extend([0; 4]); self.nbits = 0; self.word = 0 }
        self.word = self.word << 1 | v;
        self.nbits += 1;
    }
    fn flush(&mut self) {
        if self.out.len() >= 4 && self.nbits > 0 {
            let w = self.word << (32 - self.nbits);
            self.out[self.word_at..self.word_at + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    fn byte(&mut self, b: u8) { self.out.push(b) }
    // value >= 2 as UCL's code_prefix_ss11: bits after the leading 1, each followed by "more?" (0) or stop (1)
    fn gamma(&mut self, v: u32) {
        let n = 32 - v.leading_zeros();
        for i in (0..n - 1).rev() { self.bit(v >> i & 1); self.bit((i == 0) as u32) }
    }
    fn done(mut self) -> Vec<u8> { self.flush(); self.out }
}

/// Test helper: NRV2B-packs `data` as literals, then appends `copies` (offset back, bytes to copy >= 2).
#[cfg(test)]
pub fn nrv2b_pack(data: &[u8], copies: &[(u32, u32)]) -> Vec<u8> {
    let mut w = W::new();
    for &c in data { w.bit(1); w.byte(c) }
    for &(off, n) in copies {
        let code = off - 1; // what the decoder adds 1 back to
        w.bit(0);
        w.gamma((code >> 8) + 3);
        w.byte(code as u8);
        let len = n - 1 - (off > 0xd00) as u32; // decoder copies len + 1 (+1 for far offsets)
        if len <= 3 { w.bit(len >> 1); w.bit(len & 1) } else { w.bit(0); w.bit(0); w.gamma(len - 2) }
    }
    w.bit(0);
    w.gamma(0x100_0002);
    w.byte(0xff);
    w.done()
}

/// Test helper: NRV2D (method 5) or NRV2E (8) packing of `data` as literals, then 2- or 3-byte `copies` (offset back, bytes).
#[cfg(test)]
pub fn nrv2de_pack(method: u8, data: &[u8], copies: &[(u32, u32)]) -> Vec<u8> {
    // the offset code these use: v = 1; per round v = v*2 + bit, then a stop bit; no stop: v = (v-1)*2 + bit.
    // Worked out backwards from the target value, so the encoder mirrors the decoder exactly.
    fn ss12(w: &mut W, v: u32) {
        let (mut rounds, mut v) = (vec![(v & 1, 1, None)], v >> 1);
        while v > 1 {
            let b2 = v & 1;
            let t = (v >> 1) + 1;
            rounds.push((t & 1, 0, Some(b2)));
            v = t >> 1;
        }
        assert_eq!(v, 1);
        for (b, stop, extra) in rounds.into_iter().rev() {
            w.bit(b);
            w.bit(stop);
            if let Some(e) = extra { w.bit(e) }
        }
    }
    let mut w = W::new();
    for &c in data { w.bit(1); w.byte(c) }
    for &(off, n) in copies {
        assert!((2..=3).contains(&n) && off <= 0x500);
        let len = n - 1; // decoder copies len + 1
        let flag = if method == 8 { 1 } else { len >> 1 }; // NRV2E: flag 1 then one bit picks 1 or 2; NRV2D: len = flag*2 + bit
        let x = ((off - 1) << 1) | (1 - flag); // decoder: flag = !(x & 1), off = (x >> 1) + 1
        w.bit(0);
        ss12(&mut w, (x >> 8) + 3);
        w.byte(x as u8);
        w.bit(if method == 8 { len - 1 } else { len & 1 });
    }
    w.bit(0);
    ss12(&mut w, 0x100_0002);
    w.byte(0xff);
    w.done()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nrv2b_literals_match_and_end() {
        let mut w = W::new();
        for &c in b"abcd" { w.bit(1); w.byte(c) }
        // match: offset 4, copies 3+ bytes ("abcd" again): m_off code (4-1)/256+3 = 3, low byte 3, len bits 0,1 -> len 1 => 2 bytes copied
        w.bit(0);
        w.gamma(3);
        w.byte(3);
        w.bit(0);
        w.bit(1);
        // end marker: m_off code 0x1000002 and byte 0xff
        w.bit(0);
        w.gamma(0x100_0002);
        w.byte(0xff);
        let packed = w.done();
        assert_eq!(nrv(2, &packed, 64).unwrap(), b"abcdab");
        assert!(nrv(2, &packed[..packed.len() - 1], 64).is_none()); // cut short: no panic, no result
        assert!(nrv(2, &packed, 5).is_none()); // larger than announced
        assert!(nrv(9, &packed, 64).is_none());
    }

    #[test]
    fn nrv2d_and_nrv2e() {
        for m in [5, 8] {
            let packed = nrv2de_pack(m, b"hello, ", &[(7, 3), (3, 2), (1, 2)]);
            assert_eq!(nrv(m, &packed, 64).unwrap(), b"hello, helheee", "method {m}");
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut x: u32 = 1;
        for len in 0..400 {
            let junk: Vec<u8> = (0..len).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            for m in [2, 5, 8] { let _ = nrv(m, &junk, 4096); }
        }
    }
}
