//! UPX-packed Windows programs: the code is compressed, so signatures can't see it. This undoes UPX's NRV2B/2D/2E
//! (UCL) and LZMA (`upx --lzma`) compression and its call/jump filter, so the real code gets scanned too.
//! shortcut: LZMA's header layout and filters 0x46/0x49 follow UPX's source but weren't checked against a real UPX
//! binary (none on the dev PC); compare with `upx -d` output once one is at hand.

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

/// The unpacked content of a UPX-packed PE, from its (section name, raw bytes, RVA); None if it isn't one.
pub fn upx(data: &[u8], sections: &[(&str, &[u8], u32)]) -> Option<Vec<u8>> {
    let upx1 = sections.iter().find(|s| s.0.eq_ignore_ascii_case("UPX1"))?.1;
    let rvamin = sections.iter().find(|s| s.0.eq_ignore_ascii_case("UPX0"))?.2;
    // the PackHeader ("UPX!") sits right after the section table
    let head = &data[..data.len().min(0x1000)];
    let at = head.windows(4).position(|w| w == b"UPX!")?;
    let h = head.get(at..at + 24)?;
    let method = h[6];
    let u_len = u32::from_le_bytes(h[16..20].try_into().ok()?) as usize;
    let c_len = u32::from_le_bytes(h[20..24].try_into().ok()?) as usize;
    let src = &upx1[..c_len.min(upx1.len())];
    let mut out = if method == 14 { lzma(src, u_len)? } else { nrv(method, src, u_len)? };
    if let (Some(&id), Some(&cto)) = (head.get(at + 28), head.get(at + 29)) {
        unfilter_pe(&mut out, id, cto, rvamin);
    }
    Some(out)
}

/// UPX's LZMA (method 14): a 2-byte header (lc + lp << 3 | pb; lp << 4 | lc), then a raw LZMA stream. The window
/// is the whole output. None on corrupt input.
pub fn lzma(src: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let (&h0, &h1) = (src.first()?, src.get(1)?);
    let (pb, lp, lc) = ((h0 & 7) as u32, (h1 >> 4) as u32, (h1 & 15) as u32);
    if out_len > MAX_OUT || pb > 4 || lp > 4 || lc > 8 || (h0 >> 3) as u32 != lc + lp || *src.get(2)? != 0 { return None }
    let mut rc = Rc { src, i: 7, range: u32::MAX, code: u32::from_be_bytes(src.get(3..7)?.try_into().ok()?) };
    let mut lit = vec![1024u16; 0x300 << (lc + lp)];
    let (mut is_match, mut is_rep0_long) = ([1024u16; 192], [1024u16; 192]);
    let (mut is_rep, mut g0, mut g1, mut g2) = ([1024u16; 12], [1024u16; 12], [1024u16; 12], [1024u16; 12]);
    let (mut slot, mut spec, mut align) = ([[1024u16; 64]; 4], [1024u16; 115], [1024u16; 16]);
    let (mut len_d, mut rep_len_d) = (Len::new(), Len::new());
    let (mut state, mut rep) = (0usize, [0u32; 4]);
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    while out.len() < out_len {
        let pos = out.len() & ((1 << pb) - 1);
        if rc.bit(&mut is_match[(state << 4) + pos])? == 0 {
            let prev = out.last().copied().unwrap_or(0) as usize;
            let base = 0x300 * (((out.len() & ((1 << lp) - 1)) << lc) + (prev >> (8 - lc)));
            let p = &mut lit[base..base + 0x300];
            let mut sym = 1usize;
            if state >= 7 {
                let mut m = out[out.len() - rep[0] as usize - 1] as usize; // rep[0] < out.len(): checked when set
                while sym < 0x100 {
                    let mb = (m >> 7) & 1;
                    m <<= 1;
                    let bit = rc.bit(&mut p[((1 + mb) << 8) + sym])? as usize;
                    sym = sym << 1 | bit;
                    if mb != bit { break }
                }
            }
            while sym < 0x100 { sym = sym << 1 | rc.bit(&mut p[sym])? as usize }
            out.push(sym as u8);
            state = if state < 4 { 0 } else if state < 10 { state - 3 } else { state - 6 };
            continue;
        }
        let len;
        if rc.bit(&mut is_rep[state])? == 1 {
            if out.is_empty() { return None }
            if rc.bit(&mut g0[state])? == 0 {
                if rc.bit(&mut is_rep0_long[(state << 4) + pos])? == 0 {
                    state = if state < 7 { 9 } else { 11 };
                    out.push(out[out.len() - rep[0] as usize - 1]);
                    continue;
                }
            } else {
                let d = if rc.bit(&mut g1[state])? == 0 { rep[1] } else {
                    let d = if rc.bit(&mut g2[state])? == 0 { rep[2] } else { let d = rep[3]; rep[3] = rep[2]; d };
                    rep[2] = rep[1];
                    d
                };
                rep[1] = rep[0];
                rep[0] = d;
            }
            len = rep_len_d.decode(&mut rc, pos)?;
            state = if state < 7 { 8 } else { 11 };
        } else {
            rep = [0, rep[0], rep[1], rep[2]];
            len = len_d.decode(&mut rc, pos)?;
            state = if state < 7 { 7 } else { 10 };
            let s = rc.tree(&mut slot[len.min(3) as usize], 6)?;
            rep[0] = if s < 4 { s } else {
                let n = (s >> 1) - 1;
                let d = (2 | (s & 1)) << n;
                if s < 14 { d + rc.rev(&mut spec[(d - s) as usize..], n)? } else { d + (rc.direct(n - 4)? << 4) + rc.rev(&mut align, 4)? }
            };
            if rep[0] == u32::MAX { break } // end marker
        }
        // a distance pointing before the start would also make the rep checks above unsafe: reject it here
        let from = out.len().checked_sub(rep[0] as usize + 1)?;
        if out.len() + len as usize + 2 > out_len { return None }
        for k in 0..len as usize + 2 {
            out.push(out[from + k]); // may overlap what it writes: byte by byte on purpose
        }
    }
    (out.len() == out_len).then_some(out)
}

/// LZMA's range decoder (11-bit probabilities, as in LzmaSpec.cpp).
struct Rc<'a> { src: &'a [u8], i: usize, range: u32, code: u32 }

impl Rc<'_> {
    fn norm(&mut self) -> Option<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | *self.src.get(self.i)? as u32;
            self.i += 1;
        }
        Some(())
    }
    fn bit(&mut self, p: &mut u16) -> Option<u32> {
        let bound = (self.range >> 11) * *p as u32;
        let bit = if self.code < bound {
            *p += (2048 - *p) >> 5;
            self.range = bound;
            0
        } else {
            *p -= *p >> 5;
            self.code -= bound;
            self.range -= bound;
            1
        };
        self.norm()?;
        Some(bit)
    }
    fn tree(&mut self, p: &mut [u16], n: u32) -> Option<u32> {
        let mut m = 1usize;
        for _ in 0..n { m = (m << 1) + self.bit(&mut p[m])? as usize }
        Some(m as u32 - (1 << n))
    }
    fn rev(&mut self, p: &mut [u16], n: u32) -> Option<u32> {
        let (mut m, mut sym) = (1usize, 0u32);
        for i in 0..n {
            let bit = self.bit(p.get_mut(m)?)?;
            m = (m << 1) + bit as usize;
            sym |= bit << i;
        }
        Some(sym)
    }
    fn direct(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            self.range >>= 1;
            let bit = (self.code >= self.range) as u32;
            if bit == 1 { self.code -= self.range }
            v = v << 1 | bit;
            self.norm()?;
        }
        Some(v)
    }
}

struct Len { choice: [u16; 2], low: [[u16; 8]; 16], mid: [[u16; 8]; 16], high: [u16; 256] }

impl Len {
    fn new() -> Self { Len { choice: [1024; 2], low: [[1024; 8]; 16], mid: [[1024; 8]; 16], high: [1024; 256] } }
    fn decode(&mut self, rc: &mut Rc, pos: usize) -> Option<u32> {
        if rc.bit(&mut self.choice[0])? == 0 { return rc.tree(&mut self.low[pos], 3) }
        if rc.bit(&mut self.choice[1])? == 0 { return Some(8 + rc.tree(&mut self.mid[pos], 3)?) }
        Some(16 + rc.tree(&mut self.high, 8)?)
    }
}

/// UPX's PE unpacker undoes the filter on the code section; the original PE header sits in the unpacked data at
/// the offset its last 4 bytes give.
fn unfilter_pe(out: &mut [u8], id: u8, cto: u8, rvamin: u32) {
    let at = |out: &[u8], o: usize| out.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let Some(skip) = out.len().checked_sub(4).and_then(|o| at(out, o)).map(|s| s as usize) else { return };
    if out.get(skip..skip.saturating_add(4)) != Some(b"PE\0\0") { return }
    let (Some(size), Some(base)) = (at(out, skip + 28), at(out, skip + 44)) else { return };
    let Some(start) = base.checked_sub(rvamin) else { return };
    let end = (start as usize).saturating_add(size as usize).min(out.len());
    if let Some(code) = out.get_mut(start as usize..end) { unfilter(code, id, cto, start) }
}

/// Undoes UPX's call/jump trick filters (filter.cpp): 0x11-0x16 made E8/E9 targets absolute (0x14-0x16 big-endian),
/// 0x24-0x26 also put a marker byte (cto) on top, 0x46/0x49 as 0x26, plus jcc (0F 8x) for 0x49. Other ids: left as is.
pub fn unfilter(b: &mut [u8], id: u8, cto: u8, add: u32) {
    let (call, jmp) = match id & 0x0f { 1 | 4 => (true, false), 2 | 5 => (false, true), 3 | 6 | 9 => (true, true), _ => return };
    let marked = match id >> 4 { 1 if id & 0x0f <= 6 => false, 2 | 4 if id & 0x0f >= 4 => true, _ => return };
    let bswap = marked || id & 0x0f >= 4;
    let (jcc, mut last, mut ic) = (id == 0x49, usize::MAX, 0);
    while ic + 5 < b.len() {
        let op = b[ic];
        // a jcc right after a call we just fixed would read that call's last operand byte as its 0F: skipped
        let hit = (call && op == 0xe8) || (jmp && op == 0xe9) || (jcc && ic > 0 && last != ic && b[ic - 1] == 0x0f && op & 0xf0 == 0x80);
        if hit && (!marked || b[ic + 1] == cto) {
            let f: [u8; 4] = b[ic + 1..ic + 5].try_into().unwrap();
            let v = if bswap { u32::from_be_bytes(f) } else { u32::from_le_bytes(f) };
            let v = v.wrapping_sub(if marked { (cto as u32) << 24 } else { 0 }).wrapping_sub(ic as u32 + 1).wrapping_sub(add);
            b[ic + 1..ic + 5].copy_from_slice(&v.to_le_bytes());
            ic += 5;
            last = ic;
        } else {
            ic += 1;
        }
    }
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

    // made by Python's lzma (liblzma), FORMAT_RAW + FILTER_LZMA1, dict 64 KiB, from lzma_input(); ends with an end marker
    const LZ_302: &str = "00399c09568c4cd071e355a9ba485f8954afe10030668f14e71dc04f5e91b70b0c489b07e5abe96ee738a85a665e98186593eb5d88a55fdf9ad10422bd3c3c633d5449da5e0ab7435c2af7c2c6c49802f0b29ef1b8b553ebd91403248dbf258af21fbd4ae9d72f5f1028e65f5a2d1c25b160a59945f74adbb893ce0b3d2e8ada991ceb611bfb1ce607bee617258c5e489943230d9c4edce589f57936eaffffbb072000";
    const LZ_020: &str = "00399cea6666e32a36f6dce9456ced319d14cf420fa2566b29c63d4d477b000a60865b93e134ecca90bba5f0c225c0a2d75db1b7013cbd3c8d48d7e796cf480128fa05b19114e5b572b1eaa4eb4a80bfcc8e725be55e4588858aebe9054def9a63a4b47c6654c0811a2a04957d8ea56ccdb50009598a3af9e3272f7a5c6c3a443ca9545d75a6361acdbe60aac92d31ba2aede92c511454d202a8045701f1967627418536ffffc9f4c000";

    fn lzma_input() -> Vec<u8> {
        let mut d: Vec<u8> = (0..40).flat_map(|i| format!("spiny {} kit; ", i * i % 37).into_bytes()).collect();
        for _ in 0..3 { d.extend(0..64u8) }
        d
    }

    #[test]
    fn lzma_decodes_liblzma_streams() {
        let want = lzma_input();
        // UPX header: (lc + lp) << 3 | pb, then lp << 4 | lc
        for (hex, head) in [(LZ_302, [3 << 3 | 2, 3]), (LZ_020, [2 << 3, 2 << 4])] {
            let mut src = head.to_vec();
            src.extend(hex::decode(hex).unwrap());
            assert_eq!(lzma(&src, want.len()).as_deref(), Some(&want[..]));
            assert!(lzma(&src[..80], want.len()).is_none(), "cut short");
            assert!(lzma(&src, want.len() + 1).is_none(), "shorter than announced");
            let mut bad = src.clone();
            bad[0] ^= 8; // lc + lp no longer matches
            assert!(lzma(&bad, want.len()).is_none());
        }
    }

    #[test]
    fn lzma_garbage_never_panics() {
        let mut x: u32 = 7;
        for len in 0..600 {
            let mut junk: Vec<u8> = (0..len).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            if len > 3 { junk[..3].copy_from_slice(&[3 << 3 | 2, 3, 0]) } // a valid header, so the decoder itself runs
            let _ = lzma(&junk, 4096);
        }
    }

    #[test]
    fn call_filters_are_undone() {
        // 0x26 (cto 0x7f): E8/E9 operands stored big-endian as 0x7f << 24 | (rel + ic + 1 + add); others untouched
        let mut b = vec![0x90, 0x90, 0xe8, 0x7f, 0x00, 0x01, 0x13, 0xe8, 0x01, 0x02, 0x03, 0x04, 0xe9, 0x7f, 0, 0, 0x1d, 0, 0, 0, 0, 0];
        unfilter(&mut b, 0x26, 0x7f, 0x10);
        assert_eq!(b, [0x90, 0x90, 0xe8, 0, 1, 0, 0, 0xe8, 1, 2, 3, 4, 0xe9, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // 0x11: E8 only, little-endian absolute
        let mut b = vec![0xe8, 0x15, 0, 0, 0, 0xe9, 1, 0, 0, 0, 0];
        unfilter(&mut b, 0x11, 0, 0x14);
        assert_eq!(b, [0xe8, 0, 0, 0, 0, 0xe9, 1, 0, 0, 0, 0]);
        // 0x49 adds jcc (0F 8x)
        let mut b = vec![0x0f, 0x85, 0x7f, 0, 0, 0x22, 0xe8, 0x7f, 0, 0, 0x06, 0x85, 0x7f, 0, 0, 0, 0, 0];
        unfilter(&mut b, 0x49, 0x7f, 0);
        assert_eq!(b, [0x0f, 0x85, 0x20, 0, 0, 0, 0xe8, 0xff, 0xff, 0xff, 0xff, 0x85, 0x7f, 0, 0, 0, 0, 0]);
        let mut b = vec![0xe8, 1, 2, 3, 4, 5];
        unfilter(&mut b, 0x99, 0, 0); // unknown filter: untouched
        assert_eq!(b, [0xe8, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn upx_undoes_the_filter_on_the_code_section() {
        // unpacked image (from UPX0's RVA 0x1000): 16 bytes padding, code at RVA 0x1010, original PE header, its offset
        let mut image = vec![0u8; 16];
        image.extend([0x90, 0x90, 0xe8, 0x7f, 0x00, 0x01, 0x13, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
        let mut pe = b"PE\0\0".to_vec();
        pe.resize(48, 0);
        pe[28..32].copy_from_slice(&16u32.to_le_bytes()); // SizeOfCode
        pe[44..48].copy_from_slice(&0x1010u32.to_le_bytes()); // BaseOfCode
        image.extend(pe);
        image.extend(32u32.to_le_bytes());
        let packed = nrv2b_pack(&image, &[]);
        let mut head = b"UPX!\x0d\x09\x02\x08".to_vec(); // magic, version, format, method 2, level
        head.extend([0; 8]);
        head.extend((image.len() as u32).to_le_bytes());
        head.extend((packed.len() as u32).to_le_bytes());
        head.extend([0; 4]);
        head.extend([0x26, 0x7f, 0, 0]); // filter, cto, n_mru, checksum
        let out = upx(&head, &[("UPX0", &[], 0x1000), ("UPX1", &packed, 0x2000)]).unwrap();
        assert_eq!(out[16..24], [0x90, 0x90, 0xe8, 0, 1, 0, 0, 0x90]);
    }
}
