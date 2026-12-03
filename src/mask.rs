//! Streaming exact-match output filter for `run --mask`: every occurrence of a secret
//! value in a byte stream becomes `[secret:VAR]`, also when the value arrives split over
//! several writes.
//!
//! An accidental-echo guard, not a security boundary: it matches the literal bytes of a
//! value of 6 bytes or more. An encoded, truncated, reordered or interleaved form passes
//! through, and a command that wants to leak a value can.
//!
//! Buffering bound: between two calls the filter keeps at most (longest value - 1) bytes,
//! the longest tail of the stream that is still a proper prefix of some value. Everything
//! before it has been handed on. `finish` flushes the tail.

use zeroize::{Zeroize, Zeroizing};

/// Values shorter than this are left alone (they would match too much), as in bash.
pub const MIN_LEN: usize = 6;

struct Pattern {
    value: Zeroizing<Vec<u8>>,
    marker: Vec<u8>,
}

pub struct Masker {
    /// Longest first, so a value that contains another is hidden whole.
    pats: Vec<Pattern>,
    /// first[b]: some value starts with byte b.
    first: [bool; 256],
    /// The held tail: a proper prefix of some value.
    held: Zeroizing<Vec<u8>>,
    /// How many bytes at the start of `held` are already hidden behind a marker (the tail
    /// began inside a value that matched).
    covered: usize,
    /// How many markers were written (overlapping values share one).
    pub hits: u64,
}

impl Masker {
    /// `pairs`: (label, value). The label is what the marker shows.
    pub fn new(pairs: &[(&[u8], &[u8])]) -> Masker {
        let mut pats: Vec<Pattern> = pairs
            .iter()
            .filter(|(_, v)| v.len() >= MIN_LEN)
            .map(|(n, v)| Pattern { value: Zeroizing::new(v.to_vec()), marker: [b"[secret:".as_slice(), n, b"]"].concat() })
            .collect();
        pats.sort_by(|a, b| b.value.len().cmp(&a.value.len()));
        let mut first = [false; 256];
        for p in &pats {
            first[p.value[0] as usize] = true;
        }
        Masker { pats, first, held: Zeroizing::new(Vec::new()), covered: 0, hits: 0 }
    }

    /// The most bytes ever kept between two calls.
    pub fn max_held(&self) -> usize {
        self.pats.first().map(|p| p.value.len() - 1).unwrap_or(0)
    }

    /// Filters `chunk`, appending what can be decided to `out`.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if self.held.is_empty() {
            let kept = self.scan(chunk, out, false);
            self.held.extend_from_slice(&chunk[kept..]);
        } else {
            let mut data = Zeroizing::new(Vec::with_capacity(self.held.len() + chunk.len()));
            data.extend_from_slice(&self.held);
            data.extend_from_slice(chunk);
            let kept = self.scan(&data, out, false);
            self.held.zeroize();
            self.held.extend_from_slice(&data[kept..]);
        }
    }

    /// End of the stream: nothing more can complete a value, so the tail goes out.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        let data = std::mem::replace(&mut self.held, Zeroizing::new(Vec::new()));
        self.scan(&data, out, true);
    }

    /// Returns the index from which `data` must be held back (data.len() when nothing is).
    ///
    /// A match hides a region. The scan goes on inside it, so a value that starts inside
    /// the region and ends after it extends the region instead of showing its last bytes:
    /// overlapping values come out as one marker, the first one's.
    fn scan(&mut self, data: &[u8], out: &mut Vec<u8>, last: bool) -> usize {
        let n = data.len();
        // Bytes before this index belong to a value whose marker is already out.
        let mut hidden_to = std::mem::take(&mut self.covered);
        let mut i = 0;
        while i < n {
            // Bytes no value starts with go straight through, unless they are hidden.
            let run = data[i..].iter().position(|&b| self.first[b as usize]).unwrap_or(n - i);
            out.extend_from_slice(&data[hidden_to.clamp(i, i + run)..i + run]);
            i += run;
            if i == n {
                break;
            }
            let rest = &data[i..];
            // A longer value could still complete here: decide when more arrives, even if a
            // shorter value already matches.
            if !last && self.pats.iter().any(|p| p.value.len() > rest.len() && p.value.starts_with(rest)) {
                self.covered = hidden_to.saturating_sub(i);
                return i;
            }
            match self.pats.iter().find(|p| rest.starts_with(&p.value)) {
                Some(p) => {
                    if i >= hidden_to {
                        out.extend_from_slice(&p.marker);
                        self.hits += 1;
                    }
                    hidden_to = hidden_to.max(i + p.value.len());
                }
                None if i >= hidden_to => out.push(data[i]),
                None => {}
            }
            i += 1;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(m: &mut Masker, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        m.feed(data, &mut out);
        m.finish(&mut out);
        out
    }

    fn pairs() -> Vec<(&'static [u8], &'static [u8])> {
        vec![
            (b"A", b"alpha-value-1"),
            (b"LONG", b"alpha-value-1-and-more"),
            (b"R", b"a.b*c[d]+(e)|f$"),
            (b"TINY", b"short"),
            (b"AAA", b"aaaaab"),
            (b"BIN", b"\xff\xfe\x00\x01\xc3\xa9zz"),
            // The end of OVA is the start of OVB.
            (b"OVA", b"left--MIDDLE"),
            (b"OVB", b"MIDDLE--right"),
            (b"REP", b"xyzxyz"),
        ]
    }

    /// a value that starts inside another one. Jumping
    /// past the first match let the rest of the second through in clear.
    #[test]
    fn overlapping_values_are_hidden_whole() {
        let p = pairs();
        let hide = |text: &[u8]| {
            let mut m = Masker::new(&p);
            (whole(&mut m, text), m.hits)
        };
        let same = |text: &[u8], want: &[u8], hits: u64, what: &str| {
            let (got, n) = hide(text);
            assert!(got == want && n == hits, "{what}: {} bytes out, {n} hidden", got.len());
        };
        same(b"<left--MIDDLE--right>", b"<[secret:OVA]>", 1, "the second value ends after the first");
        same(b"<MIDDLE--right left--MIDDLE>", b"<[secret:OVB] [secret:OVA]>", 2, "control: no overlap");
        same(b"<left--MIDDLE--rig>", b"<[secret:OVA]--rig>", 1, "an incomplete second value is not a value");
        same(b"<left--MIDDLE--rightleft--MIDDLE>", b"<[secret:OVA][secret:OVA]>", 2, "two regions");
        same(b"<left--MIDDLE--right--right>", b"<[secret:OVA]--right>", 1, "text after the region is kept");
        same(b"<xyzxyzxyz>", b"<[secret:REP]>", 1, "a value that overlaps its own repeat");
        same(b"<xyzxyzxy>", b"<[secret:REP]xy>", 1, "its incomplete repeat");
        same(b"<xyzxyzxyzxyz|xyzxyz>", b"<[secret:REP]|[secret:REP]>", 2, "back to back, then alone");
    }

    #[test]
    fn replaces_literally_and_longest_first() {
        let p = pairs();
        let mut m = Masker::new(&p);
        let got = whole(&mut m, b"x alpha-value-1 y alpha-value-1-and-more z a.b*c[d]+(e)|f$ axbxc short \xff\xfe\x00\x01\xc3\xa9zz.");
        assert_eq!(got, b"x [secret:A] y [secret:LONG] z [secret:R] axbxc short [secret:BIN].".to_vec());
        assert_eq!(m.hits, 4);
        assert_eq!(m.max_held(), b"alpha-value-1-and-more".len() - 1);
    }

    #[test]
    fn self_overlap_and_near_misses() {
        let p = pairs();
        let mut m = Masker::new(&p);
        // "aaaaaaab" holds the value at offset 2; a naive matcher that restarts after a
        // failed prefix misses it.
        assert_eq!(whole(&mut m, b"aaaaaaab"), b"aa[secret:AAA]".to_vec());
        let mut m = Masker::new(&p);
        assert_eq!(whole(&mut m, b"alpha-value-2 alpha-value-"), b"alpha-value-2 alpha-value-".to_vec());
        assert_eq!(m.hits, 0);
    }

    /// Every way to cut the stream in two or three pieces gives the same bytes as one
    /// piece, and the held tail never passes the stated bound.
    #[test]
    fn any_split_gives_the_same_output() {
        let p = pairs();
        let text: &[u8] =
            b"aaaaaaab|alpha-value-1alpha-value-1-and-more|alpha-value-1-and-mor|a.b*c[d]+(e)|f$\n\xff\xfe\x00\x01\xc3\xa9zz\
              left--MIDDLE--right|left--MIDDLE--rig|xyzxyzxyzxy|left--MIDDLE--rightleft--MIDDLE--r alpha-value-";
        let want = whole(&mut Masker::new(&p), text);
        let bound = Masker::new(&p).max_held();
        for a in 0..=text.len() {
            for b in a..=text.len() {
                let mut m = Masker::new(&p);
                let mut out = Vec::new();
                for piece in [&text[..a], &text[a..b], &text[b..]] {
                    m.feed(piece, &mut out);
                    assert!(m.held.len() <= bound, "held {} > bound {bound}", m.held.len());
                }
                m.finish(&mut out);
                assert!(out == want, "split at {a},{b} differs");
            }
        }
        // one byte at a time
        let mut m = Masker::new(&p);
        let mut out = Vec::new();
        for b in text {
            m.feed(std::slice::from_ref(b), &mut out);
        }
        m.finish(&mut out);
        assert!(out == want);
    }

    #[test]
    fn nothing_to_hide_passes_through_unbuffered() {
        let mut m = Masker::new(&[(b"TINY".as_slice(), b"short".as_slice())]);
        let mut out = Vec::new();
        m.feed(b"short and sweet", &mut out);
        assert_eq!(out, b"short and sweet".to_vec());
        assert_eq!(m.max_held(), 0);
    }

    /// A megabyte with a value across every chunk boundary.
    #[test]
    fn large_stream_in_odd_chunks() {
        let p = pairs();
        let unit: &[u8] = b"0123456789 alpha-value-1 abcdefghij\n";
        let mut text = Vec::new();
        while text.len() < 1 << 20 {
            text.extend_from_slice(unit);
        }
        let count = (text.len() / unit.len()) as u64;
        let mut m = Masker::new(&p);
        let mut out = Vec::new();
        for piece in text.chunks(4093) {
            m.feed(piece, &mut out);
        }
        m.finish(&mut out);
        assert_eq!(m.hits, count);
        let want: Vec<u8> = b"0123456789 [secret:A] abcdefghij\n".repeat(count as usize);
        assert!(out == want);
    }
}
