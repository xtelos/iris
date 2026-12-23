//! The one DER reader the TLS preflight needs: a tag, a length and the bytes inside, nothing else. It reads what OpenSSL reads of a
//! certificate (definite lengths, tags below 31) and refuses the rest, so a certificate this reader cannot take is never accepted.

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const BOOLEAN: u8 = 0x01;

/// One element: its tag, the whole TLV (header included) and the content.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub whole: &'a [u8],
    pub content: &'a [u8],
}

/// Read one element off the front of `input`: `(element, rest)`.
pub fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *input.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = input.get(2..2 + n)?;
        // a long form that fits the short form, or leads with a zero, is not DER
        if bytes[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for b in bytes {
            len = len.checked_mul(256)?.checked_add(usize::from(*b))?;
        }
        if len < 0x80 {
            return None;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    let whole = input.get(..end)?;
    Some((Tlv { tag, whole, content: &whole[header..] }, &input[end..]))
}

/// Read one element and require its tag.
pub fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, rest) = read(input)?;
    (t.tag == tag).then_some((t.content, rest))
}

/// Every element of a run of them.
pub fn all(mut input: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (t, rest) = read(input)?;
        out.push(t);
        input = rest;
    }
    Some(out)
}

/// The DER of one element with `content` under `tag` (the writer the canonical name needs).
#[must_use]
pub fn write(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let be = n.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// A non-negative INTEGER that fits a `u32` (the path length), or None.
#[must_use]
pub fn small_uint(content: &[u8]) -> Option<u32> {
    if content.is_empty() || content[0] & 0x80 != 0 || content.len() > 5 {
        return None;
    }
    let mut v: u64 = 0;
    for b in content {
        v = v << 8 | u64::from(*b);
    }
    u32::try_from(v).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_and_a_long_length_read_and_write_back_the_same() {
        for n in [0usize, 1, 127, 128, 255, 256, 70000] {
            let body = vec![7u8; n];
            let der = write(OCTET_STRING, &body);
            let (t, rest) = read(&der).unwrap();
            assert_eq!((t.tag, t.content.len(), rest.len()), (OCTET_STRING, n, 0), "{n}");
            assert_eq!(t.whole, &der[..]);
        }
    }

    #[test]
    fn what_is_not_der_is_refused() {
        assert!(read(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none(), "a long form for a short length");
        assert!(read(&[0x04, 0x80]).is_none(), "an indefinite length");
        assert!(read(&[0x04, 0x05, 1, 2]).is_none(), "a truncated body");
        assert!(read(&[0x1f, 0x05, 0]).is_none(), "a high tag number");
        assert!(read(&[]).is_none());
    }
}
