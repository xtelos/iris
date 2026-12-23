//! An X.509 certificate read the way the frozen Python's OpenSSL reads one for a server check: the fields the chain and name checks need, the
//! canonical form of a name (OpenSSL's `X509_NAME_cmp` and its subject hash), and PEM. Nothing here decides trust: it only parses, and a
//! certificate it cannot parse is a certificate nothing accepts.

use super::der::{self, Tlv, BIT_STRING, BOOLEAN, INTEGER, OCTET_STRING, OID, SEQUENCE, SET};

const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SKID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_AKID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_NS_CERT_TYPE: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `pkcs9 emailAddress`: a name in the SUBJECT that OpenSSL checks against an e-mail name constraint as if it were a subjectAltName entry.
const OID_EMAIL_ADDRESS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
/// `proxyCertInfo`: a certificate that carries it is a PROXY certificate to OpenSSL, which refuses one unless the caller allowed them.
const OID_PROXY_CERT_INFO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e];
/// The extensions OpenSSL's `X509_supported_extension` knows: a CRITICAL one outside this list is `unhandled critical extension`.
const SUPPORTED_EXTENSIONS: &[&[u8]] = &[
    OID_NS_CERT_TYPE,
    OID_KEY_USAGE,
    OID_SAN,
    OID_BASIC_CONSTRAINTS,
    &[0x55, 0x1d, 0x20], // certificatePolicies
    OID_EXT_KEY_USAGE,
    &[0x55, 0x1d, 0x24], // policyConstraints
    OID_PROXY_CERT_INFO,
    OID_NAME_CONSTRAINTS,
    &[0x55, 0x1d, 0x21], // policyMappings
    &[0x55, 0x1d, 0x36], // inhibitAnyPolicy
];
const XKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const XKU_NS_SGC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x04, 0x01];
const XKU_MS_SGC: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x03];

/// `keyUsage` bit numbers (RFC 5280: bit 0 is the most significant bit of the first byte).
pub const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
pub const KU_KEY_ENCIPHERMENT: u16 = 1 << 2;
pub const KU_KEY_AGREEMENT: u16 = 1 << 4;
pub const KU_KEY_CERT_SIGN: u16 = 1 << 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneralName {
    Dns(Vec<u8>),
    Ip(Vec<u8>),
    Email(Vec<u8>),
    Other(u8),
}

/// What follows a certificate in a `TRUSTED CERTIFICATE` block: the object identifiers of the purposes it is trusted for, and the ones it is rejected for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aux {
    pub trust: Vec<Vec<u8>>,
    pub reject: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub struct Akid {
    pub key_id: Option<Vec<u8>>,
    /// The canonical form of the first directoryName in `authorityCertIssuer`.
    pub issuer: Option<Vec<u8>>,
    pub serial: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct Cert {
    pub der: Vec<u8>,
    pub tbs: Vec<u8>,
    /// The content of the signature AlgorithmIdentifier (no outer SEQUENCE header), as webpki-style tables carry it.
    pub sig_alg: Vec<u8>,
    /// The same, as the SIGNED part names it: `X509_verify` refuses a certificate whose two declarations differ (security audit 7).
    pub inner_sig_alg: Vec<u8>,
    /// The `emailAddress` entries of the subject, and whether every one is an IA5String (OpenSSL refuses a constraint check over any other type).
    pub subject_emails: Vec<(bool, Vec<u8>)>,
    /// A `proxyCertInfo` extension is present.
    pub is_proxy: bool,
    /// The trust and reject lists a `TRUSTED CERTIFICATE` block carries after the certificate (`X509_CERT_AUX`).
    pub aux: Option<Aux>,
    pub signature: Vec<u8>,
    /// 1, 2 or 3.
    pub version: u8,
    pub serial: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    /// OpenSSL's canonical encoding of the issuer and subject: equal canonical forms are equal names (`X509_NAME_cmp`).
    pub issuer_canon: Vec<u8>,
    pub subject_canon: Vec<u8>,
    pub subject_cns: Vec<Vec<u8>>,
    pub not_before: i64,
    pub not_after: i64,
    pub spki_alg: Vec<u8>,
    pub spki_key: Vec<u8>,
    /// The whole SubjectPublicKeyInfo element, tag and length included: what a sandbox's `spki` hashes (SHA-256): the frozen Python's `--ignore-certificate-errors-spki-list` flag, and `sandbox_trust` choosing which certificate of `ca_file` to trust (D-14).
    pub spki_der: Vec<u8>,
    pub basic_constraints: Option<(bool, Option<u32>)>,
    pub key_usage: Option<u16>,
    /// `Some(true)` when extendedKeyUsage is present and names serverAuth, nsSGC or msSGC; `Some(false)` when present and names none of them.
    pub xku_allows_server: Option<bool>,
    pub ns_cert_type: Option<u8>,
    pub skid: Option<Vec<u8>>,
    pub akid: Option<Akid>,
    pub san: Vec<GeneralName>,
    pub name_constraints: Option<NameConstraints>,
    pub unhandled_critical: bool,
}

/// The base of one name-constraint subtree: a DNS name, an address with its mask (8 or 32 bytes), or a type this build does not evaluate (the GeneralName tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Base {
    Dns(Vec<u8>),
    Ip(Vec<u8>),
    Email(Vec<u8>),
    Other(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subtree {
    pub base: Base,
    /// `minimum` or `maximum` present: OpenSSL refuses (`X509_V_ERR_SUBTREE_MINMAX`).
    pub minmax: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameConstraints {
    pub permitted: Vec<Subtree>,
    pub excluded: Vec<Subtree>,
}

fn subtrees(content: &[u8]) -> Option<Vec<Subtree>> {
    let mut out = Vec::new();
    for t in der::all(content)? {
        if t.tag != SEQUENCE {
            return None;
        }
        let (base, rest) = der::read(t.content)?;
        let base = match base.tag {
            0x82 => Base::Dns(base.content.to_vec()),
            0x81 => Base::Email(base.content.to_vec()),
            0x87 if base.content.len() == 8 || base.content.len() == 32 => Base::Ip(base.content.to_vec()),
            0x87 => return None,
            other => Base::Other(other),
        };
        let minmax = !rest.is_empty();
        out.push(Subtree { base, minmax });
    }
    Some(out)
}

impl Cert {
    /// Parse one DER certificate. Bytes after the certificate are ignored, as `d2i_X509` does: a certificate a SERVER sent has none, and one read from a
    /// `CERTIFICATE` block of a trust FILE has its trailing bytes dropped by the same call.
    #[must_use]
    pub fn parse(input: &[u8]) -> Option<Cert> {
        Cert::parse_prefix(input).map(|(c, _)| c)
    }

    /// Parse a certificate of a `TRUSTED CERTIFICATE` block (`d2i_X509_AUX`): the bytes after it are its trust and reject lists, and a list that cannot be read
    /// makes the block unreadable (never a certificate with its settings dropped).
    #[must_use]
    pub fn parse_trusted(input: &[u8]) -> Option<Cert> {
        let (mut cert, rest) = Cert::parse_prefix(input)?;
        if !rest.is_empty() {
            cert.aux = Some(parse_aux(rest)?);
        }
        Some(cert)
    }

    fn parse_prefix(input: &[u8]) -> Option<(Cert, &[u8])> {
        let (outer, after) = der::read(input)?;
        if outer.tag != SEQUENCE {
            return None;
        }
        let (tbs, rest) = der::read(outer.content)?;
        let (sig_alg, rest) = der::read(rest)?;
        let (sig, rest) = der::read(rest)?;
        if tbs.tag != SEQUENCE || sig_alg.tag != SEQUENCE || sig.tag != BIT_STRING || !rest.is_empty() {
            return None;
        }
        if sig.content.first() != Some(&0) {
            return None;
        }
        let mut r = tbs.content;
        let mut version = 1u8;
        if r.first() == Some(&0xa0) {
            let (v, rest) = der::read(r)?;
            let (int, _) = der::expect(v.content, INTEGER)?;
            version = u8::try_from(der::small_uint(int)?.checked_add(1)?).ok()?;
            if !(1..=3).contains(&version) {
                return None;
            }
            r = rest;
        }
        let (serial, r) = der::expect(r, INTEGER)?;
        let (inner_alg, r) = der::expect(r, SEQUENCE)?;
        let (issuer, r) = der::read(r)?;
        let (validity, r) = der::expect(r, SEQUENCE)?;
        let (subject, r) = der::read(r)?;
        let (spki_whole, mut r) = der::read(r)?;
        if spki_whole.tag != SEQUENCE {
            return None;
        }
        let spki = spki_whole.content;
        if issuer.tag != SEQUENCE || subject.tag != SEQUENCE {
            return None;
        }
        let (nb, v_rest) = der::read(validity)?;
        let (na, v_rest) = der::read(v_rest)?;
        if !v_rest.is_empty() {
            return None;
        }
        let (spki_alg, spki_rest) = der::read(spki)?;
        let (spki_bits, spki_rest) = der::read(spki_rest)?;
        if spki_alg.tag != SEQUENCE || spki_bits.tag != BIT_STRING || !spki_rest.is_empty() || spki_bits.content.first() != Some(&0) {
            return None;
        }
        // issuerUniqueID [1] and subjectUniqueID [2] are skipped
        while matches!(r.first(), Some(0x81 | 0x82)) {
            r = der::read(r)?.1;
        }
        let mut cert = Cert {
            der: input[..outer.whole.len()].to_vec(),
            tbs: tbs.whole.to_vec(),
            sig_alg: sig_alg.content.to_vec(),
            inner_sig_alg: inner_alg.to_vec(),
            subject_emails: subject_emails(subject.content)?,
            is_proxy: false,
            aux: None,
            signature: sig.content[1..].to_vec(),
            version,
            serial: serial.to_vec(),
            issuer_der: issuer.whole.to_vec(),
            subject_der: subject.whole.to_vec(),
            issuer_canon: canon_name(issuer.content)?,
            subject_canon: canon_name(subject.content)?,
            subject_cns: common_names(subject.content)?,
            not_before: parse_time(nb)?,
            not_after: parse_time(na)?,
            spki_alg: spki_alg.content.to_vec(),
            spki_key: spki_bits.content[1..].to_vec(),
            spki_der: spki_whole.whole.to_vec(),
            basic_constraints: None,
            key_usage: None,
            xku_allows_server: None,
            ns_cert_type: None,
            skid: None,
            akid: None,
            san: Vec::new(),
            name_constraints: None,
            unhandled_critical: false,
        };
        if !r.is_empty() {
            if r.first() != Some(&0xa3) {
                return None;
            }
            let (ext, rest) = der::read(r)?;
            if !rest.is_empty() {
                return None;
            }
            let (list, rest) = der::expect(ext.content, SEQUENCE)?;
            if !rest.is_empty() {
                return None;
            }
            if version < 3 {
                return None;
            }
            cert.read_extensions(list)?;
        }
        Some((cert, after))
    }

    fn read_extensions(&mut self, list: &[u8]) -> Option<()> {
        let mut seen: Vec<&[u8]> = Vec::new();
        for e in der::all(list)? {
            if e.tag != SEQUENCE {
                return None;
            }
            let (oid, rest) = der::expect(e.content, OID)?;
            let (critical, rest) = match der::read(rest)? {
                (t, rest) if t.tag == BOOLEAN => (t.content != [0], rest),
                _ => (false, rest),
            };
            let (value, rest) = der::expect(rest, OCTET_STRING)?;
            if !rest.is_empty() || seen.contains(&oid) {
                return None;
            }
            seen.push(oid);
            if critical && !SUPPORTED_EXTENSIONS.contains(&oid) {
                self.unhandled_critical = true;
            }
            match oid {
                OID_BASIC_CONSTRAINTS => {
                    let (seq, _) = der::expect(value, SEQUENCE)?;
                    let mut ca = false;
                    let mut pathlen = None;
                    for t in der::all(seq)? {
                        match t.tag {
                            BOOLEAN => ca = t.content != [0],
                            INTEGER => pathlen = Some(der::small_uint(t.content)?),
                            _ => return None,
                        }
                    }
                    self.basic_constraints = Some((ca, pathlen));
                }
                OID_KEY_USAGE => {
                    let (bits, _) = der::expect(value, BIT_STRING)?;
                    let (&unused, data) = bits.split_first()?;
                    if unused > 7 {
                        return None;
                    }
                    let mut ku = 0u16;
                    for (i, b) in data.iter().take(2).enumerate() {
                        ku |= u16::from(b.reverse_bits()) << (8 * i);
                    }
                    self.key_usage = Some(ku);
                }
                OID_EXT_KEY_USAGE => {
                    let (seq, _) = der::expect(value, SEQUENCE)?;
                    let mut allows = false;
                    for t in der::all(seq)? {
                        if t.tag != OID {
                            return None;
                        }
                        allows |= t.content == XKU_SERVER_AUTH || t.content == XKU_NS_SGC || t.content == XKU_MS_SGC;
                    }
                    self.xku_allows_server = Some(allows);
                }
                OID_NS_CERT_TYPE => {
                    let (bits, _) = der::expect(value, BIT_STRING)?;
                    self.ns_cert_type = Some(bits.get(1).copied().unwrap_or(0));
                }
                OID_SKID => {
                    let (id, _) = der::expect(value, OCTET_STRING)?;
                    self.skid = Some(id.to_vec());
                }
                OID_AKID => {
                    let (seq, _) = der::expect(value, SEQUENCE)?;
                    let mut a = Akid::default();
                    for t in der::all(seq)? {
                        match t.tag {
                            0x80 => a.key_id = Some(t.content.to_vec()),
                            0xa1 => {
                                for g in der::all(t.content)? {
                                    // [4] directoryName: an EXPLICIT Name
                                    if g.tag == 0xa4 && a.issuer.is_none() {
                                        let (name, _) = der::expect(g.content, SEQUENCE)?;
                                        a.issuer = Some(canon_name(name)?);
                                    }
                                }
                            }
                            0x82 => a.serial = Some(t.content.to_vec()),
                            _ => return None,
                        }
                    }
                    self.akid = Some(a);
                }
                OID_SAN => {
                    let (seq, _) = der::expect(value, SEQUENCE)?;
                    for g in der::all(seq)? {
                        self.san.push(match g.tag {
                            0x82 => GeneralName::Dns(g.content.to_vec()),
                            0x81 => GeneralName::Email(g.content.to_vec()),
                            0x87 => GeneralName::Ip(g.content.to_vec()),
                            other => GeneralName::Other(other),
                        });
                    }
                }
                OID_PROXY_CERT_INFO => self.is_proxy = true,
                OID_NAME_CONSTRAINTS => {
                    let (seq, _) = der::expect(value, SEQUENCE)?;
                    let mut nc = NameConstraints::default();
                    for t in der::all(seq)? {
                        match t.tag {
                            0xa0 => nc.permitted = subtrees(t.content)?,
                            0xa1 => nc.excluded = subtrees(t.content)?,
                            _ => return None,
                        }
                    }
                    self.name_constraints = Some(nc);
                }
                _ => {}
            }
        }
        Some(())
    }

    /// `ku_reject(x, mask)`: a keyUsage extension that names none of the bits in `mask`.
    #[must_use]
    pub fn ku_rejects(&self, mask: u16) -> bool {
        self.key_usage.is_some_and(|ku| ku & mask == 0)
    }

    /// `x->ex_flags & EXFLAG_SS`: the issuer is the subject and the authority key identifier, when there is one, names the certificate's own key.
    #[must_use]
    pub fn is_self_signed(&self) -> bool {
        self.issuer_canon == self.subject_canon && akid_matches(self.akid.as_ref(), self)
    }

    /// `X509_check_issued(issuer, self) == X509_V_OK`: the names fit and the authority key identifier names the issuer. (Key usage is not part of
    /// it: measured on the frozen Python's OpenSSL 3.0.2, a pinned self-signed certificate without `keyCertSign` is its own anchor.)
    #[must_use]
    pub fn issued_by(&self, issuer: &Cert) -> bool {
        self.issuer_canon == issuer.subject_canon && akid_matches(self.akid.as_ref(), issuer)
    }
}

/// `X509_CERT_AUX`: `SEQUENCE { trust SEQUENCE OF OID OPTIONAL, reject [0] IMPLICIT SEQUENCE OF OID OPTIONAL, alias UTF8String OPTIONAL, keyid OCTET STRING
/// OPTIONAL, other [1] IMPLICIT SEQUENCE OF AlgorithmIdentifier OPTIONAL }`. Bytes after the sequence are ignored (`d2i_X509_AUX` reads one); an element this
/// does not know, or an object list with anything but identifiers in it, makes the whole block unreadable.
fn parse_aux(input: &[u8]) -> Option<Aux> {
    let (seq, _) = der::expect(input, SEQUENCE)?;
    let oids = |content: &[u8]| -> Option<Vec<Vec<u8>>> { der::all(content)?.into_iter().map(|t| (t.tag == OID).then(|| t.content.to_vec())).collect() };
    let mut aux = Aux::default();
    for t in der::all(seq)? {
        match t.tag {
            SEQUENCE => aux.trust = oids(t.content)?,
            0xa0 => aux.reject = oids(t.content)?,
            0x0c | OCTET_STRING | 0xa1 => {}
            _ => return None,
        }
    }
    Some(aux)
}

/// The `emailAddress` attributes of a subject, each with whether it is an IA5String.
fn subject_emails(content: &[u8]) -> Option<Vec<(bool, Vec<u8>)>> {
    let mut out = Vec::new();
    for rdn in der::all(content)? {
        for atv in der::all(rdn.content)? {
            let (oid, rest) = der::expect(atv.content, OID)?;
            if oid == OID_EMAIL_ADDRESS {
                let (value, _) = der::read(rest)?;
                out.push((value.tag == 0x16, value.content.to_vec()));
            }
        }
    }
    Some(out)
}

/// `X509_check_akid`: every part the authority key identifier carries must agree with the candidate issuer.
fn akid_matches(akid: Option<&Akid>, issuer: &Cert) -> bool {
    let Some(a) = akid else { return true };
    if let (Some(k), Some(s)) = (&a.key_id, &issuer.skid) {
        if k != s {
            return false;
        }
    }
    if let Some(s) = &a.serial {
        if s != &issuer.serial {
            return false;
        }
    }
    if let Some(n) = &a.issuer {
        if n != &issuer.issuer_canon {
            return false;
        }
    }
    true
}

/// A `Time` as seconds since the epoch: UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ`, the only shapes OpenSSL takes of a certificate.
fn parse_time(t: Tlv<'_>) -> Option<i64> {
    let s = t.content;
    let (year, rest) = match (t.tag, s.len()) {
        (0x17, 13) => {
            let yy = digits(&s[0..2])?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        (0x18, 15) => (digits(&s[0..4])?, &s[4..]),
        _ => return None,
    };
    if rest[10] != b'Z' {
        return None;
    }
    let (mo, d, h, mi, sec) = (digits(&rest[0..2])?, digits(&rest[2..4])?, digits(&rest[4..6])?, digits(&rest[6..8])?, digits(&rest[8..10])?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > dim[(mo - 1) as usize] || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    Some(days_from_civil(i64::from(year), i64::from(mo), i64::from(d)) * 86400 + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(sec))
}

fn digits(b: &[u8]) -> Option<u32> {
    b.iter().try_fold(0u32, |acc, c| c.is_ascii_digit().then(|| acc * 10 + u32::from(c - b'0')))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `ASN1_STRING_to_UTF8` for the string types a name holds. Latin-1 for the single-byte types, UTF-16 and UTF-32 for the wide ones, and
/// UTF-8 checked for UTF8String.
fn to_utf8(tag: u8, b: &[u8]) -> Option<Vec<u8>> {
    match tag {
        0x0c => std::str::from_utf8(b).ok().map(|s| s.as_bytes().to_vec()),
        0x13 | 0x14 | 0x16 | 0x1a => Some(b.iter().map(|c| char::from(*c)).collect::<String>().into_bytes()),
        0x1e => {
            if b.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = b.chunks(2).map(|p| u16::from_be_bytes([p[0], p[1]])).collect();
            String::from_utf16(&units).ok().map(String::into_bytes)
        }
        0x1c => {
            if b.len() % 4 != 0 {
                return None;
            }
            b.chunks(4).map(|p| char::from_u32(u32::from_be_bytes([p[0], p[1], p[2], p[3]]))).collect::<Option<String>>().map(String::into_bytes)
        }
        _ => None,
    }
}

const CANON_TAGS: &[u8] = &[0x0c, 0x1e, 0x1c, 0x13, 0x14, 0x16, 0x1a];

fn c_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `asn1_string_canon`: UTF-8, leading and trailing ASCII space gone, inner runs of it one space, ASCII letters lower case, bytes with the high bit as they are.
fn canon_string(utf8: &[u8]) -> Vec<u8> {
    let mut start = 0;
    let mut end = utf8.len();
    while start < end && utf8[start] & 0x80 == 0 && c_isspace(utf8[start]) {
        start += 1;
    }
    while end > start && utf8[end - 1] & 0x80 == 0 && c_isspace(utf8[end - 1]) {
        end -= 1;
    }
    let mut out = Vec::with_capacity(end - start);
    let mut i = start;
    while i < end {
        let c = utf8[i];
        if c & 0x80 != 0 {
            out.push(c);
            i += 1;
        } else if c_isspace(c) {
            out.push(b' ');
            while i < end && utf8[i] & 0x80 == 0 && c_isspace(utf8[i]) {
                i += 1;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            i += 1;
        }
    }
    out
}

/// OpenSSL's canonical encoding of a Name's CONTENT (the RDNs): each RDN a SET of `SEQUENCE { oid, value }` with every string value canonicalised,
/// no outer SEQUENCE. Two names are the same name to `X509_NAME_cmp` exactly when these bytes are equal, and the subject hash is the SHA-1 of them.
#[must_use]
pub fn canon_name(content: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for rdn in der::all(content)? {
        if rdn.tag != SET {
            return None;
        }
        let mut entries: Vec<Vec<u8>> = Vec::new();
        for atv in der::all(rdn.content)? {
            if atv.tag != SEQUENCE {
                return None;
            }
            let (oid, rest) = der::expect(atv.content, OID)?;
            let (value, rest) = der::read(rest)?;
            if !rest.is_empty() {
                return None;
            }
            let value_der = if CANON_TAGS.contains(&value.tag) {
                der::write(0x0c, &canon_string(&to_utf8(value.tag, value.content)?))
            } else {
                value.whole.to_vec()
            };
            let mut body = der::write(OID, oid);
            body.extend_from_slice(&value_der);
            entries.push(der::write(SEQUENCE, &body));
        }
        entries.sort();
        out.extend_from_slice(&der::write(SET, &entries.concat()));
    }
    Some(out)
}

/// Every commonName of a Name, as UTF-8 (the value `X509_check_host` falls back to when the certificate names no DNS name).
fn common_names(content: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for rdn in der::all(content)? {
        for atv in der::all(rdn.content)? {
            let (oid, rest) = der::expect(atv.content, OID)?;
            if oid == OID_COMMON_NAME {
                let (value, _) = der::read(rest)?;
                // a string type OpenSSL cannot convert is a CN it cannot compare: it counts as none
                if let Some(s) = to_utf8(value.tag, value.content) {
                    out.push(s);
                }
            }
        }
    }
    Some(out)
}

// ---- host name checks: `X509_check_host` with `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`, and `X509_check_ip` ----

fn equal_nocase(pattern: &[u8], subject: &[u8]) -> bool {
    pattern.len() == subject.len() && pattern.iter().zip(subject).all(|(l, r)| *l != 0 && l.eq_ignore_ascii_case(r))
}

const LABEL_START: u8 = 1;
const LABEL_HYPHEN: u8 = 2;
const LABEL_IDNA: u8 = 4;

/// `valid_star`: the position of the one legal wildcard (a whole first label, not an IDNA one, at least two dots), or None.
fn valid_star(p: &[u8]) -> Option<usize> {
    let mut star = None;
    let mut state = LABEL_START;
    let mut dots = 0;
    for i in 0..p.len() {
        let c = p[i];
        if c == b'*' {
            let atstart = state & LABEL_START != 0;
            let atend = i == p.len() - 1 || p[i + 1] == b'.';
            if star.is_some() || state & LABEL_IDNA != 0 || dots > 0 {
                return None;
            }
            // NO_PARTIAL_WILDCARDS: only a whole-label `*`
            if !atstart || !atend {
                return None;
            }
            star = Some(i);
            state &= !LABEL_START;
        } else if c.is_ascii_alphanumeric() {
            if state & LABEL_START != 0 && p.len() - i >= 4 && p[i..i + 4].eq_ignore_ascii_case(b"xn--") {
                state |= LABEL_IDNA;
            }
            state &= !(LABEL_HYPHEN | LABEL_START);
        } else if c == b'.' {
            if state & (LABEL_HYPHEN | LABEL_START) != 0 {
                return None;
            }
            state = LABEL_START;
            dots += 1;
        } else if c == b'-' {
            if state & LABEL_START != 0 {
                return None;
            }
            state |= LABEL_HYPHEN;
        } else {
            return None;
        }
    }
    if state & (LABEL_START | LABEL_HYPHEN) != 0 || dots < 2 { None } else { star }
}

fn wildcard_match(prefix: &[u8], suffix: &[u8], subject: &[u8]) -> bool {
    if subject.len() < prefix.len() + suffix.len() {
        return false;
    }
    if !equal_nocase(prefix, &subject[..prefix.len()]) {
        return false;
    }
    let (start, end) = (prefix.len(), subject.len() - suffix.len());
    if !equal_nocase(&subject[end..], suffix) {
        return false;
    }
    let mut allow_idna = false;
    if prefix.is_empty() && suffix.first() == Some(&b'.') {
        if start == end {
            return false;
        }
        allow_idna = true;
    }
    if !allow_idna && subject.len() >= 4 && subject[..4].eq_ignore_ascii_case(b"xn--") {
        return false;
    }
    if end == start + 1 && subject[start] == b'*' {
        return true;
    }
    subject[start..end].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

/// `equal_wildcard`: a pattern (a dNSName or a CN) against the host.
fn pattern_matches(pattern: &[u8], host: &[u8]) -> bool {
    let star = if host.len() > 1 && host[0] == b'.' { None } else { valid_star(pattern) };
    match star {
        None => equal_nocase(pattern, host),
        Some(i) => wildcard_match(&pattern[..i], &pattern[i + 1..], host),
    }
}

/// `X509_check_host(cert, host, 0, NO_PARTIAL_WILDCARDS)`: the dNSName entries of the subject alternative name, or, when it has none, the subject's
/// commonNames.
#[must_use]
pub fn host_matches(cert: &Cert, host: &str) -> bool {
    let host = host.as_bytes();
    let host = if host.len() > 1 && host.ends_with(&[0]) { &host[..host.len() - 1] } else { host };
    if host.contains(&0) {
        return false;
    }
    let mut san_dns = false;
    for g in &cert.san {
        if let GeneralName::Dns(d) = g {
            san_dns = true;
            // an IA5String the subject check treats byte for byte; an embedded NUL never matches (`equal_nocase` refuses a NUL in the pattern)
            if !d.is_empty() && pattern_matches(d, host) {
                return true;
            }
        }
    }
    if san_dns {
        return false;
    }
    cert.subject_cns.iter().any(|cn| !cn.is_empty() && pattern_matches(cn, host))
}

/// `X509_check_ip`: an iPAddress entry of the subject alternative name equal to the address bytes (4 or 16).
#[must_use]
pub fn ip_matches(cert: &Cert, ip: &[u8]) -> bool {
    cert.san.iter().any(|g| matches!(g, GeneralName::Ip(b) if b == ip))
}

// ---- PEM ----

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits, mut pad) = (0u32, 0u32, 0usize);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        if pad > 0 {
            return None;
        }
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (pad <= 2 && acc == 0).then_some(out)
}

/// The certificates of a PEM text, in order. `Err(())` when a certificate block cannot be read (OpenSSL then gives up on the whole file); blocks
/// that are not certificates (a private key, a CRL) are skipped, and text outside the blocks is ignored.
pub fn pem_certs(text: &str) -> Result<Vec<Cert>, ()> {
    pem_certs_with(text, false)
}

/// [`pem_certs`], with `aux_for_every_label`: whether the trust and reject lists after a certificate are read from a `CERTIFICATE` block too. OpenSSL reads them
/// from a `TRUSTED CERTIFICATE` block only when it loads a FILE (`PEM_X509_INFO_read_bio`), and from every certificate block of a hashed DIRECTORY
/// (`PEM_read_bio_X509_AUX`).
pub fn pem_certs_with(text: &str, aux_for_every_label: bool) -> Result<Vec<Cert>, ()> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(label) = line.trim_end().strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) else { continue };
        let end = format!("-----END {label}-----");
        let mut body = String::new();
        let mut closed = false;
        for l in lines.by_ref() {
            if l.trim_end() == end {
                closed = true;
                break;
            }
            body.push_str(l);
            body.push('\n');
        }
        if !closed {
            return Err(());
        }
        if matches!(label, "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE") {
            let der = base64_decode(&body).ok_or(())?;
            let cert = if label == "TRUSTED CERTIFICATE" || aux_for_every_label { Cert::parse_trusted(&der) } else { Cert::parse(&der) };
            out.push(cert.ok_or(())?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_canonical_name_folds_case_and_space_the_way_openssl_does() {
        // CN=  Foo   BAR  as a PrintableString and as a UTF8String are one name
        let atv = |tag: u8, s: &[u8]| der::write(SET, &der::write(SEQUENCE, &[der::write(OID, OID_COMMON_NAME), der::write(tag, s)].concat()));
        let a = canon_name(&atv(0x13, b"  Foo   BAR  ")).unwrap();
        let b = canon_name(&atv(0x0c, b"foo bar")).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, canon_name(&atv(0x0c, b"foo baz")).unwrap());
    }

    #[test]
    fn dates_are_seconds_since_the_epoch() {
        let t = |tag: u8, s: &str| parse_time(Tlv { tag, whole: &[], content: s.as_bytes() });
        assert_eq!(t(0x17, "700101000000Z"), Some(0));
        assert_eq!(t(0x17, "000101000000Z"), Some(946_684_800));
        assert_eq!(t(0x18, "20990101000000Z"), Some(4_070_908_800));
        assert_eq!(t(0x17, "491231235959Z"), Some(2_524_607_999));
        assert_eq!(t(0x17, "500101000000Z"), Some(-631_152_000), "50 is 1950");
        assert_eq!(t(0x17, "7001010000Z"), None, "a UTCTime without seconds is refused");
        assert_eq!(t(0x17, "700230000000Z"), None);
    }

    #[test]
    fn wildcards_follow_openssl_with_no_partial_wildcards() {
        let m = |p: &str, h: &str| pattern_matches(p.as_bytes(), h.as_bytes());
        assert!(m("*.example.test", "a.example.test"));
        assert!(m("*.example.test", "A.EXAMPLE.test"));
        assert!(!m("*.example.test", "example.test"));
        assert!(!m("*.example.test", "a.b.example.test"), "one label only");
        assert!(!m("*.test", "a.test"), "fewer than two dots after the star is a literal pattern");
        assert!(m("*.test", "*.test"));
        assert!(!m("a*.example.test", "ab.example.test"), "no partial wildcard");
        assert!(!m("*.example.test", ".example.test"));
        assert!(m("example.test", "EXAMPLE.test"));
        assert!(!m("example.test", "example.test."));
    }

    #[test]
    fn pem_reads_blocks_and_skips_what_is_not_a_certificate() {
        assert_eq!(pem_certs("no blocks here\n").unwrap().len(), 0);
        assert!(pem_certs("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err(), "a block that is not a certificate");
        assert_eq!(pem_certs("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n").unwrap().len(), 0);
        assert!(pem_certs("-----BEGIN CERTIFICATE-----\nAAAA\n").is_err(), "an unclosed block");
    }

    #[test]
    fn base64_takes_padding_and_whitespace_and_refuses_the_rest() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVs\nbG8=\n").unwrap(), b"hello");
        assert!(base64_decode("aGVs*G8=").is_none());
        assert!(base64_decode("aG=s").is_none());
    }
}
