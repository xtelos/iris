//! The server certificate check, in the order and with the answers of the OpenSSL the frozen Python links (`X509_verify_cert` with the flags its
//! default context sets: trusted-first, no strict checking, purpose `sslserver`, the host or address of the connection).
//!
//! WHY NOT `rustls-webpki`'s path verifier: it is stricter than OpenSSL in ways that change the answer on a certificate the Python accepts (a
//! self-signed certificate that is also marked `CA:TRUE` is the server's own anchor to OpenSSL and `CaUsedAsEndEntity` to webpki), and it names
//! failures in its own words where the verdict's reason quotes OpenSSL's. What this module takes from rustls is only the signature arithmetic
//! (`ring`, through the provider's own tables).
//!
//! NO LOOSER THAN OPENSSL. Every check OpenSSL makes before it says yes is made here, in the same order (chain, extensions and purpose, key strength,
//! host name, then signatures and dates from the top down), and a feature of a certificate that this module does not evaluate (name constraints) makes
//! the certificate REFUSED, never accepted. There is no mode that skips a check and no input that makes the verdict `Ok` without a trusted anchor.

use rustls::crypto::WebPkiSupportedAlgorithms;

use super::store::Store;
use super::x509::{self, Cert, KU_DIGITAL_SIGNATURE, KU_KEY_AGREEMENT, KU_KEY_CERT_SIGN, KU_KEY_ENCIPHERMENT};

/// `X509_V_ERR_*` numbers this module reports (OpenSSL's, for the record: the text is what the reason carries).
pub mod code {
    pub const UNABLE_TO_GET_ISSUER_CERT: i32 = 2;
    pub const CERT_SIGNATURE_FAILURE: i32 = 7;
    pub const CERT_NOT_YET_VALID: i32 = 9;
    pub const CERT_HAS_EXPIRED: i32 = 10;
    pub const DEPTH_ZERO_SELF_SIGNED_CERT: i32 = 18;
    pub const SELF_SIGNED_CERT_IN_CHAIN: i32 = 19;
    pub const UNABLE_TO_GET_ISSUER_CERT_LOCALLY: i32 = 20;
    pub const CERT_CHAIN_TOO_LONG: i32 = 22;
    pub const CERTIFICATE_REJECTED: i32 = 28;
    pub const INVALID_CA: i32 = 24;
    pub const PATH_LENGTH_EXCEEDED: i32 = 25;
    pub const INVALID_PURPOSE: i32 = 26;
    pub const UNHANDLED_CRITICAL_EXTENSION: i32 = 34;
    pub const AKID_SKID_MISMATCH: i32 = 30;
    pub const AKID_ISSUER_SERIAL_MISMATCH: i32 = 31;
    pub const EE_KEY_TOO_SMALL: i32 = 66;
    pub const CA_KEY_TOO_SMALL: i32 = 67;
    pub const CA_MD_TOO_WEAK: i32 = 68;
    pub const UNSPECIFIED: i32 = 1;
    pub const SIGNATURE_ALGORITHM_MISMATCH: i32 = 77;
    pub const EC_KEY_EXPLICIT_PARAMS: i32 = 94;
    pub const HOSTNAME_MISMATCH: i32 = 62;
    pub const IP_ADDRESS_MISMATCH: i32 = 64;
    /// Not an OpenSSL code: a feature of the chain this build does not evaluate, so it refuses.
    pub const NOT_EVALUATED: i32 = -1;
}

/// The default `X509_V_FLAG` depth of the Python's context.
const MAX_DEPTH: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyFail {
    pub code: i32,
    /// What `X509_verify_cert_error_string` says (or the host-name sentence the Python builds for a mismatch).
    pub text: String,
}

fn fail(code: i32, text: &str) -> VerifyFail {
    VerifyFail { code, text: text.to_string() }
}

/// What the connection asked for: a DNS name or an address.
#[derive(Clone, Debug)]
pub enum Host {
    Dns(String),
    /// The packed address (4 or 16 bytes) and its text.
    Ip(Vec<u8>, String),
}

impl Host {
    #[must_use]
    pub fn parse(host: &str) -> Host {
        match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) => Host::Ip(a.octets().to_vec(), host.to_string()),
            Ok(std::net::IpAddr::V6(a)) => Host::Ip(a.octets().to_vec(), host.to_string()),
            Err(_) => Host::Dns(host.to_string()),
        }
    }
}

enum Lookup {
    Found(Cert),
    /// Certificates carry the issuer's name but none of them can be the issuer (the authority key identifier names another key): the error that
    /// `X509_check_issued` gave for the last of them.
    Mismatch(i32),
    None,
}

fn check_issued_code(subject: &Cert, issuer: &Cert) -> i32 {
    if let Some(a) = &subject.akid {
        if let (Some(k), Some(s)) = (&a.key_id, &issuer.skid) {
            if k != s {
                return code::AKID_SKID_MISMATCH;
            }
        }
        if a.serial.as_ref().is_some_and(|s| s != &issuer.serial) || a.issuer.as_ref().is_some_and(|n| n != &issuer.issuer_canon) {
            return code::AKID_ISSUER_SERIAL_MISMATCH;
        }
    }
    0
}

/// `x509_check_cert_time`, measured with `openssl verify -attime` on OpenSSL 3.0.2: valid from `notBefore` (that second included) up to `notAfter` (that second
/// EXCLUDED: a certificate is expired AT its notAfter). Accepting that last second would be looser than OpenSSL.
fn valid_at(c: &Cert, now: i64) -> bool {
    c.not_before <= now && now < c.not_after
}

/// `X509_STORE_CTX_get1_issuer`: a trusted certificate that issued `cert`, preferring one that is valid now.
fn trusted_issuer(store: &Store, cert: &Cert, now: i64) -> Lookup {
    let named = store.by_subject(&cert.issuer_canon);
    let mut found: Option<Cert> = None;
    let mut mismatch = 0;
    for cand in named {
        let c = check_issued_code(cert, &cand);
        if c != 0 {
            mismatch = c;
            continue;
        }
        if valid_at(&cand, now) {
            return Lookup::Found(cand);
        }
        found.get_or_insert(cand);
    }
    match found {
        Some(c) => Lookup::Found(c),
        None if mismatch != 0 => Lookup::Mismatch(mismatch),
        None => Lookup::None,
    }
}

/// `lookup_cert_match`: the store's copy of exactly this certificate, if it has one.
fn same_certificate(store: &Store, cert: &Cert) -> Lookup {
    match store.by_subject(&cert.subject_canon).into_iter().find(|c| c.der == cert.der) {
        Some(c) => Lookup::Found(c),
        None => Lookup::None,
    }
}

/// The trust of one certificate of the store for a TLS server (`X509_check_trust(x, X509_TRUST_SSL_SERVER, 0)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    Trusted,
    Rejected,
    Untrusted,
}

const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_ANY_EKU: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

/// `trust_1oidany` and `obj_trust`: a certificate whose `TRUSTED CERTIFICATE` block carries a reject list or a trust list is judged by those lists alone (a reject
/// entry for serverAuth or anyExtendedKeyUsage rejects it; a non-empty trust list that names neither rejects it, and one that names either trusts it); one that
/// carries none is trusted if it is self-signed and otherwise not trusted by itself.
fn trust_of(c: &Cert) -> Trust {
    if let Some(aux) = c.aux.as_ref().filter(|a| !a.trust.is_empty() || !a.reject.is_empty()) {
        let names = |list: &[Vec<u8>]| list.iter().any(|o| o == OID_SERVER_AUTH || o == OID_ANY_EKU);
        if names(&aux.reject) {
            return Trust::Rejected;
        }
        if !aux.trust.is_empty() {
            return if names(&aux.trust) { Trust::Trusted } else { Trust::Rejected };
        }
        return Trust::Untrusted;
    }
    if c.is_self_signed() { Trust::Trusted } else { Trust::Untrusted }
}

/// `check_trust`: over the trusted certificates of the chain in order, the first one explicitly rejected ends the verdict (`certificate rejected`) and the first one
/// trusted ends the search. (A chain that ends at a self-signed certificate with no settings is trusted by the compatibility rule. A chain that ends at a
/// certificate trusted by its settings but not self-signed is one the builder below never makes: iris refuses it, `unable to get issuer certificate`, where OpenSSL
/// accepts it.)
fn check_trust(chain: &[Cert], num_untrusted: usize) -> Result<(), VerifyFail> {
    for c in &chain[num_untrusted.min(chain.len())..] {
        match trust_of(c) {
            Trust::Trusted => return Ok(()),
            Trust::Rejected => return Err(fail(code::CERTIFICATE_REJECTED, "certificate rejected")),
            Trust::Untrusted => {}
        }
    }
    Ok(())
}

/// Build the chain the way `build_chain` does with trusted-first: at each step a trusted issuer first, then (until a trusted certificate has been used)
/// one the server sent. `Ok((chain, untrusted))` ends at a trusted self-signed certificate (`untrusted` of the certificates before it came from the server); the
/// leaf alone is its own anchor only if the store holds it.
fn build_chain(leaf: &Cert, sent: &[Cert], store: &Store, now: i64) -> Result<(Vec<Cert>, usize), VerifyFail> {
    let mut chain = vec![leaf.clone()];
    let mut num_untrusted = 1usize;
    let mut in_store = false;
    loop {
        let cur = chain.last().expect("never empty").clone();
        if chain.len() > MAX_DEPTH {
            return Err(fail(code::CERT_CHAIN_TOO_LONG, "certificate chain too long"));
        }
        let mut pending = 0;
        // A self-signed certificate the server sent is trusted only if the store holds THAT certificate (measured: a store certificate of the same name and
        // another key is not its anchor); anything else is looked up by who issued it.
        let lookup = if !in_store && cur.is_self_signed() { same_certificate(store, &cur) } else { trusted_issuer(store, &cur, now) };
        match lookup {
            Lookup::Found(issuer) => {
                if !in_store && cur.is_self_signed() {
                    // a self-signed certificate the server sent is REPLACED by the trusted one that matches it
                    chain.pop();
                    num_untrusted -= 1;
                }
                let root = issuer.is_self_signed();
                in_store = true;
                chain.push(issuer);
                if root {
                    return Ok((chain, num_untrusted));
                }
                continue;
            }
            Lookup::Mismatch(c) => pending = c,
            Lookup::None => {}
        }
        if in_store {
            // trusted certificates only from here; one that is not a root and has no issuer in the store is an untrusted end
            return Err(fail(code::UNABLE_TO_GET_ISSUER_CERT, "unable to get issuer certificate"));
        }
        if cur.is_self_signed() {
            return Err(if chain.len() == 1 {
                fail(code::DEPTH_ZERO_SELF_SIGNED_CERT, "self-signed certificate")
            } else {
                fail(code::SELF_SIGNED_CERT_IN_CHAIN, "self-signed certificate in certificate chain")
            });
        }
        if let Some(next) = sent.iter().find(|c| cur.issued_by(c) && !chain.iter().any(|x| x.der == c.der)) {
            chain.push(next.clone());
            num_untrusted += 1;
            continue;
        }
        return Err(match pending {
            code::AKID_SKID_MISMATCH => fail(pending, "authority and subject key identifier mismatch"),
            code::AKID_ISSUER_SERIAL_MISMATCH => fail(pending, "authority and issuer serial number mismatch"),
            _ if num_untrusted < chain.len() => fail(code::UNABLE_TO_GET_ISSUER_CERT, "unable to get issuer certificate"),
            _ => fail(code::UNABLE_TO_GET_ISSUER_CERT_LOCALLY, "unable to get local issuer certificate"),
        });
    }
}

/// `check_ca`: 1 for an explicit CA, 3, 4 or 5 for what OpenSSL tolerates in a trust anchor, 0 for no.
fn check_ca(c: &Cert) -> u8 {
    if c.ku_rejects(KU_KEY_CERT_SIGN) {
        return 0;
    }
    if let Some((ca, _)) = c.basic_constraints {
        return u8::from(ca);
    }
    if c.version == 1 && c.is_self_signed() {
        3
    } else if c.key_usage.is_some() {
        4
    } else if c.ns_cert_type.is_some_and(|t| t & 0x07 != 0) {
        5
    } else {
        0
    }
}

/// `check_purpose_ssl_server`: may this certificate be a TLS server's (`ca` false) or a CA of one (`ca` true)? 0 for no.
fn purpose_ssl_server(c: &Cert, ca: bool) -> u8 {
    if c.xku_allows_server == Some(false) {
        return 0;
    }
    if ca {
        let r = check_ca(c);
        if r == 0 {
            return 0;
        }
        // nsCertType, when present and the certificate is only a Netscape CA, must allow an SSL CA
        return if r != 5 || c.ns_cert_type.is_some_and(|t| t & 0x04 != 0) { r } else { 0 };
    }
    if c.ns_cert_type.is_some_and(|t| t & 0x40 == 0) {
        return 0;
    }
    if c.ku_rejects(KU_DIGITAL_SIGNATURE | KU_KEY_ENCIPHERMENT | KU_KEY_AGREEMENT) {
        return 0;
    }
    1
}

fn check_extensions(chain: &[Cert]) -> Result<(), VerifyFail> {
    let num = chain.len();
    let mut plen = 0usize;
    for (i, c) in chain.iter().enumerate() {
        if c.unhandled_critical {
            return Err(fail(code::UNHANDLED_CRITICAL_EXTENSION, "unhandled critical extension"));
        }
        // a proxy certificate is refused unless the caller allowed them, and the frozen Python's context does not (security audit 8)
        if c.is_proxy {
            return Err(fail(code::UNSPECIFIED, "unspecified certificate verification error"));
        }
        let ca = check_ca(c);
        if i > 0 && (ca == 0 || (i + 1 < num && ca != 1)) {
            return Err(fail(code::INVALID_CA, "invalid CA certificate"));
        }
        if purpose_ssl_server(c, i > 0) == 0 {
            return Err(fail(code::INVALID_PURPOSE, "unsupported certificate purpose"));
        }
        // an EC key must name its curve (`check_curve`): explicit parameters, and an implicit CA, are refused (security audit 6)
        if ec_key_without_a_named_curve(c) {
            return Err(fail(code::EC_KEY_EXPLICIT_PARAMS, "Certificate public key has explicit ECC parameters"));
        }
        if i > 1 {
            if let Some((_, Some(max))) = c.basic_constraints {
                if plen > max as usize {
                    return Err(fail(code::PATH_LENGTH_EXCEEDED, "path length constraint exceeded"));
                }
            }
        }
        if i > 0 && c.issuer_canon != c.subject_canon {
            plen += 1;
        }
    }
    Ok(())
}

/// `id-ecPublicKey` whose parameters are anything but a named curve.
fn ec_key_without_a_named_curve(c: &Cert) -> bool {
    const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    match super::der::expect(&c.spki_alg, super::der::OID) {
        Some((oid, params)) if oid == EC_PUBLIC_KEY => params.first() != Some(&super::der::OID),
        _ => false,
    }
}

/// What `check_auth_level` (security level 2, the Python's build on Debian and Ubuntu) refuses that signatures alone would not: an RSA key under 2048
/// bits, and a SHA-1 or MD5 signature on a certificate that is not the anchor.
fn check_strength(chain: &[Cert]) -> Result<(), VerifyFail> {
    let num = chain.len();
    for (i, c) in chain.iter().enumerate() {
        if let Some(bits) = rsa_bits(c) {
            if bits < 2048 {
                return Err(if i == 0 { fail(code::EE_KEY_TOO_SMALL, "EE certificate key too weak") } else { fail(code::CA_KEY_TOO_SMALL, "CA certificate key too weak") });
            }
        }
        if i + 1 < num && weak_digest(&c.sig_alg) {
            return Err(fail(code::CA_MD_TOO_WEAK, "CA signature digest algorithm too weak"));
        }
    }
    Ok(())
}

/// `sha1WithRSAEncryption`, `ecdsa-with-SHA1`, `md5WithRSAEncryption`, `md2WithRSAEncryption`, `dsa-with-sha1`.
fn weak_digest(sig_alg: &[u8]) -> bool {
    const WEAK: &[&[u8]] = &[
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01],
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04],
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x02],
        &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03],
    ];
    super::der::expect(sig_alg, super::der::OID).is_some_and(|(oid, _)| WEAK.contains(&oid))
}

/// The modulus length of an RSA key, in bits.
fn rsa_bits(c: &Cert) -> Option<usize> {
    const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let (oid, _) = super::der::expect(&c.spki_alg, super::der::OID)?;
    if oid != RSA_ENCRYPTION {
        return None;
    }
    let (seq, _) = super::der::expect(&c.spki_key, super::der::SEQUENCE)?;
    let (n, _) = super::der::expect(seq, super::der::INTEGER)?;
    let n = match n.first() {
        Some(0) => &n[1..],
        _ => n,
    };
    let lead = n.first()?;
    Some(n.len() * 8 - lead.leading_zeros() as usize)
}

/// Does `subject`'s signature verify under `issuer`'s key, with one of the provider's algorithms?
fn signature_holds(subject: &Cert, issuer: &Cert, algs: &WebPkiSupportedAlgorithms) -> bool {
    // `X509_verify` refuses a certificate whose signed part names another signature algorithm than the one outside it (security audit 7)
    if subject.inner_sig_alg != subject.sig_alg {
        return false;
    }
    algs.all.iter().any(|a| {
        a.signature_alg_id().as_ref() == subject.sig_alg.as_slice()
            && a.public_key_alg_id().as_ref() == issuer.spki_alg.as_slice()
            && a.verify_signature(&issuer.spki_key, &subject.tbs, &subject.signature).is_ok()
    })
}

/// D-14: is `subject` a certificate `issuer` issued, by name and authority key identifier and by a signature that verifies under `issuer`'s key? (The leaf check of
/// a pinned run asks it of the certificate Chrome used and the certificate of `ca_file` its pin names: the pin is a CA's key as often as the leaf's own.)
#[must_use]
pub fn signed_by(subject: &Cert, issuer: &Cert) -> bool {
    let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    subject.issued_by(issuer) && signature_holds(subject, issuer, &algs)
}

#[derive(PartialEq, Eq)]
enum KeyFamily {
    Rsa,
    Ec,
    Ed25519,
    Ed448,
    Dsa,
}

/// The key type a signature algorithm identifier names (`OBJ_find_sigid_algs`), for the algorithms of certificates in use. RSASSA-PSS is the RSA family.
fn signature_family(sig_alg: &[u8]) -> Option<KeyFamily> {
    let (oid, _) = super::der::expect(sig_alg, super::der::OID)?;
    const RSA_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    if oid.len() == RSA_PREFIX.len() + 1 && oid.starts_with(RSA_PREFIX) && matches!(oid[RSA_PREFIX.len()], 2 | 4 | 5 | 10 | 11 | 12 | 13 | 14) {
        return Some(KeyFamily::Rsa);
    }
    match oid {
        // ecdsa-with-SHA1, and ecdsa-with-SHA224/256/384/512
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 1..=4] => Some(KeyFamily::Ec),
        [0x2b, 0x65, 0x70] => Some(KeyFamily::Ed25519),
        [0x2b, 0x65, 0x71] => Some(KeyFamily::Ed448),
        // dsa-with-sha1, dsa-with-sha224, dsa-with-sha256
        [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03] | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 1 | 2] => Some(KeyFamily::Dsa),
        _ => None,
    }
}

fn key_family(spki_alg: &[u8]) -> Option<KeyFamily> {
    let (oid, _) = super::der::expect(spki_alg, super::der::OID)?;
    match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 | 0x0a] => Some(KeyFamily::Rsa),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => Some(KeyFamily::Ec),
        [0x2b, 0x65, 0x70] => Some(KeyFamily::Ed25519),
        [0x2b, 0x65, 0x71] => Some(KeyFamily::Ed448),
        [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01] => Some(KeyFamily::Dsa),
        _ => None,
    }
}

/// `check_sig_alg_match`: the algorithm the certificate says signed it is one of the key type of the certificate's own key. An algorithm or a key type this build
/// does not know does not fit.
fn signature_algorithm_fits_key(c: &Cert) -> bool {
    matches!((signature_family(&c.inner_sig_alg), key_family(&c.spki_alg)), (Some(a), Some(b)) if a == b)
}

/// `internal_verify`: from the top of the chain down, a signature and then the dates. The top certificate's own signature is not checked
/// (`X509_V_FLAG_CHECK_SS_SIGNATURE` is off) but its dates are.
fn internal_verify(chain: &[Cert], now: i64, algs: &WebPkiSupportedAlgorithms) -> Result<(), VerifyFail> {
    // a certificate that names itself as its issuer is a trust anchor only if the algorithm that signed it fits its own key (`check_sig_alg_match`): a root
    // rolled over to a key of another type, signed by the old one, is not (security audit 10)
    if let Some(top) = chain.last() {
        if top.is_self_signed() && !signature_algorithm_fits_key(top) {
            return Err(fail(code::SIGNATURE_ALGORITHM_MISMATCH, "subject signature algorithm and issuer public key algorithm mismatch"));
        }
    }
    for i in (0..chain.len()).rev() {
        let xs = &chain[i];
        if i + 1 < chain.len() && !signature_holds(xs, &chain[i + 1], algs) {
            return Err(fail(code::CERT_SIGNATURE_FAILURE, "certificate signature failure"));
        }
        if xs.not_before > now {
            return Err(fail(code::CERT_NOT_YET_VALID, "certificate is not yet valid"));
        }
        if xs.not_after <= now {
            return Err(fail(code::CERT_HAS_EXPIRED, "certificate has expired"));
        }
    }
    Ok(())
}

/// `nc_dns`: is `dns` inside the subtree rooted at `base`?
fn nc_dns(dns: &[u8], base: &[u8]) -> bool {
    if base.is_empty() {
        return true;
    }
    if dns.len() < base.len() {
        return false;
    }
    let tail = &dns[dns.len() - base.len()..];
    if dns.len() > base.len() && base[0] != b'.' && dns[dns.len() - base.len() - 1] != b'.' {
        return false;
    }
    tail.eq_ignore_ascii_case(base)
}

/// `nc_email`: is the mailbox inside the subtree (a whole mailbox, a host, or a `.domain` suffix)? A mailbox with no `@` is an unsupported name, which
/// OpenSSL refuses too.
fn nc_email(eml: &[u8], base: &[u8]) -> bool {
    let Some(emlat) = eml.iter().position(|c| *c == b'@') else { return false };
    let baseat = base.iter().position(|c| *c == b'@');
    if baseat.is_none() && base.first() == Some(&b'.') {
        return eml.len() > base.len() && eml[eml.len() - base.len()..].eq_ignore_ascii_case(base);
    }
    let mut host = base;
    if let Some(at) = baseat {
        if at != 0 && (at != emlat || base[..at] != eml[..emlat]) {
            return false;
        }
        host = &base[at + 1..];
    }
    eml[emlat + 1..].eq_ignore_ascii_case(host)
}

/// `nc_ip`: is the address inside the `address/mask` subtree?
fn nc_ip(ip: &[u8], base: &[u8]) -> bool {
    let half = base.len() / 2;
    ip.len() == half && ip.iter().zip(&base[..half]).zip(&base[half..]).all(|((h, b), m)| (h ^ b) & m == 0)
}

/// One name against one constraint set (`nc_match`): excluded subtrees first, then the permitted ones of its type.
fn nc_match(name: &x509::GeneralName, nc: &x509::NameConstraints) -> Result<(), VerifyFail> {
    use x509::{Base, GeneralName};
    let inside = |base: &Base| match (name, base) {
        (GeneralName::Dns(n), Base::Dns(b)) => Some(nc_dns(n, b)),
        (GeneralName::Ip(n), Base::Ip(b)) => Some(nc_ip(n, b)),
        (GeneralName::Email(n), Base::Email(b)) => Some(nc_email(n, b)),
        _ => None,
    };
    for sub in &nc.excluded {
        let Some(is_in) = inside(&sub.base) else { continue };
        if sub.minmax {
            return Err(fail(49, "name constraints minimum and maximum not supported"));
        }
        if is_in {
            return Err(fail(48, "excluded subtree violation"));
        }
    }
    let mut seen = false;
    let mut matched = false;
    for sub in &nc.permitted {
        let Some(is_in) = inside(&sub.base) else { continue };
        if sub.minmax {
            return Err(fail(49, "name constraints minimum and maximum not supported"));
        }
        seen = true;
        matched |= is_in;
    }
    if seen && !matched {
        return Err(fail(47, "permitted subtree violation"));
    }
    Ok(())
}

/// A commonName OpenSSL reads as a DNS name for the name-constraint check: letters, digits, `_`, `-` and `.` (no empty label, no `-` or `.` first), at least one dot.
fn looks_like_a_dns_name(cn: &[u8]) -> bool {
    let mut dots = 0;
    for (i, c) in cn.iter().enumerate() {
        match c {
            c if c.is_ascii_alphanumeric() || *c == b'_' => {}
            b'-' if i > 0 => {}
            b'.' if i > 0 && cn[i - 1] != b'.' => dots += 1,
            _ => return false,
        }
    }
    dots > 0 && cn.last() != Some(&b'.')
}

/// `check_name_constraints`: every certificate (the leaf, and each intermediate that is not self-issued) against the name constraints of every certificate
/// above it, trust anchor included. Only DNS and IP constraints are evaluated; a constraint of another type (an e-mail address, a URI, a directory name) that
/// would apply to a name the certificate has is REFUSED, never passed.
fn check_name_constraints(chain: &[Cert]) -> Result<(), VerifyFail> {
    let num = chain.len();
    for i in (0..num).rev() {
        let x = &chain[i];
        if i > 0 && x.issuer_canon == x.subject_canon {
            continue;
        }
        for j in (i + 1..num).rev() {
            let Some(nc) = &chain[j].name_constraints else { continue };
            let others = || nc.permitted.iter().chain(&nc.excluded);
            // `emailAddress` entries of the SUBJECT are checked as e-mail names before the subjectAltName is (security audit 9); a type other than IA5String is not
            // a name OpenSSL can compare (`unsupported or invalid name syntax`)
            for (ia5, mail) in &x.subject_emails {
                if !ia5 {
                    return Err(fail(53, "unsupported or invalid name syntax"));
                }
                nc_match(&x509::GeneralName::Email(mail.clone()), nc)?;
            }
            for g in &x.san {
                match g {
                    x509::GeneralName::Other(tag) => {
                        if others().any(|s| s.base == x509::Base::Other(*tag)) {
                            return Err(fail(code::NOT_EVALUATED, "a name constraint of a type iris does not evaluate applies to this certificate"));
                        }
                    }
                    g => nc_match(g, nc)?,
                }
            }
            // a directory-name constraint applies to the subject
            if others().any(|s| s.base == x509::Base::Other(0xa4)) && !x.subject_canon.is_empty() {
                return Err(fail(code::NOT_EVALUATED, "a directory-name constraint applies to this certificate, and iris does not evaluate it"));
            }
            // `NAME_CONSTRAINTS_check_CN`, measured on OpenSSL 3.0.2: it is NOT asked of a leaf that names a DNS name in its SAN, nor of a commonName with no
            // dot. The leaf's commonNames are read as DNS names when they look like one.
            if i == 0 && !x.san.iter().any(|g| matches!(g, x509::GeneralName::Dns(_))) {
                for cn in &x.subject_cns {
                    if looks_like_a_dns_name(cn) {
                        nc_match(&x509::GeneralName::Dns(cn.clone()), nc)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// The whole check. `Ok(())` only when the chain ends at a trusted self-signed certificate and every check OpenSSL makes passed.
pub fn verify(leaf: &Cert, sent: &[Cert], store: &Store, host: &Host, now: i64, algs: &WebPkiSupportedAlgorithms) -> Result<(), VerifyFail> {
    let (chain, untrusted) = build_chain(leaf, sent, store, now)?;
    check_trust(&chain, untrusted)?;
    check_extensions(&chain)?;
    check_strength(&chain)?;
    match host {
        Host::Dns(name) => {
            if !x509::host_matches(leaf, name) {
                return Err(VerifyFail { code: code::HOSTNAME_MISMATCH, text: format!("Hostname mismatch, certificate is not valid for '{name}'.") });
            }
        }
        Host::Ip(bytes, text) => {
            if !x509::ip_matches(leaf, bytes) {
                return Err(VerifyFail { code: code::IP_ADDRESS_MISMATCH, text: format!("IP address mismatch, certificate is not valid for '{text}'.") });
            }
        }
    }
    internal_verify(&chain, now, algs)?;
    check_name_constraints(&chain)?;
    Ok(())
}
