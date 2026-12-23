//! The canonical name and its hash (`tls::x509::canon_name`, `tls::store::subject_hash`) against `openssl x509 -subject_hash`, the name OpenSSL files a
//! certificate under in a hashed directory (`SSL_CERT_DIR`). A wrong hash here is a certificate that is not found, or one that is found under a name it
//! should not answer to, so the names are the awkward ones: mixed case, runs of spaces, a PrintableString against a UTF8String of the same text, a
//! multi-valued RDN, an e-mail attribute, characters beyond ASCII.
//!
//! The `openssl` tool is REQUIRED: this test fails, it never skips, without it.

use std::path::PathBuf;
use std::process::Command;

use iris_ritual::tls::store::subject_hash;
use iris_ritual::tls::x509::{self, Cert};

fn openssl(args: &[&str]) -> String {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn temp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("iris-tls-hash-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn make(dir: &std::path::Path, n: usize, subj: &str, mask: &str) -> PathBuf {
    let cert = dir.join(format!("c{n}.pem"));
    // `string_mask` is a configuration setting of `openssl req`, not a flag
    let cnf = dir.join(format!("c{n}.cnf"));
    std::fs::write(&cnf, format!("[req]\ndistinguished_name=dn\nstring_mask={mask}\nprompt=no\n[dn]\n")).unwrap();
    openssl(&["req", "-x509", "-config", cnf.to_str().unwrap(), "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-utf8", "-subj", subj, "-keyout", dir.join(format!("k{n}.pem")).to_str().unwrap(), "-out", cert.to_str().unwrap()]);
    cert
}

#[test]
fn the_subject_hash_is_the_one_openssl_files_a_certificate_under() {
    let dir = temp("names");
    let subjects = [
        "/CN=plain",
        "/CN=Mixed Case Name",
        "/CN=  padded   with   runs of   space  ",
        "/C=US/O=Example Org/OU=Unit/CN=Test  Root CA",
        "/emailAddress=ops@example.test/CN=mail",
        "/CN=\u{c4}\u{d6} \u{fc}nicode \u{4e2d}\u{6587}",
        "/O=Multi+CN=Valued",
        "/CN=a/CN=b",
        "/DC=test/DC=example/CN=dc",
    ];
    let mut compared = 0;
    for (n, subj) in subjects.iter().enumerate() {
        // the same text as a UTF8String and (where openssl may) as the smallest type: both must hash as OpenSSL says
        for mask in ["utf8only", "default"] {
            let cert = make(&dir, n * 2 + usize::from(mask == "default"), subj, mask);
            let want = openssl(&["x509", "-in", cert.to_str().unwrap(), "-noout", "-subject_hash"]);
            let parsed = x509::pem_certs(&std::fs::read_to_string(&cert).unwrap()).expect("our PEM reader takes openssl's output");
            assert_eq!(parsed.len(), 1);
            let got = format!("{:08x}", subject_hash(&parsed[0].subject_canon));
            assert_eq!(got, want, "subject {subj:?} mask {mask}");
            compared += 1;
        }
    }
    assert_eq!(compared, subjects.len() * 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn two_spellings_of_one_name_are_one_name() {
    let dir = temp("spellings");
    let a = make(&dir, 0, "/CN=Foo   BAR", "utf8only");
    let b = make(&dir, 1, "/CN=foo bar", "default");
    let read = |p: &PathBuf| -> Cert { x509::pem_certs(&std::fs::read_to_string(p).unwrap()).unwrap().remove(0) };
    let (ca, cb) = (read(&a), read(&b));
    assert_ne!(ca.subject_der, cb.subject_der, "the encodings differ (a UTF8String against a PrintableString, other case and space)");
    assert_eq!(ca.subject_canon, cb.subject_canon, "X509_NAME_cmp calls them one name");
    let _ = std::fs::remove_dir_all(&dir);
}
