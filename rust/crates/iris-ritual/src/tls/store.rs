//! The trust store of the frozen Python's `ssl` context, read the way its OpenSSL reads it.
//!
//! * `ssl.create_default_context()` (no `cafile`) calls `SSL_CTX_set_default_verify_paths`: ONE certificate file (`$SSL_CERT_FILE`, else the compiled-in
//!   `cert.pem`) AND ONE list of hashed directories (`$SSL_CERT_DIR`, else the compiled-in `certs`). Both are read, whatever the other says: an
//!   `SSL_CERT_FILE` that names a pin still leaves the system directory trusted unless `SSL_CERT_DIR` is set too. A file or directory that cannot be
//!   read is ignored, never an error.
//! * `ssl.create_default_context(cafile=F)` (a sandbox's `ca_file`) loads ONLY `F`, as PEM, and refuses a file with no certificate in it.
//!
//! A directory is a HASHED directory: a certificate is found as `<hash>.<n>` where `<hash>` is the lower-case 8-digit hex of the first four bytes
//! (little endian) of the SHA-1 of the subject's canonical encoding. A file in it under any other name is never read, so a mis-named certificate is not
//! trusted (a looser store would trust what OpenSSL does not).

use std::io::Read;
use std::path::{Path, PathBuf};

use super::x509::{self, Cert};

/// The most a trust file may be (a certificate bundle is a few hundred KB; this is the size at which something is not one).
const MAX_STORE_FILE: u64 = 32 * 1024 * 1024;

/// Read a trust file or a directory entry, BOUNDED: only a regular file (a FIFO or a character device such as `/dev/zero`, named by `SSL_CERT_FILE`, would block
/// the read or never end it), and never more than [`MAX_STORE_FILE`] bytes. What is refused reads as a file that cannot be read, which a store ignores: iris trusts
/// nothing from it, where OpenSSL would block on the FIFO (security audit 12).
fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK so that the open of a FIFO with no writer cannot wait either; the metadata of the OPEN descriptor is what is judged, not the path's
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_STORE_FILE {
        return None;
    }
    let mut out = Vec::new();
    file.take(MAX_STORE_FILE + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= MAX_STORE_FILE).then_some(out)
}

/// Where the compiled-in OpenSSL directory is, for the Pythons iris runs beside: the first of these that exists holds `cert.pem` and `certs`. (The real
/// value is a compile-time constant of the Python's libssl, which this binary cannot read: Debian and Ubuntu say `/usr/lib/ssl`.)
const OPENSSL_DIRS: &[&str] = &["/usr/lib/ssl", "/etc/pki/tls", "/etc/ssl", "/usr/local/ssl"];

#[derive(Clone, Debug, Default)]
pub struct Store {
    files: Vec<Cert>,
    dirs: Vec<PathBuf>,
}

/// What makes `ssl.create_default_context(cafile=...)` refuse a file, as the Python's exception TYPE (its text can carry file content).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaFileError {
    /// `OSError` family: the file cannot be read.
    Os(&'static str),
    /// `ssl.SSLError`: it was read and holds no certificate OpenSSL can use.
    Ssl,
}

impl CaFileError {
    #[must_use]
    pub fn type_name(self) -> &'static str {
        match self {
            CaFileError::Os(name) => name,
            CaFileError::Ssl => "SSLError",
        }
    }
}

fn os_type(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::NotFound => "FileNotFoundError",
        std::io::ErrorKind::PermissionDenied => "PermissionError",
        _ if e.raw_os_error() == Some(libc::EISDIR) => "IsADirectoryError",
        _ => "OSError",
    }
}

impl Store {
    /// A store of exactly the certificates in PEM file `path` (`create_default_context(cafile=path)`).
    pub fn from_ca_file(path: &Path) -> Result<Store, CaFileError> {
        let bytes = std::fs::read(path).map_err(|e| CaFileError::Os(os_type(&e)))?;
        let text = String::from_utf8_lossy(&bytes);
        match x509::pem_certs(&text) {
            Ok(certs) if !certs.is_empty() => Ok(Store { files: certs, dirs: Vec::new() }),
            _ => Err(CaFileError::Ssl),
        }
    }

    /// The certificates of a [`Store::from_ca_file`] store, in file order (D-14: the pinned run's browser trusts the one of them its pin names).
    #[must_use]
    pub fn file_certs(&self) -> &[Cert] {
        &self.files
    }

    /// The default store of `ssl.create_default_context()`, from the environment `env` reads (`SSL_CERT_FILE`, `SSL_CERT_DIR`).
    #[must_use]
    pub fn system(env: &dyn Fn(&str) -> Option<String>) -> Store {
        let base = OPENSSL_DIRS.iter().find(|d| Path::new(d).join("certs").is_dir() || Path::new(d).join("cert.pem").is_file()).copied().unwrap_or(OPENSSL_DIRS[0]);
        // an empty value is a value: OpenSSL then loads the file "" and finds nothing, it does not fall back
        let file = env("SSL_CERT_FILE").map_or_else(|| PathBuf::from(base).join("cert.pem"), PathBuf::from);
        let dirs = match env("SSL_CERT_DIR") {
            Some(list) => list.split(':').filter(|d| !d.is_empty()).map(PathBuf::from).collect(),
            None => vec![PathBuf::from(base).join("certs")],
        };
        let files = read_bounded(&file).and_then(|b| x509::pem_certs(&String::from_utf8_lossy(&b)).ok()).unwrap_or_default();
        Store { files, dirs }
    }

    /// Every certificate of the store whose subject is `subject_canon` (the file's, then each directory's `<hash>.<n>` in turn).
    #[must_use]
    pub fn by_subject(&self, subject_canon: &[u8]) -> Vec<Cert> {
        let mut out: Vec<Cert> = self.files.iter().filter(|c| c.subject_canon == subject_canon).cloned().collect();
        if self.dirs.is_empty() {
            return out;
        }
        let hash = subject_hash(subject_canon);
        for dir in &self.dirs {
            for n in 0.. {
                let path = dir.join(format!("{hash:08x}.{n}"));
                let Some(bytes) = read_bounded(&path) else { break };
                // a hashed directory's entries are loaded with `PEM_read_bio_X509_AUX`: the trust and reject lists count after any certificate label
                if let Ok(certs) = x509::pem_certs_with(&String::from_utf8_lossy(&bytes), true) {
                    out.extend(certs.into_iter().filter(|c| c.subject_canon == subject_canon));
                }
            }
        }
        out
    }
}

/// `X509_NAME_hash_ex`: the first four bytes of the SHA-1 of the canonical name, as a little-endian number.
#[must_use]
pub fn subject_hash(subject_canon: &[u8]) -> u32 {
    let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, subject_canon);
    let b = d.as_ref();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security audit 12: a FIFO named by `SSL_CERT_FILE` blocked the read (the frozen Python's `create_default_context()` blocks the same way). A trust file is a
    /// regular file of a bounded size, and anything else reads as a file that cannot be read: a store that trusts nothing from it, in a bounded time.
    #[test]
    fn a_fifo_or_a_device_named_as_the_trust_file_neither_blocks_nor_trusts_anything() {
        let dir = std::env::temp_dir().join(format!("iris-store-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("trust.fifo");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: `mkfifo` of a path this test just chose, in a directory it made.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let file = fifo.to_string_lossy().into_owned();
        std::thread::spawn(move || {
            let env = move |k: &str| match k {
                "SSL_CERT_FILE" => Some(file.clone()),
                "SSL_CERT_DIR" => Some(String::new()),
                _ => None,
            };
            let store = Store::system(&env);
            let _ = tx.send(store.by_subject(b"anything").len());
        });
        let seen = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the read of a FIFO must not block");
        assert_eq!(seen, 0);
        assert!(read_bounded(Path::new("/dev/zero")).is_none(), "a device that never ends is not a trust file");
        assert!(read_bounded(&fifo).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
