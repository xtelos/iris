//! D-14 (2026-12-05): THE SANDBOX'S CERTIFICATE IS TRUSTED BY CHROME ITSELF, FOR ONE RUN, THROUGH A PRIVATE NSS DATABASE, in the Rust only.
//!
//! The frozen Python tells Chrome `--ignore-certificate-errors-spki-list=<hash>`. That flag accepts a connection when ANY certificate in the chain the server
//! sends hashes to the pin, and checks the handshake signature against the LEAF's key alone, so a party that holds the PUBLIC pinned certificate appends it to a
//! chain of its own and passes, for any host name (security audit F1 of P8-32, `docs/gotchas/profiles-learn-states.md`). Chrome exposes no per-connection
//! certificate over CDP, so a check made after the fact cannot close it for a later connection (the first build of D-14 bound the document only).
//!
//! A pinned run therefore does not use the flag. It gives the browser a PRIVATE `HOME` inside its own profile directory, builds `$HOME/.pki/nssdb` there and
//! trusts in it the pinned certificate, and Chrome does the checking it always does on EVERY new connection: the chain must end at that certificate, the
//! signatures must verify and the host name must match the certificate. Measured (`docs/gotchas/profiles-learn-states.md`) on the pinned
//! `chrome-headless-shell` 151 with no ignore flag: a chain `[attacker's leaf, pinned certificate]`, a certificate for another host name and a forged chain on a
//! later connection of a page that loaded fine are each refused (`ERR_CERT_AUTHORITY_INVALID`, `ERR_CERT_COMMON_NAME_INVALID`).
//!
//! * **What is trusted:** the certificate of the sandbox's `ca_file` whose SubjectPublicKeyInfo hashes to the sandbox's `spki` (the pin), as `CP,,`: a trust
//!   anchor, or a leaf that is trusted as it stands, so a self-signed certificate that is not a CA (`CA:FALSE`) works too (`C,,` refuses it). The other
//!   certificates of a bundle are not imported, so the pin still names ONE key. A pin that matches none leaves the database EMPTY, and Chrome then refuses
//!   every certificate no public root vouches for: the same `chrome-error` document, `unverified:elsewhere`, the frozen Python gives for a wrong pin. (A
//!   sandbox whose `ca_file` is a CA and whose `spki` names a LEAF it signed is no longer served: the owner accepted that narrowing on 2026-12-06, the pin must
//!   name a certificate that is in `ca_file`.)
//! * **What this does NOT do:** it ADDS the pin and does not take Chrome's compiled-in public roots away (Linux has no switch for that), so a publicly trusted
//!   certificate for the sandbox's name is accepted too. [`crate::sandbox_pin::Check`] closes that for the document and each bounce hop, and says what is left.
//! * **How the database is built:** `certutil` is not on the box, and `libnss3.so` is (Chrome links it), so the database is built with a short sequence of
//!   `libnss3` calls through `dlopen` (`libc`, already a dependency): `NSS_InitReadWrite`, `PK11_InitPin` with an empty password, one
//!   `CERT_NewTempCertificate`, `PK11_ImportCert`, `CERT_DecodeTrustString` and `CERT_ChangeCertTrust` per certificate, `NSS_Shutdown`. The library is NSS's
//!   own and process-global, so the sequence runs under one lock and ends with the shutdown. Without `libnss3` the run is `refused:sandbox`, never run with a
//!   weaker check.
//! * **Where Chrome looks:** an existing `$HOME/.pki/nssdb` directory beats `$XDG_DATA_HOME/pki/nssdb`, so the private `HOME` always has that directory (even
//!   for an empty database): the user's own certificate database is never opened, and a run no longer writes to it (a plain run still does).
//! * **What a private `HOME` must not hide:** per-user fonts and font configuration. `XDG_DATA_HOME`, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` keep pointing at
//!   the user's own directories, and the legacy `~/.fonts`, `~/.fonts.conf` and `~/.fonts.conf.d` that exist are linked into the private `HOME`.
//! * **Removal:** everything lives under the run's `iris-session-*` profile directory, which is removed with it (and by the orphan sweep and the interrupt
//!   job) under the containment rules `ProfileDir` follows; `remove_dir_all` unlinks a symlink and never follows it.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr, CString};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use iris_script::sandboxes::{self, Sandbox};

use crate::tls::store::Store;
use crate::visual::b64_encode;

/// The trust flags of the pinned certificate: a trust anchor, and a leaf trusted as it stands.
const TRUST: &CStr = c"CP,,";

/// What fontconfig reads from the user's `$HOME` besides the XDG places: the legacy font directory and the legacy configuration file and directory
/// (`/etc/fonts/conf.d/50-user.conf` includes the last two).
const LEGACY_FONT_PATHS: [&str; 3] = [".fonts", ".fonts.conf", ".fonts.conf.d"];

/// What a pinned browser is launched with.
#[derive(Debug)]
pub struct Trust {
    /// Variables set on the browser's process over the ones it inherits.
    pub env: Vec<(String, String)>,
    /// The private `HOME` (inside the profile directory).
    pub home: PathBuf,
    /// How many certificates were imported: the ones of `ca_file` that the pin names (none is a pin that matches nothing, and Chrome will accept only a certificate a
    /// public root vouches for, which the leaf check refuses).
    pub imported: usize,
    /// The DER of each of those certificates: the anchors the leaf check of the run ([`crate::sandbox_pin::Check`]) holds the browser's certificate against.
    pub anchors: Vec<Vec<u8>>,
}

/// The SHA-256 of a certificate's SubjectPublicKeyInfo in canonical base64: what a sandbox's `spki` holds.
fn spki_of(spki_der: &[u8]) -> String {
    b64_encode(ring::digest::digest(&ring::digest::SHA256, spki_der).as_ref())
}

/// The DER of every certificate of `ca_file` whose key is the pin, in file order.
///
/// # Errors
/// A sentence when the file cannot be read or holds no certificate (the preflight reads it first and says the same in OpenSSL's words; a file that changed in
/// between is refused here).
fn pinned_certs(sbx: &Sandbox) -> Result<Vec<Vec<u8>>, String> {
    let who = sandboxes::quoted(&format!("{}@{}", sbx.base, sbx.name), 40);
    let store = Store::from_ca_file(Path::new(&sbx.ca_file)).map_err(|why| format!("{who}: ca_file {} is not a usable certificate file ({}), so there is no certificate to trust", sandboxes::quoted(&sbx.ca_file, 120), why.type_name()))?;
    Ok(store.file_certs().iter().filter(|c| spki_of(&c.spki_der) == sbx.spki).map(|c| c.der.clone()).collect())
}

/// The directory `name` made directly inside `parent`, mode 0700, and never one that already exists.
fn make_dir(parent: &Path, name: &str) -> Result<PathBuf, String> {
    let path = parent.join(name);
    std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|e| format!("could not make {}: {e}", path.display()))?;
    Ok(path)
}

/// The directory a variable names when it is an absolute path, else `fallback`.
fn absolute(real: &dyn Fn(&str) -> Option<String>, var: &str, fallback: Option<PathBuf>) -> Option<PathBuf> {
    match real(var) {
        Some(v) if Path::new(&v).is_absolute() => Some(PathBuf::from(v)),
        _ => fallback,
    }
}

/// The variables of a pinned browser: the private `HOME`, and the user's own XDG data, config and cache directories kept where `real` says they are (what the
/// browser would have inherited), so fonts and their configuration are the ones an unpinned run sees.
fn env_for(home: &Path, real: &dyn Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let user_home = real("HOME").filter(|h| Path::new(h).is_absolute()).map(PathBuf::from);
    let mut env = vec![("HOME".to_string(), home.to_string_lossy().into_owned())];
    for (var, below) in [("XDG_DATA_HOME", ".local/share"), ("XDG_CONFIG_HOME", ".config"), ("XDG_CACHE_HOME", ".cache")] {
        if let Some(dir) = absolute(real, var, user_home.as_ref().map(|h| h.join(below))) {
            env.push((var.to_string(), dir.to_string_lossy().into_owned()));
        }
    }
    env
}

/// Build the private `HOME` of a pinned run inside `profile` (the run's own `iris-session-*` directory, which removes it), with the pinned certificate trusted in
/// its `.pki/nssdb`, and say how to launch the browser. `real` reads the environment the browser would have inherited.
///
/// # Errors
/// The sentence of a `refused:sandbox` answer: `ca_file` unusable, a directory that cannot be made, or `libnss3` that cannot build the database. The run is not
/// launched.
pub fn prepare(profile: &Path, sbx: &Sandbox, real: &dyn Fn(&str) -> Option<String>) -> Result<Trust, String> {
    let who = sandboxes::quoted(&format!("{}@{}", sbx.base, sbx.name), 40);
    let certs = pinned_certs(sbx)?;
    let home = make_dir(profile, "home")?;
    let nssdb = make_dir(&make_dir(&home, ".pki")?, "nssdb")?;
    if !certs.is_empty() {
        build(&nssdb, &certs).map_err(|why| format!("{who}: the browser's private certificate store could not be built ({why}), so the run is not made with a weaker check"))?;
    }
    // fontconfig's legacy per-user files are read through `$HOME`, which is private now: link in each of `~/.fonts`, `~/.fonts.conf` and `~/.fonts.conf.d` that
    // exists (a symlink is unlinked, never followed, when the directory goes; the link is made inside the new `home`, never over anything)
    if let Some(user_home) = real("HOME").filter(|h| Path::new(h).is_absolute()).map(PathBuf::from) {
        for name in LEGACY_FONT_PATHS {
            let from = user_home.join(name);
            if from.exists() {
                let _ = std::os::unix::fs::symlink(&from, home.join(name));
            }
        }
    }
    let env = env_for(&home, real);
    Ok(Trust { env, home, imported: certs.len(), anchors: certs })
}

// ---- libnss3 -------------------------------------------------------------------------------------------------------------------------------

/// `SECItem`: `{ SECItemType type; unsigned char *data; unsigned int len; }`, `siBuffer` being 0.
#[repr(C)]
struct SecItem {
    kind: c_int,
    data: *mut u8,
    len: c_uint,
}

/// `CERTCertTrust`: three flag words (ssl, email, object signing).
#[repr(C)]
#[derive(Default)]
struct CertTrust {
    ssl: c_uint,
    email: c_uint,
    signing: c_uint,
}

type Pk = *mut c_void;

struct Nss {
    init_read_write: unsafe extern "C" fn(*const c_char) -> c_int,
    shutdown: unsafe extern "C" fn() -> c_int,
    internal_slot: unsafe extern "C" fn() -> Pk,
    need_user_init: unsafe extern "C" fn(Pk) -> c_int,
    init_pin: unsafe extern "C" fn(Pk, *const c_char, *const c_char) -> c_int,
    free_slot: unsafe extern "C" fn(Pk),
    default_db: unsafe extern "C" fn() -> Pk,
    new_temp_cert: unsafe extern "C" fn(Pk, *mut SecItem, *mut c_char, c_int, c_int) -> Pk,
    import_cert: unsafe extern "C" fn(Pk, Pk, c_ulong, *const c_char, c_int) -> c_int,
    decode_trust: unsafe extern "C" fn(*mut CertTrust, *const c_char) -> c_int,
    change_trust: unsafe extern "C" fn(Pk, Pk, *mut CertTrust) -> c_int,
    destroy_cert: unsafe extern "C" fn(Pk),
}

/// One lookup of an exported symbol. `T` is the function-pointer type the caller wants it as.
///
/// # Safety
/// `lib` is a handle `dlopen` returned and `T` is a function pointer type with the symbol's real signature.
unsafe fn symbol<T>(lib: *mut c_void, name: &CStr) -> Result<T, String> {
    debug_assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
    // SAFETY: `lib` is a live handle and `name` a C string.
    let p = unsafe { libc::dlsym(lib, name.as_ptr()) };
    if p.is_null() {
        return Err(format!("libnss3 has no {}", name.to_string_lossy()));
    }
    // SAFETY: the caller promises `T` is the symbol's function-pointer type, which is pointer sized (asserted above).
    Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
}

impl Nss {
    /// Load `libnss3.so` (the library Chrome itself links) and look up every function the build uses.
    fn load() -> Result<Nss, String> {
        // SAFETY: a C string literal and a documented flag set; the handle is never closed.
        let lib = unsafe { libc::dlopen(c"libnss3.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            // SAFETY: `dlerror` returns a C string owned by libc or null.
            let why = unsafe { libc::dlerror() };
            let why = if why.is_null() { "no reason given".to_string() } else { unsafe { CStr::from_ptr(why) }.to_string_lossy().into_owned() };
            return Err(format!("libnss3.so could not be loaded: {why}"));
        }
        // SAFETY: each type below is the declared C signature of the named NSS function (nss/lib/{nss,pk11wrap,certdb}).
        unsafe {
            Ok(Nss {
                init_read_write: symbol(lib, c"NSS_InitReadWrite")?,
                shutdown: symbol(lib, c"NSS_Shutdown")?,
                internal_slot: symbol(lib, c"PK11_GetInternalKeySlot")?,
                need_user_init: symbol(lib, c"PK11_NeedUserInit")?,
                init_pin: symbol(lib, c"PK11_InitPin")?,
                free_slot: symbol(lib, c"PK11_FreeSlot")?,
                default_db: symbol(lib, c"CERT_GetDefaultCertDB")?,
                new_temp_cert: symbol(lib, c"CERT_NewTempCertificate")?,
                import_cert: symbol(lib, c"PK11_ImportCert")?,
                decode_trust: symbol(lib, c"CERT_DecodeTrustString")?,
                change_trust: symbol(lib, c"CERT_ChangeCertTrust")?,
                destroy_cert: symbol(lib, c"CERT_DestroyCertificate")?,
            })
        }
    }

    /// Import each certificate into the open database and trust it as [`TRUST`].
    ///
    /// # Safety
    /// NSS is initialised on a writable database.
    unsafe fn import(&self, ders: &[Vec<u8>]) -> Result<(), String> {
        // SAFETY: NSS is initialised (the caller's promise); every pointer is one NSS returned, checked, and released before returning.
        unsafe {
            let slot = (self.internal_slot)();
            if slot.is_null() {
                return Err("NSS has no internal key slot".to_string());
            }
            let done = (|| {
                // a new database has no password and must be told so, or Chrome cannot open it for writing
                if (self.need_user_init)(slot) != 0 && (self.init_pin)(slot, c"".as_ptr(), c"".as_ptr()) != 0 {
                    return Err("PK11_InitPin failed".to_string());
                }
                let db = (self.default_db)();
                if db.is_null() {
                    return Err("NSS has no default certificate database".to_string());
                }
                for (i, der) in ders.iter().enumerate() {
                    let len = c_uint::try_from(der.len()).map_err(|_| "a certificate is too long".to_string())?;
                    let mut item = SecItem { kind: 0, data: der.as_ptr().cast_mut(), len };
                    // copyDER = 1: NSS keeps its own copy
                    let cert = (self.new_temp_cert)(db, &mut item, std::ptr::null_mut(), 0, 1);
                    if cert.is_null() {
                        return Err(format!("NSS could not read certificate {i}"));
                    }
                    let nick = CString::new(format!("iris-sandbox-{i}")).map_err(|e| e.to_string())?;
                    let mut trust = CertTrust::default();
                    let ok = (self.import_cert)(slot, cert, 0, nick.as_ptr(), 0) == 0 && (self.decode_trust)(&mut trust, TRUST.as_ptr()) == 0 && (self.change_trust)(db, cert, &mut trust) == 0;
                    (self.destroy_cert)(cert);
                    if !ok {
                        return Err(format!("NSS could not import and trust certificate {i}"));
                    }
                }
                Ok(())
            })();
            (self.free_slot)(slot);
            done
        }
    }
}

/// NSS is initialised once per process and shut down again; two runs of this crate in one process take turns.
static NSS_LOCK: Mutex<()> = Mutex::new(());

/// Create the NSS database in directory `nssdb` (`cert9.db`, `key4.db`, `pkcs11.txt`) trusting each certificate of `ders`, as `certutil -N --empty-password` and
/// `certutil -A -t "CP,,"` would.
///
/// # Errors
/// What went wrong, in a sentence: the library, an NSS call, or a shutdown that did not complete (a database that may not be flushed is not used).
pub fn build(nssdb: &Path, ders: &[Vec<u8>]) -> Result<(), String> {
    let _turn = NSS_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let nss = Nss::load()?;
    let dir = CString::new(format!("sql:{}", nssdb.display())).map_err(|_| "the directory name holds a NUL".to_string())?;
    // SAFETY: a C string that outlives the call.
    if unsafe { (nss.init_read_write)(dir.as_ptr()) } != 0 {
        return Err("NSS_InitReadWrite failed".to_string());
    }
    // SAFETY: NSS was just initialised on a writable directory.
    let done = unsafe { nss.import(ders) };
    // SAFETY: every object `import` took was released; the shutdown writes the database out.
    let shut = unsafe { (nss.shutdown)() };
    done?;
    if shut != 0 {
        return Err("NSS_Shutdown reported that the database was not closed cleanly".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_string())
    }

    #[test]
    fn the_private_home_is_set_and_the_users_own_xdg_directories_are_kept() {
        let env = env_for(Path::new("/p/home"), &real(&[("HOME", "/home/u")]));
        assert_eq!(
            env,
            vec![
                ("HOME".to_string(), "/p/home".to_string()),
                ("XDG_DATA_HOME".to_string(), "/home/u/.local/share".to_string()),
                ("XDG_CONFIG_HOME".to_string(), "/home/u/.config".to_string()),
                ("XDG_CACHE_HOME".to_string(), "/home/u/.cache".to_string()),
            ]
        );
        // a variable that is set and absolute wins; a relative one is ignored (as the XDG rule says)
        let env = env_for(Path::new("/p/home"), &real(&[("HOME", "/home/u"), ("XDG_DATA_HOME", "/data"), ("XDG_CACHE_HOME", "rel")]));
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("XDG_DATA_HOME"), Some("/data"));
        assert_eq!(get("XDG_CACHE_HOME"), Some("/home/u/.cache"));
        // no HOME and no XDG variable: nothing to keep, and nothing invented
        let env = env_for(Path::new("/p/home"), &real(&[]));
        assert_eq!(env, vec![("HOME".to_string(), "/p/home".to_string())]);
    }

    #[test]
    fn a_pin_names_the_certificates_of_ca_file_that_hash_to_it_and_no_others() {
        // two certificates in one file: only the one whose key is the pin is a candidate
        let dir = std::env::temp_dir().join(format!("iris-trust-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("two.pem");
        std::fs::write(&file, concat!(include_str!("../tests/data/sandbox_trust_a.pem"), include_str!("../tests/data/sandbox_trust_b.pem"))).unwrap();
        let store = Store::from_ca_file(&file).unwrap();
        assert_eq!(store.file_certs().len(), 2);
        let pin_b = spki_of(&store.file_certs()[1].spki_der);
        let mk = |spki: &str| Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: 9443, connect: "127.0.0.1".into(), ca_file: file.to_string_lossy().into_owned(), spki: spki.to_string() };
        let got = pinned_certs(&mk(&pin_b)).unwrap();
        assert_eq!(got, vec![store.file_certs()[1].der.clone()]);
        assert!(pinned_certs(&mk(&("A".repeat(43) + "="))).unwrap().is_empty(), "a pin that matches nothing trusts nothing");
        let missing = Sandbox { ca_file: "/nonexistent/ca.pem".into(), ..mk(&pin_b) };
        assert!(pinned_certs(&missing).unwrap_err().contains("not a usable certificate file"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
