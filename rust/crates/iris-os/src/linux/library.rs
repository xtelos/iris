//! A shared library loaded by name, for the one caller that uses a library the binary is not linked to. The handle is never
//! closed: what the library set up stays valid for the life of the process.

use std::ffi::{c_void, CStr};

/// A loaded library.
#[derive(Clone, Copy, Debug)]
pub struct Library(*mut c_void);

impl Library {
    /// Load `name` now, keeping its symbols to itself (`RTLD_NOW | RTLD_LOCAL`).
    ///
    /// # Errors
    /// What the loader says.
    pub fn load(name: &CStr) -> Result<Library, String> {
        // SAFETY: a C string and a documented flag set; the handle is never closed.
        let lib = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            // SAFETY: `dlerror` returns a C string owned by libc or null.
            let why = unsafe { libc::dlerror() };
            return Err(if why.is_null() { "no reason given".to_string() } else { unsafe { CStr::from_ptr(why) }.to_string_lossy().into_owned() });
        }
        Ok(Library(lib))
    }

    /// The address of the exported symbol `name`, `None` when there is none.
    #[must_use]
    pub fn address_of(&self, name: &CStr) -> Option<*mut c_void> {
        // SAFETY: `self.0` is a live handle and `name` a C string.
        let p = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        (!p.is_null()).then_some(p)
    }
}
