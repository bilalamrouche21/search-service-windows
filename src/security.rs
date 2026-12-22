//! Explicit DACL for the search engine's Named Pipe.
//!
//! A Windows service running as `LocalSystem` creates Named Pipes with a
//! default security descriptor that does not let standard interactive users
//! connect. The pipe is therefore created with this explicit SDDL:
//!
//! ```text
//! D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;BU)
//! ```
//!
//! * `SY` (`NT AUTHORITY\SYSTEM`): `GA` (generic all) — the service account.
//! * `BA` (`BUILTIN\Administrators`): `GA` — diagnostics/administration.
//! * `BU` (`BUILTIN\Users`): `GRGW` (generic read + generic write) — enough for
//!   the CLI client to open the pipe read/write and exchange framed messages.
//!
//! `BUILTIN\Users` is chosen instead of `Everyone` so anonymous and
//! unauthenticated principals are not granted access. Remote pipe clients are
//! already rejected by Tokio's default `PIPE_REJECT_REMOTE_CLIENTS` mode.

use std::ffi::c_void;

use thiserror::Error;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};

/// SDDL used for every Named Pipe instance created by the engine.
pub const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;BU)";

/// Errors while building or formatting a security descriptor.
#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("invalid SDDL security descriptor: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("security descriptor conversion returned an invalid string")]
    InvalidString,
}

/// An owned Win32 security descriptor allocated by
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
///
/// The descriptor is immutable after construction and only read by
/// `CreateNamedPipeW`, so it is safe to share across threads.
#[derive(Debug)]
pub struct PipeSecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

// SAFETY: `raw` is an immutable, self-contained Win32 security descriptor
// allocated by the local memory allocator; `CreateNamedPipeW` only reads it.
unsafe impl Send for PipeSecurityDescriptor {}
unsafe impl Sync for PipeSecurityDescriptor {}

impl PipeSecurityDescriptor {
    /// Build a security descriptor from an SDDL string.
    pub fn from_sddl(sddl: &str) -> Result<Self, SecurityError> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut raw = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated and lives for the duration of the
        // call; `raw` is a valid out-pointer for the allocated descriptor.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut raw,
                None,
            )?;
        }
        if raw.is_invalid() {
            return Err(SecurityError::InvalidString);
        }
        Ok(Self { raw })
    }

    /// Build the default search-engine pipe descriptor ([`PIPE_SDDL`]).
    pub fn pipe_default() -> Result<Self, SecurityError> {
        Self::from_sddl(PIPE_SDDL)
    }

    /// Raw pointer suitable for `SECURITY_ATTRIBUTES::lpSecurityDescriptor`.
    pub fn as_ptr(&self) -> *mut c_void {
        self.raw.0
    }

    /// Build a `SECURITY_ATTRIBUTES` value referencing this descriptor.
    /// The descriptor must outlive every Win32 call that receives these
    /// attributes; `CreateNamedPipeW` copies the descriptor during creation.
    pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.raw.0,
            bInheritHandle: false.into(),
        }
    }

    /// Convert the DACL back to SDDL; useful for diagnostics and tests.
    pub fn to_sddl(&self) -> Result<String, SecurityError> {
        let mut text = PWSTR::null();
        // SAFETY: `self.raw` is a valid descriptor; `text` receives a
        // LocalAlloc-allocated string that must be released with LocalFree.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.raw,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )?;
        }
        let result = unsafe { text.to_string() }.map_err(|_| SecurityError::InvalidString);
        unsafe {
            let _ = LocalFree(Some(HLOCAL(text.0 as *mut c_void)));
        }
        result
    }
}

impl Drop for PipeSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.is_invalid() {
            // SAFETY: the descriptor was allocated by the Win32 security API
            // for this owner and is freed exactly once.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.raw.0)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Find the access mask of the allow ACE for `sid` in a canonical SDDL DACL.
    fn ace_mask_for<'a>(sddl: &'a str, sid: &str) -> Option<&'a str> {
        let suffix = format!(";;;{sid})");
        sddl.split('(')
            .skip(1)
            .find(|ace| ace.ends_with(&suffix))
            .and_then(|ace| ace.strip_prefix("A;;"))
            .and_then(|rest| rest.split(';').next())
    }

    #[test]
    fn default_pipe_sddl_roundtrips_with_expected_aces() {
        let descriptor = PipeSecurityDescriptor::pipe_default().expect("default SDDL");
        let sddl = descriptor.to_sddl().expect("format descriptor");
        assert!(
            matches!(ace_mask_for(&sddl, "SY"), Some("GA" | "FA")),
            "SYSTEM ACE missing: {sddl}"
        );
        assert!(
            matches!(ace_mask_for(&sddl, "BA"), Some("GA" | "FA")),
            "Administrators ACE missing: {sddl}"
        );
        // ConvertStringSecurityDescriptor canonicalizes GRGW to GWGR.
        assert!(
            matches!(
                ace_mask_for(&sddl, "BU"),
                Some("GRGW" | "GWGR" | "0x12019f")
            ),
            "BUILTIN\\Users read/write ACE missing: {sddl}"
        );
        assert!(
            ace_mask_for(&sddl, "WD").is_none(),
            "Everyone must not be granted: {sddl}"
        );

        let attributes = descriptor.security_attributes();
        assert_eq!(
            attributes.nLength,
            std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32
        );
        assert_eq!(attributes.lpSecurityDescriptor, descriptor.as_ptr());
        assert!(!bool::from(attributes.bInheritHandle));
    }

    #[test]
    fn invalid_sddl_is_rejected() {
        let err = PipeSecurityDescriptor::from_sddl("this is not an SDDL string")
            .expect_err("invalid SDDL must fail");
        assert!(matches!(err, SecurityError::Windows(_)));
    }

    #[test]
    fn custom_sddl_is_converted() {
        let descriptor =
            PipeSecurityDescriptor::from_sddl("D:(A;;GA;;;SY)(A;;GRGW;;;BU)").expect("custom SDDL");
        let sddl = descriptor.to_sddl().expect("format descriptor");
        assert!(matches!(ace_mask_for(&sddl, "SY"), Some("GA" | "FA")));
        assert!(matches!(
            ace_mask_for(&sddl, "BU"),
            Some("GRGW" | "GWGR" | "0x12019f")
        ));
    }
}
