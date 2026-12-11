//! nono - Capability-based sandboxing library
//!
//! This library provides OS-level sandboxing using Landlock (Linux) and
//! Seatbelt (macOS) for capability-based filesystem and network isolation.
//!
//! # Overview
//!
//! nono is a pure sandboxing primitive - it provides the mechanism for
//! OS-enforced isolation without imposing any security policy. Clients
//! (CLI tools, language bindings) define their own policies.
//!
//! # Example
//!
//! ```no_run
//! use nono::{CapabilitySet, AccessMode, Sandbox};
//!
//! fn main() -> nono::Result<()> {
//!     // Build capability set - client must add ALL paths, including system paths
//!     let caps = CapabilitySet::new()
//!         // System paths for executables to run
//!         .allow_path("/usr", AccessMode::Read)?
//!         .allow_path("/lib", AccessMode::Read)?
//!         .allow_path("/bin", AccessMode::Read)?
//!         // User paths
//!         .allow_path("/project", AccessMode::ReadWrite)?
//!         .block_network();
//!
//!     // Check platform support
//!     let support = Sandbox::support_info();
//!     if !support.is_supported {
//!         eprintln!("Warning: {}", support.details);
//!     }
//!
//!     // Apply sandbox - this is irreversible
//!     Sandbox::apply_auto(&caps)?;
//!
//!     // Now running sandboxed...
//!     Ok(())
//! }
//! ```
//!
//! # Platform Support
//!
//! - **Linux**: Uses Landlock LSM (kernel 5.13+)
//! - **macOS**: Uses Seatbelt sandbox
//! - **Other platforms**: Returns `UnsupportedPlatform` error

pub mod audit;
#[cfg(any(feature = "sigstore", feature = "system-keyring"))]
pub mod base64;
pub mod broker_path;
pub mod capability;
pub mod diagnostic;
pub mod env_glob;
pub mod error;
pub mod keystore;
pub mod manifest;
pub mod manifest_convert;
pub mod net_filter;
pub mod path;
pub mod query;
pub mod resource;
pub mod sandbox;
pub mod scrub;
pub mod state;
pub mod supervisor;
#[cfg(feature = "sigstore")]
pub mod trust;
pub mod undo;

// Re-exports for convenience
pub use broker_path::{
    path_writable_by, safe_broker_path_for_binary, sanitize_broker_path,
    sanitize_broker_path_for_binary, writable_path_dirs,
};
pub use capability::{
    AccessMode, CapabilitySet, CapabilitySource, CoveringCapabilities, FsCapability, IpcMode,
    NetworkMode, ProcessInfoMode, SignalMode, SocketScope, UnixSocketCapability, UnixSocketMode,
    UnixSocketOp,
};
pub use diagnostic::{
    DenialReason, DenialRecord, IpcDenialRecord, NonoDiagnostic, NonoDiagnosticCode,
    NonoDiagnosticDetail, NonoDiagnosticSeverity, NonoRemediation, SandboxViolation,
    SessionDiagnosticReport, SessionObservationInput, StderrObservationKind, UrlDenialReason,
    UrlDenialRecord, dedupe_denials, filesystem_denials_from_violations, follow_up_diagnostics,
};
pub use env_glob::env_var_glob_matches;
pub use error::{NonoError, Result};
pub use keystore::{
    LoadedSecret, is_apple_password_uri, is_bw_uri, is_env_uri, is_file_uri, is_keyring_uri,
    is_op_uri, load_secret_by_ref, load_secret_file, load_secrets, redact_apple_password_uri,
    redact_bw_uri, redact_file_uri, redact_keyring_uri, redact_op_uri, store_secret_file,
    validate_apple_password_uri, validate_bw_uri, validate_destination_env_var, validate_env_uri,
    validate_file_uri, validate_keyring_uri, validate_op_uri,
};
pub use net_filter::{FilterResult, HostFilter};
pub use path::try_canonicalize;
pub use resource::ResourceLimits;
#[cfg(target_os = "linux")]
pub use sandbox::{
    DetectedAbi, LandlockScopePolicy, MAX_ENFORCED_ABI, MountMask, MountMaskWatch, NamespaceProbe,
    NamespaceProbeStage, NamespaceSpec, PreparedMountMask, SeccompOpts, detect_abi, is_wsl2,
    kernel_abi_version, landlock_scope_policy,
};
pub use sandbox::{Sandbox, SupportInfo};
pub use scrub::{
    ScrubPolicy, ScrubPolicyDiff, scrub_argv, scrub_argv_with_policy, scrub_env_name,
    scrub_env_name_with_policy, scrub_env_value, scrub_env_value_with_policy, scrub_header,
    scrub_header_with_policy, scrub_value, scrub_value_with_policy,
};
pub use state::SandboxState;
pub use supervisor::{
    ApprovalBackend, ApprovalDecision, ApprovalRequest, CapabilityRequest, SupervisorListener,
    SupervisorSocket, UrlOpenRequest,
};
#[cfg(feature = "sigstore")]
pub use trust::{
    Enforcement, IncludePatterns, Publisher, SignerIdentity, TrustPolicy, VerificationOutcome,
    VerificationResult,
};

#[cfg(test)]
mod sigstore_feature_manifest {
    #[test]
    fn sigstore_verify_is_optional_and_on_by_default() {
        let manifest = include_str!("../Cargo.toml");
        let features = manifest.split("[dependencies]").next().unwrap_or("");
        assert!(
            features.contains("default = [\"system-keyring\", \"sigstore\"]"),
            "sigstore must stay a default feature"
        );
        assert!(
            features.contains("\"dep:sigstore-verify\""),
            "the sigstore feature must enable sigstore-verify"
        );
        assert!(
            manifest.contains("sigstore-verify = { workspace = true, optional = true }"),
            "sigstore-verify must be optional"
        );
        assert!(
            manifest.contains(
                "x509-cert = { version = \"0.3\", default-features = false, optional = true }"
            ),
            "x509-cert must be optional"
        );
        assert!(
            manifest
                .contains("der = { version = \"0.8\", default-features = false, optional = true }"),
            "der must be optional"
        );
    }
}
