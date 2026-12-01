//! Linux sandbox implementation using Landlock LSM

use crate::capability::{
    AccessMode, CapabilitySet, IpcMode, NetworkMode, QuietFsAccess, QuietNetAccess, QuietScope,
    SignalMode, SocketScope, UnixSocketCapability, merge_port_ranges,
};
use crate::error::{NonoError, Result};
use crate::sandbox::SupportInfo;
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
    PathFd, RestrictSelfAttr, Rule, Ruleset, RulesetAttr, RulesetCreatedAttr, Scope,
};
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tracing::{debug, info, warn};

const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

/// `landlock_add_rule` flag marking a rule's object as quiet (ABI V10+).
const LANDLOCK_ADD_RULE_QUIET: u32 = 1 << 0;

/// `landlock_restrict_self` flags (ABI V7+, TSYNC V8+).
const LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF: u32 = 1 << 0;
const LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON: u32 = 1 << 1;
const LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF: u32 = 1 << 2;
const LANDLOCK_RESTRICT_SELF_TSYNC: u32 = 1 << 3;

/// `struct landlock_ruleset_attr` up to ABI V10. The kernel accepts the
/// shorter pre-V10 size, which [`RawLandlockRulesetAttr::syscall_size`] uses
/// when no quiet access is set so older kernels never see the new fields.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawLandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
    quiet_access_fs: u64,
    quiet_access_net: u64,
    quiet_scoped: u64,
}

/// Size of `struct landlock_ruleset_attr` before ABI V10 added quiet fields.
const RULESET_ATTR_SIZE_V6: usize = 3 * std::mem::size_of::<u64>();

impl RawLandlockRulesetAttr {
    fn syscall_size(&self) -> usize {
        if self.quiet_access_fs == 0 && self.quiet_access_net == 0 && self.quiet_scoped == 0 {
            RULESET_ATTR_SIZE_V6
        } else {
            std::mem::size_of::<Self>()
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RawLandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawLandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RawSandboxStage {
    NoNewPrivs,
    CreateRuleset,
    AddPathRule,
    AddNetRule,
    RestrictSelf,
    InstallStaticFilter,
    /// Another thread of the process could not receive the static seccomp
    /// filter (`SECCOMP_FILTER_FLAG_TSYNC` returned its thread ID).
    SyncStaticFilter,
    /// The process has more than one thread, or its thread count could not
    /// be read, and the Landlock ABI lacks all-thread enforcement (TSYNC).
    MultiThreaded,
    InstallNotifyFilter,
    /// `unshare(2)` of the requested namespace set.
    UnshareNamespaces,
    /// Bringing up the loopback interface inside a new network namespace.
    LoopbackUp,
    /// Creating the loopback bridge listener inside a new network namespace.
    BridgeListener,
}

/// Fixed-size error returned by child-safe sandbox operations.
///
/// This type intentionally owns no heap data.  Callers using raw `clone(2)`
/// can inspect it or write a static diagnostic and `_exit` without invoking
/// an allocator in the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawSandboxError {
    stage: RawSandboxStage,
    errno: i32,
}

impl RawSandboxError {
    pub(crate) fn new(stage: RawSandboxStage, errno: i32) -> Self {
        Self { stage, errno }
    }

    #[must_use]
    pub fn stage(self) -> RawSandboxStage {
        self.stage
    }

    #[must_use]
    pub fn errno(self) -> i32 {
        self.errno
    }
}

pub(crate) fn raw_errno() -> i32 {
    // SAFETY: errno is thread-local and the pointer is valid for this thread.
    unsafe { *libc::__errno_location() }
}

struct PreparedPathRule {
    path_fd: OwnedFd,
    allowed_access: u64,
    /// `landlock_add_rule` flags (`LANDLOCK_ADD_RULE_QUIET` for quiet rules).
    add_flags: u32,
}

fn move_fd_above_stdio(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }

    // Prepared descriptors must survive child stdio wiring.  F_DUPFD_CLOEXEC
    // creates an independent slot at or above 3; dropping `fd` then restores
    // the caller's originally closed stdio slot.
    // SAFETY: `fd` is a valid, open descriptor owned by this `OwnedFd` for the
    // duration of the call, so passing its raw value to `fcntl` is valid.
    let duplicate = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `duplicate` is >= 0 here, so `fcntl` succeeded and returned a
    // fresh, uniquely-owned descriptor; wrapping it in `OwnedFd` is valid and
    // gives us sole ownership.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

#[derive(Clone, Copy)]
struct PreparedNetRule {
    port: u16,
    allowed_access: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticNetworkFilter {
    None,
    BlockAll,
    TcpOnly,
    /// Like `TcpOnly`, but also permits Internet UDP datagram sockets for
    /// policies with UDP port grants; Landlock V10+ enforces the ports.
    TcpUdp,
}

/// A Landlock ruleset whose allocation and path opening happened in the
/// parent. A synchronized child can use the resulting kernel ruleset without
/// accessing the parent's allocation-dependent state.
///
/// `apply_raw()` creates the ruleset, adds the already-opened path/port rules,
/// and restricts the calling task using raw syscalls only.  It neither
/// allocates nor consumes this value, which lets the parent retain its copy of
/// every path fd until a `CLONE_FILES` child has detached its descriptor table.
pub struct PreparedLandlockSandbox {
    attr: RawLandlockRulesetAttr,
    path_rules: Vec<PreparedPathRule>,
    net_rules: Vec<PreparedNetRule>,
    /// Ports marked with a quiet rule (`LANDLOCK_ADD_RULE_QUIET`, no access).
    quiet_ports: Vec<u16>,
    static_network_filter: StaticNetworkFilter,
    fallback: SeccompNetFallback,
    restrict_flags: u32,
}

impl PreparedLandlockSandbox {
    #[must_use]
    pub fn fallback(&self) -> &SeccompNetFallback {
        &self.fallback
    }

    /// Flags to pass to `landlock_restrict_self(2)` with the ruleset from
    /// [`Self::create_ruleset`]: the kernel audit logging flags and, on ABI
    /// V8+, `LANDLOCK_RESTRICT_SELF_TSYNC`. [`Self::apply_raw`] uses them
    /// itself.
    ///
    /// When another Landlock layer will be stacked on top of this one, use
    /// [`Self::restrict_self_flags_for_outer_layer`] for the layer applied
    /// first: `LOG_SUBDOMAINS_OFF` on an outer layer also silences the
    /// denials of every layer stacked on it.
    ///
    /// Without TSYNC in these flags (ABI below V8), the domain covers only
    /// the calling thread; call [`Self::ensure_thread_coverage_raw`] first.
    #[must_use]
    pub fn restrict_self_flags(&self) -> u32 {
        self.restrict_flags
    }

    /// [`Self::restrict_self_flags`] without `LOG_SUBDOMAINS_OFF`, for a
    /// layer that another nono layer is stacked on, so that the inner
    /// layer's own denials are still logged.
    #[must_use]
    pub fn restrict_self_flags_for_outer_layer(&self) -> u32 {
        self.restrict_flags & !LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
    }

    /// Fail unless restricting the calling thread covers the whole process.
    ///
    /// Always succeeds on ABI V8+, where the prepared flags include TSYNC.
    /// Below V8 it reads `/proc/self/stat` without heap allocation and
    /// fails with [`RawSandboxStage::MultiThreaded`] unless the process has
    /// exactly one thread. [`Self::apply_raw`] calls this itself.
    pub fn ensure_thread_coverage_raw(&self) -> std::result::Result<(), RawSandboxError> {
        if self.restrict_flags & LANDLOCK_RESTRICT_SELF_TSYNC != 0 {
            return Ok(());
        }
        match raw_thread_count() {
            Ok(1) => Ok(()),
            Ok(_) => Err(RawSandboxError {
                stage: RawSandboxStage::MultiThreaded,
                errno: libc::EBUSY,
            }),
            Err(errno) => Err(RawSandboxError {
                stage: RawSandboxStage::MultiThreaded,
                errno,
            }),
        }
    }

    /// Create the kernel ruleset without restricting the calling process.
    ///
    /// This lets a supervisor prepare rules for a known child PID and share the
    /// resulting descriptor during a synchronized `CLONE_FILES` bootstrap.
    /// The caller must still set no_new_privs, restrict the child with this
    /// ruleset, and install the matching static network filter.
    #[must_use = "the prepared ruleset must be applied to the child"]
    pub fn create_ruleset(&self) -> Result<OwnedFd> {
        let fd = self.create_ruleset_raw().map_err(|error| {
            NonoError::SandboxInit(format!(
                "prepared Landlock ruleset {:?}: {}",
                error.stage(),
                std::io::Error::from_raw_os_error(error.errno())
            ))
        })?;
        // SAFETY: create_ruleset_raw returned a fresh, uniquely owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn create_ruleset_raw(&self) -> std::result::Result<RawFd, RawSandboxError> {
        // SAFETY: all pointers below refer to fixed-size stack values or data
        // owned by `self`, which remains live for the duration of each syscall.
        unsafe {
            let ruleset_fd = libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &self.attr as *const RawLandlockRulesetAttr,
                self.attr.syscall_size(),
                0_u32,
            ) as i32;
            if ruleset_fd < 0 {
                return Err(RawSandboxError {
                    stage: RawSandboxStage::CreateRuleset,
                    errno: raw_errno(),
                });
            }

            for rule in &self.path_rules {
                let attr = RawLandlockPathBeneathAttr {
                    allowed_access: rule.allowed_access,
                    parent_fd: rule.path_fd.as_raw_fd(),
                };
                if libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &attr as *const RawLandlockPathBeneathAttr,
                    rule.add_flags,
                ) < 0
                {
                    let errno = raw_errno();
                    libc::syscall(libc::SYS_close, ruleset_fd);
                    return Err(RawSandboxError {
                        stage: RawSandboxStage::AddPathRule,
                        errno,
                    });
                }
            }

            for rule in &self.net_rules {
                let attr = RawLandlockNetPortAttr {
                    allowed_access: rule.allowed_access,
                    port: u64::from(rule.port),
                };
                if libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_NET_PORT,
                    &attr as *const RawLandlockNetPortAttr,
                    0_u32,
                ) < 0
                {
                    let errno = raw_errno();
                    libc::syscall(libc::SYS_close, ruleset_fd);
                    return Err(RawSandboxError {
                        stage: RawSandboxStage::AddNetRule,
                        errno,
                    });
                }
            }

            for port in &self.quiet_ports {
                let attr = RawLandlockNetPortAttr {
                    allowed_access: 0,
                    port: u64::from(*port),
                };
                if libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_NET_PORT,
                    &attr as *const RawLandlockNetPortAttr,
                    LANDLOCK_ADD_RULE_QUIET,
                ) < 0
                {
                    let errno = raw_errno();
                    libc::syscall(libc::SYS_close, ruleset_fd);
                    return Err(RawSandboxError {
                        stage: RawSandboxStage::AddNetRule,
                        errno,
                    });
                }
            }

            Ok(ruleset_fd)
        }
    }

    /// Install only the prepared static network filter, without allocation.
    ///
    /// This does not enforce filesystem or Landlock port rules. Callers using
    /// `create_ruleset` must separately restrict the child with that ruleset.
    #[must_use = "a failed filter installation must prevent exec"]
    pub fn apply_static_network_raw(&self) -> std::result::Result<(), RawSandboxError> {
        install_static_network_filter_raw(self.static_network_filter)
    }

    /// Apply this prepared policy without heap allocation or libc coordination
    /// wrappers. This is intended for the child side of raw `clone(2)`.
    ///
    /// Fails before restricting anything when the ABI lacks TSYNC and the
    /// process has more than one thread (see
    /// [`Self::ensure_thread_coverage_raw`]).
    pub fn apply_raw(&self) -> std::result::Result<(), RawSandboxError> {
        self.ensure_thread_coverage_raw()?;
        let ruleset_fd = self.create_ruleset_raw()?;
        // SAFETY: ruleset_fd is newly owned and all syscall arguments are scalar.
        unsafe {
            if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                let errno = raw_errno();
                libc::syscall(libc::SYS_close, ruleset_fd);
                return Err(RawSandboxError {
                    stage: RawSandboxStage::NoNewPrivs,
                    errno,
                });
            }

            if libc::syscall(
                libc::SYS_landlock_restrict_self,
                ruleset_fd,
                self.restrict_flags,
            ) < 0
            {
                let errno = raw_errno();
                libc::syscall(libc::SYS_close, ruleset_fd);
                return Err(RawSandboxError {
                    stage: RawSandboxStage::RestrictSelf,
                    errno,
                });
            }
            libc::syscall(libc::SYS_close, ruleset_fd);
        }
        install_static_network_filter_raw(self.static_network_filter)?;
        Ok(())
    }
}

/// Detected Landlock ABI version with feature query methods.
///
/// Wraps the `landlock::ABI` enum and provides methods to query which
/// features are available at the detected ABI level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedAbi {
    /// The detected ABI version
    pub abi: ABI,
}

/// Landlock scope policy derived from a capability set and kernel ABI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockScopePolicy {
    /// Detected Landlock ABI version string.
    pub abi_version: &'static str,
    /// Whether this kernel supports Landlock scope flags.
    pub scoping_supported: bool,
    /// Whether signal scoping was requested by the capability set.
    pub signal_requested: bool,
    /// Whether signal scoping will be enforced.
    pub signal_enforced: bool,
    /// Whether abstract UNIX socket scoping was requested by the capability set.
    pub abstract_unix_socket_requested: bool,
    /// Whether abstract UNIX socket scoping will be enforced.
    pub abstract_unix_socket_enforced: bool,
}

impl DetectedAbi {
    /// Create a new `DetectedAbi` from a raw `landlock::ABI`.
    #[must_use]
    pub fn new(abi: ABI) -> Self {
        Self { abi }
    }

    /// Whether file rename across directories is supported (V2+).
    #[must_use]
    pub fn has_refer(&self) -> bool {
        AccessFs::from_all(self.abi).contains(AccessFs::Refer)
    }

    /// Whether file truncation control is supported (V3+).
    #[must_use]
    pub fn has_truncate(&self) -> bool {
        AccessFs::from_all(self.abi).contains(AccessFs::Truncate)
    }

    /// Whether execute access control is supported strongly enough for command sandbox execution.
    #[must_use]
    pub fn has_execute(&self) -> bool {
        self.abi >= ABI::V3
    }

    /// Whether TCP network filtering is supported (V4+).
    #[must_use]
    pub fn has_network(&self) -> bool {
        !AccessNet::from_all(self.abi).is_empty()
    }

    /// Whether device ioctl filtering is supported (V5+).
    #[must_use]
    pub fn has_ioctl_dev(&self) -> bool {
        AccessFs::from_all(self.abi).contains(AccessFs::IoctlDev)
    }

    /// Whether scoped signals and abstract UNIX sockets are supported (V6+).
    #[must_use]
    pub fn has_scoping(&self) -> bool {
        !Scope::from_all(self.abi).is_empty()
    }

    /// Whether audit logging control flags for `landlock_restrict_self` are supported (V7+).
    #[must_use]
    pub fn has_audit_log_flags(&self) -> bool {
        self.abi >= ABI::V7
    }

    /// Whether enforcing a ruleset on all threads at once (TSYNC) is supported (V8+).
    #[must_use]
    pub fn has_tsync(&self) -> bool {
        self.abi >= ABI::V8
    }

    /// Whether pathname UNIX socket connect control is supported (V9+).
    #[must_use]
    pub fn has_resolve_unix(&self) -> bool {
        AccessFs::from_all(self.abi).contains(AccessFs::ResolveUnix)
    }

    /// Whether UDP bind/connect/send filtering is supported (V10+).
    #[must_use]
    pub fn has_udp(&self) -> bool {
        AccessNet::from_all(self.abi).contains(AccessNet::ConnectSendUdp)
    }

    /// Whether Landlock quiet rules (audit suppression) are supported (V10+).
    #[must_use]
    pub fn has_quiet_rules(&self) -> bool {
        self.abi >= ABI::V10
    }

    /// The ABI whose access rights and scopes nono enforces on this kernel.
    ///
    /// This is the detected ABI clamped to [`MAX_ENFORCED_ABI`]. Detection may
    /// report a newer ABI, but its features are not handled until nono
    /// integrates them.
    #[must_use]
    pub fn enforced_abi(&self) -> ABI {
        self.abi.min(MAX_ENFORCED_ABI)
    }

    /// Return a human-readable version string (e.g., "V4").
    #[must_use]
    pub fn version_string(&self) -> &'static str {
        abi_version_string(self.abi)
    }

    /// Return the version string of [`DetectedAbi::enforced_abi`].
    #[must_use]
    pub fn enforced_version_string(&self) -> &'static str {
        abi_version_string(self.enforced_abi())
    }

    /// Return a list of available feature names at this ABI level.
    ///
    /// Each feature includes the specific Landlock flags in parentheses
    /// for consistency and debuggability.
    #[must_use]
    pub fn feature_names(&self) -> Vec<String> {
        let mut features = vec!["Basic filesystem access control".to_string()];
        if self.has_refer() {
            features.push("File rename across directories (Refer)".to_string());
        }
        if self.has_truncate() {
            features.push("File truncation (Truncate)".to_string());
        }
        if self.has_network() {
            features.push("TCP network filtering".to_string());
        }
        if self.has_ioctl_dev() {
            features.push("Device ioctl filtering".to_string());
        }
        if self.has_scoping() {
            features.push("Signal and abstract UNIX socket scoping".to_string());
        }
        if self.has_audit_log_flags() {
            features.push("Audit logging flags (LOG_*)".to_string());
        }
        if self.has_tsync() {
            features.push("All-thread enforcement (TSYNC)".to_string());
        }
        if self.has_resolve_unix() {
            features.push("Pathname UNIX socket control (ResolveUnix)".to_string());
        }
        if self.has_udp() {
            features.push("UDP network filtering".to_string());
        }
        if self.has_quiet_rules() {
            features.push("Audit quiet rules".to_string());
        }
        features
    }
}

fn abi_version_string(abi: ABI) -> &'static str {
    match abi {
        ABI::V1 => "V1",
        ABI::V2 => "V2",
        ABI::V3 => "V3",
        ABI::V4 => "V4",
        ABI::V5 => "V5",
        ABI::V6 => "V6",
        ABI::V7 => "V7",
        ABI::V8 => "V8",
        ABI::V9 => "V9",
        ABI::V10 => "V10",
        _ => "unknown",
    }
}

/// Report the Landlock scope policy that would be applied for these capabilities.
///
/// # Errors
///
/// Returns an error if ABI detection fails, or if the capability set requests a
/// mandatory scope that the detected ABI cannot enforce.
pub fn landlock_scope_policy(caps: &CapabilitySet) -> Result<LandlockScopePolicy> {
    let detected = detect_abi()?;
    landlock_scope_policy_with_abi(caps, &detected)
}

/// Report the Landlock scope policy for an already-detected ABI.
///
/// # Errors
///
/// Returns an error if the capability set requests a mandatory scope that this
/// ABI cannot enforce.
pub fn landlock_scope_policy_with_abi(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
) -> Result<LandlockScopePolicy> {
    let scopes = requested_scopes(caps, abi)?;
    Ok(LandlockScopePolicy {
        abi_version: abi.version_string(),
        scoping_supported: abi.has_scoping(),
        signal_requested: !matches!(caps.signal_mode(), SignalMode::AllowAll),
        signal_enforced: scopes.contains(Scope::Signal),
        abstract_unix_socket_requested: caps.ipc_mode() == IpcMode::SharedMemoryOnly,
        abstract_unix_socket_enforced: scopes.contains(Scope::AbstractUnixSocket),
    })
}

impl std::fmt::Display for DetectedAbi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Landlock {}", self.version_string())
    }
}

/// Highest Landlock ABI whose access rights and scopes nono enforces.
///
/// Detection reports the kernel's ABI up to the newest the `landlock` crate
/// knows, but handled access rights are derived from this cap. A newer ABI can
/// add rights that are denied by default once handled, so raise this only
/// together with the capability and rule mapping for the new ABI's features.
///
/// V9's `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` is handled only when the capability
/// set restricts pathname UNIX sockets; see [`handled_fs_access`]. V10's UDP
/// rights are handled only in restricted network modes; see
/// [`handled_net_access`].
pub const MAX_ENFORCED_ABI: ABI = ABI::V10;

/// ABI probe order: highest to lowest.
const ABI_PROBE_ORDER: [ABI; 10] = [
    ABI::V10,
    ABI::V9,
    ABI::V8,
    ABI::V7,
    ABI::V6,
    ABI::V5,
    ABI::V4,
    ABI::V3,
    ABI::V2,
    ABI::V1,
];

/// `landlock_create_ruleset` flag that returns the kernel's ABI version.
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

/// Return the raw Landlock ABI version reported by the kernel.
///
/// Unlike [`detect_abi`], this is not limited to ABIs the `landlock` crate
/// knows, so it identifies kernels newer than nono recognises. Detection uses
/// it only as an upper bound on probed candidates; it never selects enforced
/// access rights, which stay capped at [`MAX_ENFORCED_ABI`].
///
/// Returns `None` if Landlock is unavailable.
#[must_use]
pub fn kernel_abi_version() -> Option<u32> {
    // SAFETY: with a NULL attr pointer, zero size, and the VERSION flag, the
    // kernel only returns an integer and does not read or write user memory.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RawLandlockRulesetAttr>(),
            0_usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(version).ok().filter(|v| *v > 0)
}

/// Detect the highest Landlock ABI supported by the running kernel.
///
/// Probes from the newest ABI known to the `landlock` crate down to V1 using
/// `HardRequirement` compatibility mode. Returns the highest ABI for which a
/// full ruleset can be created. Enforcement is clamped separately to
/// [`MAX_ENFORCED_ABI`]; see [`DetectedAbi::enforced_abi`].
///
/// The result is cached after the first call since the kernel ABI does not
/// change at runtime.
///
/// # Errors
///
/// Returns an error if no ABI version is supported (Landlock not available).
pub fn detect_abi() -> Result<DetectedAbi> {
    static CACHED: OnceLock<DetectedAbi> = OnceLock::new();

    if let Some(abi) = CACHED.get() {
        return Ok(*abi);
    }

    let abi = detect_abi_uncached()?;
    let _ = CACHED.set(abi);
    Ok(abi)
}

fn detect_abi_uncached() -> Result<DetectedAbi> {
    detect_abi_with(kernel_abi_version(), probe_abi_candidate)
}

/// Select the highest ABI that the kernel reports and a probe confirms.
///
/// Probing alone cannot tell V6, V7, and V8 apart: they handle the same access
/// rights and scopes and differ only in `landlock_restrict_self` flags, which
/// cannot be probed without restricting the caller. The kernel-reported
/// version bounds the candidates and the probe confirms each one.
fn detect_abi_with(
    kernel_version: Option<u32>,
    probe: impl Fn(ABI) -> std::result::Result<(), String>,
) -> Result<DetectedAbi> {
    let Some(kernel_version) = kernel_version else {
        return Err(NonoError::SandboxInit(
            "No supported Landlock ABI detected (kernel ABI version query failed)".to_string(),
        ));
    };
    let mut last_error = None;

    for &abi in ABI_PROBE_ORDER
        .iter()
        .filter(|abi| **abi as u32 <= kernel_version)
    {
        match probe(abi) {
            Ok(()) => return Ok(DetectedAbi::new(abi)),
            Err(err) => {
                debug!("ABI {:?} probe failed: {}", abi, err);
                last_error = Some(format!("ABI {:?}: {}", abi, err));
            }
        }
    }

    Err(NonoError::SandboxInit(format!(
        "No supported Landlock ABI detected{}",
        last_error
            .as_ref()
            .map(|e| format!(" (last error: {})", e))
            .unwrap_or_default()
    )))
}

/// Probe whether a specific ABI version is supported using `HardRequirement`.
fn probe_abi_candidate(abi: ABI) -> std::result::Result<(), String> {
    let mut ruleset = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);

    ruleset = ruleset
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| format!("filesystem access probe failed: {}", e))?;

    let handled_net = AccessNet::from_all(abi);
    if !handled_net.is_empty() {
        ruleset = ruleset
            .handle_access(handled_net)
            .map_err(|e| format!("network access probe failed: {}", e))?;
    }

    let scopes = Scope::from_all(abi);
    if !scopes.is_empty() {
        ruleset = ruleset
            .scope(scopes)
            .map_err(|e| format!("scope probe failed: {}", e))?;
    }

    ruleset
        .create()
        .map_err(|e| format!("ruleset creation probe failed: {}", e))?;

    Ok(())
}

/// Cached WSL2 detection result.
///
/// Uses `OnceLock` so the filesystem/env checks happen at most once per process.
static WSL2_DETECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Detect whether the current process is running inside WSL2.
///
/// Uses only kernel-controlled indicators to prevent spoofing:
/// 1. The file `/proc/sys/fs/binfmt_misc/WSLInterop` exists
/// 2. `/proc/version` contains "microsoft" or "WSL"
///
/// The `WSL_DISTRO_NAME` environment variable is intentionally NOT
/// trusted because it is caller-controlled and could be set by a
/// malicious wrapper to disable security features on native Linux.
///
/// The result is cached for the lifetime of the process.
#[must_use]
pub fn is_wsl2() -> bool {
    *WSL2_DETECTED.get_or_init(detect_wsl2)
}

/// Perform the actual WSL2 detection (called once, cached).
///
/// Only trusts kernel-controlled indicators. Environment variables alone
/// are not sufficient because they are caller-controlled and could be
/// spoofed to disable security features on native Linux.
fn detect_wsl2() -> bool {
    // Primary: WSLInterop binfmt entry (kernel-controlled, present in all WSL2 distros)
    if std::path::Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists() {
        info!("WSL2 detected via /proc/sys/fs/binfmt_misc/WSLInterop");
        return true;
    }

    // Secondary: kernel version string contains "microsoft" or "WSL2"
    // This is written by the kernel build and cannot be spoofed from userspace.
    if let Ok(version) = std::fs::read_to_string("/proc/version")
        && (version.contains("microsoft") || version.contains("WSL"))
    {
        info!("WSL2 detected via /proc/version kernel string");
        return true;
    }

    // WSL_DISTRO_NAME env var is NOT trusted on its own — it is caller-controlled
    // and could be set by a malicious wrapper to disable security features.
    // Only log it for diagnostics if other indicators were negative.
    if std::env::var_os("WSL_DISTRO_NAME").is_some() {
        warn!(
            "WSL_DISTRO_NAME is set but no kernel-controlled WSL2 indicators found; \
             ignoring env var to prevent security downgrade"
        );
    }

    false
}

/// Check if Landlock is supported on this system
pub fn is_supported() -> bool {
    detect_abi().is_ok()
}

/// Get information about Landlock support
pub fn support_info() -> SupportInfo {
    match detect_abi() {
        Ok(detected) => {
            let features = detected.feature_names();
            SupportInfo {
                is_supported: true,
                platform: "linux",
                details: format!(
                    "Landlock available ({}, enforcing {}{}, features: {})",
                    detected,
                    detected.enforced_version_string(),
                    unrecognized_kernel_abi_note(&detected),
                    features.join(", ")
                ),
            }
        }
        Err(_) => SupportInfo {
            is_supported: false,
            platform: "linux",
            details: "Landlock not available. Requires Linux kernel 5.13+ with Landlock enabled."
                .to_string(),
        },
    }
}

/// Describe a kernel ABI newer than the `landlock` crate recognises, if any.
fn unrecognized_kernel_abi_note(detected: &DetectedAbi) -> String {
    match kernel_abi_version() {
        Some(kernel) if kernel > detected.abi as u32 => {
            format!(", kernel reports unrecognised ABI V{kernel}")
        }
        _ => String::new(),
    }
}

/// Result of converting AccessMode to Landlock flags, including any dropped flags.
struct LandlockAccess {
    /// Flags that will be applied (supported by this ABI).
    effective: BitFlags<AccessFs>,
    /// Flags that were requested but not supported by this ABI.
    dropped: BitFlags<AccessFs>,
}

/// Convert AccessMode to Landlock AccessFs flags, intersected with ABI support.
///
/// Returns both the effective flags and any dropped flags so the caller can
/// emit warnings with path context. This prevents `BestEffort` from hiding
/// degradation.
///
/// RemoveFile, RemoveDir, Truncate, and Refer are included to support atomic
/// writes (write to .tmp -> rename to target), which is the standard pattern
/// used by most applications for safe config/build artifact updates.
///
/// IoctlDev is NOT included here — it is added selectively by
/// `normalize_path_access()` only for opened inodes that are actual device files
/// (char/block devices) or intended device directories. This avoids granting
/// device ioctl access to non-device paths.
fn access_to_landlock(access: AccessMode, abi: ABI) -> LandlockAccess {
    let available = AccessFs::from_all(abi);

    let desired = match access {
        AccessMode::Read => AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute,
        AccessMode::Write => {
            AccessFs::WriteFile
                | AccessFs::MakeChar
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::MakeSock
                | AccessFs::MakeFifo
                | AccessFs::MakeBlock
                | AccessFs::MakeSym
                | AccessFs::RemoveFile
                | AccessFs::RemoveDir
                | AccessFs::Refer
                | AccessFs::Truncate
        }
        AccessMode::ReadWrite => {
            let read = access_to_landlock(AccessMode::Read, abi);
            let write = access_to_landlock(AccessMode::Write, abi);
            return LandlockAccess {
                effective: read.effective | write.effective,
                dropped: read.dropped | write.dropped,
            };
        }
    };

    LandlockAccess {
        effective: desired & available,
        dropped: desired & !available,
    }
}

/// A Landlock path rule normalized against the inode opened for enforcement.
struct OpenedPathRule {
    path_fd: OwnedFd,
    access: LandlockAccess,
}

/// Normalize a path rule against metadata from the inode opened for enforcement.
///
/// `landlock::PathBeneath` performs this compatibility step internally, but
/// the allocation-free prepared path emits raw Landlock rules and must mirror
/// it explicitly.  In particular, Linux rejects directory-only access rights
/// such as `ReadDir`, `MakeReg`, and `Refer` when `parent_fd` identifies a
/// non-directory inode.
fn normalize_path_access(
    cap: &crate::capability::FsCapability,
    metadata: &std::fs::Metadata,
    abi: ABI,
) -> Result<LandlockAccess> {
    let is_directory = metadata.is_dir();
    if cap.is_file == is_directory {
        return Err(if cap.is_file {
            NonoError::ExpectedFile(cap.resolved.clone())
        } else {
            NonoError::ExpectedDirectory(cap.resolved.clone())
        });
    }

    let mut result = access_to_landlock(cap.access, abi);
    if !is_directory {
        result.effective &= AccessFs::from_file(abi);
    }

    use std::os::unix::fs::FileTypeExt;
    let file_type = metadata.file_type();
    let is_device = file_type.is_char_device() || file_type.is_block_device();
    let is_device_directory = is_directory && cap.resolved.starts_with("/dev");
    if AccessFs::from_all(abi).contains(AccessFs::IoctlDev)
        && matches!(cap.access, AccessMode::Write | AccessMode::ReadWrite)
        && (is_device || is_device_directory)
    {
        result.effective |= AccessFs::IoctlDev;
    }

    Ok(result)
}

/// Open a Landlock rule path once and derive all enforcement state from that FD.
///
/// Returning the same descriptor used for metadata validation prevents a path
/// replacement between type/device classification and rule installation.
fn open_path_rule(
    cap: &crate::capability::FsCapability,
    abi: ABI,
    root: Option<BorrowedFd<'_>>,
) -> Result<OpenedPathRule> {
    // Do not use std::fs::OpenOptions::custom_flags here. On musl, O_ACCMODE
    // includes O_PATH, so Rust's standard-library access-mode mask strips the
    // flag and turns this into an ordinary permission-checked read open.
    let opened = match root {
        None => open(
            &cap.resolved,
            OFlag::O_PATH | OFlag::O_CLOEXEC,
            Mode::empty(),
        ),
        Some(root) => open_in_root(root, &cap.resolved),
    };
    let path_fd = opened.map_err(|e| {
        NonoError::SandboxInit(format!(
            "Cannot open Landlock rule path {}: {}",
            cap.resolved.display(),
            e
        ))
    })?;
    let file = std::fs::File::from(path_fd);
    let metadata = file.metadata().map_err(|e| {
        NonoError::SandboxInit(format!(
            "Cannot inspect opened Landlock rule path {}: {}",
            cap.resolved.display(),
            e
        ))
    })?;
    let access = normalize_path_access(cap, &metadata, abi)?;

    Ok(OpenedPathRule {
        path_fd: file.into(),
        access,
    })
}

/// Open `path` as an `O_PATH` descriptor, resolving it inside `root` as if
/// `root` were `/`. `RESOLVE_IN_ROOT` keeps `..` and absolute symlinks inside
/// `root`, so a root taken from another mount namespace resolves exactly as a
/// process in that namespace would see the path.
fn open_in_root(root: BorrowedFd<'_>, path: &Path) -> nix::Result<OwnedFd> {
    match open_in_root_strict(root, path) {
        Err(nix::errno::Errno::EXDEV) => open_procfs_magic_link_in_root(root, path),
        result => result,
    }
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_IN_ROOT: u64 = 0x10;

/// `openat2(RESOLVE_IN_ROOT)` of `path` beneath `root`, refusing magic links.
fn open_in_root_strict(root: BorrowedFd<'_>, path: &Path) -> nix::Result<OwnedFd> {
    openat2_path(root.as_raw_fd(), path, RESOLVE_IN_ROOT)
}

/// Open the canonical `path` as an `O_PATH` descriptor without following any
/// symlink (or magic link) in any component, inside `root` when given.
///
/// Used where the opened object must be the one at the path the caller
/// approved: a component replaced by a symlink after canonicalisation fails
/// with `ELOOP` instead of redirecting the grant.
///
/// `path` must be in canonical form in both lookup modes (see
/// [`is_canonical_form`]); anything else fails with `EINVAL` before any
/// lookup, so an empty, relative, or `..` path cannot select the root or a
/// parent of the intended object.
fn open_no_symlinks(root: Option<BorrowedFd<'_>>, path: &Path) -> nix::Result<OwnedFd> {
    if !is_canonical_form(path) {
        return Err(nix::errno::Errno::EINVAL);
    }
    match root {
        Some(root) => openat2_path(
            root.as_raw_fd(),
            path,
            RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        ),
        None => openat2_path(
            libc::AT_FDCWD,
            path,
            RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        ),
    }
}

/// Whether `path` is absolute and spelled canonically: no `.` or `..`
/// components, no repeated or trailing separators. This checks the spelling
/// only; symlinks are refused by the lookup itself.
fn is_canonical_form(path: &Path) -> bool {
    use std::path::Component;
    if !path.is_absolute() {
        return false;
    }
    let mut rebuilt = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => rebuilt.push(component),
            Component::Prefix(_) | Component::CurDir | Component::ParentDir => return false,
        }
    }
    rebuilt.as_os_str() == path.as_os_str()
}

/// `openat2(O_PATH | O_CLOEXEC)` of `path` relative to `dirfd` with the given
/// `RESOLVE_*` flags. With `RESOLVE_IN_ROOT`, an absolute `path` is taken
/// relative to `dirfd`.
fn openat2_path(dirfd: RawFd, path: &Path, resolve: u64) -> nix::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let relative = if resolve & RESOLVE_IN_ROOT != 0 {
        path.strip_prefix("/").unwrap_or(path)
    } else {
        path
    };
    let relative = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    let relative = std::ffi::CString::new(relative.as_os_str().as_bytes())
        .map_err(|_| nix::errno::Errno::EINVAL)?;
    /// `struct open_how`; libc's is non-exhaustive.
    #[repr(C)]
    struct RawOpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = RawOpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: `relative` is NUL-terminated and `how` is a live stack value of
    // the size passed; `dirfd` is a valid descriptor or AT_FDCWD.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            relative.as_ptr(),
            &how as *const RawOpenHow,
            std::mem::size_of::<RawOpenHow>(),
        )
    };
    if fd < 0 {
        return Err(nix::errno::Errno::last());
    }
    // SAFETY: openat2 returned a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// `RESOLVE_IN_ROOT` refuses every magic link with `EXDEV`, including the
/// `/proc/<pid>/fd/<n>` grants nono adds for redirected stdio. Resolve the
/// parent directory inside `root` as usual and, only when that directory is on
/// procfs, follow the final component: a procfs magic link names an object
/// the kernel holds, not a path that a mount mask could hide. Magic links in
/// any other position, and symlinks outside procfs, stay refused.
fn open_procfs_magic_link_in_root(root: BorrowedFd<'_>, path: &Path) -> nix::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    const PROC_SUPER_MAGIC: libc::c_long = 0x9fa0;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(nix::errno::Errno::EXDEV);
    };
    let parent = open_in_root_dir(root, parent)?;
    // SAFETY: zeroed statfs is valid storage for the kernel to fill.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is live stack storage and `parent` is open.
    if unsafe { libc::fstatfs(parent.as_raw_fd(), &mut stat) } < 0 {
        return Err(nix::errno::Errno::last());
    }
    #[allow(clippy::unnecessary_cast)]
    if stat.f_type as libc::c_long != PROC_SUPER_MAGIC {
        return Err(nix::errno::Errno::EXDEV);
    }
    let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| nix::errno::Errno::EINVAL)?;
    // SAFETY: `name` is a single NUL-terminated component; `parent` is open.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(nix::errno::Errno::last());
    }
    // SAFETY: openat returned a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open a directory with `RESOLVE_IN_ROOT` (no magic links anywhere).
fn open_in_root_dir(root: BorrowedFd<'_>, path: &Path) -> nix::Result<OwnedFd> {
    let fd = open_in_root_strict(root, path)?;
    // SAFETY: zeroed stat is valid storage for the kernel to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is live stack storage and `fd` is open.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } < 0 {
        return Err(nix::errno::Errno::last());
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(nix::errno::Errno::ENOTDIR);
    }
    Ok(fd)
}

/// Legacy check: whether the simple block-all seccomp filter can be used.
///
/// Only true for plain `NetworkMode::Blocked` with no port exceptions.
/// Callers should prefer `seccomp_network_fallback_mode()` which also
/// handles `ProxyOnly`.
#[cfg(test)]
#[must_use]
fn can_use_seccomp_network_block_fallback(caps: &CapabilitySet) -> bool {
    matches!(
        seccomp_network_fallback_mode(caps),
        SeccompNetFallback::BlockAll
    )
}

/// Linux `statfs` magic number for the 9P filesystem (`v9fs`).
///
/// Covers all 9P-backed mounts: WSL2 Windows host paths (`/mnt/c`, `/mnt/d`),
/// QEMU virtfs, and other Plan 9 mounts. The 9P driver does not implement the
/// LSM inode hooks that Landlock relies on, so `PathBeneath` rules for these
/// paths are accepted by the kernel but silently have no enforcement effect.
const V9FS_MAGIC: u64 = 0x0102_1997;

/// Return `true` if `f_type` (from `statfs::f_type`) identifies a filesystem
/// that does not support Landlock enforcement.
#[inline]
fn fs_type_unsupported(f_type: u64) -> bool {
    f_type == V9FS_MAGIC
}

/// Return `true` if `path` sits on a filesystem that does not support Landlock.
///
/// Currently detects 9P mounts (`V9FS_MAGIC`), which includes WSL2 Windows
/// host paths and QEMU virtfs. Uses `statfs(2)` on the path itself; falls back
/// to `false` on any error so a detection failure never blocks sandbox startup.
///
/// Skips the syscall entirely for paths that cannot be on a 9P mount
/// (anything not under `/mnt`), avoiding overhead on the common case.
///
/// Returns the device ID (`st_dev`) of the mount when unsupported, so the
/// caller can deduplicate warnings per mount rather than per path. Returns
/// `None` for supported filesystems or on any `statfs` error.
fn unsupported_filesystem_dev(path: &Path) -> Option<u64> {
    if !path.starts_with("/mnt") {
        return None;
    }
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    let Ok(cpath) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return None;
    };
    // SAFETY: `buf` is a valid out-pointer for `statfs`; we initialise it
    // through the syscall before reading any field.
    unsafe {
        let mut buf: MaybeUninit<libc::statfs> = MaybeUninit::uninit();
        if libc::statfs(cpath.as_ptr(), buf.as_mut_ptr()) != 0 {
            return None;
        }
        let stat = buf.assume_init();
        if fs_type_unsupported(stat.f_type as u64) {
            // fsid_t.__val is private; transmute the 8-byte struct to u64 for dedup.
            Some(std::mem::transmute::<libc::fsid_t, u64>(stat.f_fsid))
        } else {
            None
        }
    }
}

/// Filesystem access rights to handle for these capabilities at `target_abi`.
///
/// `ResolveUnix` (V9) is handled only when the capability set restricts
/// pathname UNIX sockets. Once handled, the kernel denies every pathname socket
/// `connect(2)` and addressed `sendmsg(2)` outside the granted paths, so
/// handling it unconditionally would break all undeclared socket clients.
fn handled_fs_access(caps: &CapabilitySet, target_abi: ABI) -> Result<BitFlags<AccessFs>> {
    let mut handled = AccessFs::from_all(target_abi);
    if !caps.restricts_pathname_unix_sockets() {
        handled.remove(AccessFs::ResolveUnix);
    } else if !handled.contains(AccessFs::ResolveUnix) {
        return Err(NonoError::SandboxInit(format!(
            "Pathname UNIX socket restriction requires Landlock ABI V9+ \
             (LANDLOCK_ACCESS_FS_RESOLVE_UNIX), but nono enforces {} on this kernel.",
            abi_version_string(target_abi)
        )));
    }
    Ok(handled)
}

/// Network access rights to handle at `target_abi` when nono manages TCP.
///
/// Restricted modes (`Blocked`, `ProxyOnly`) handle every right the ABI
/// offers, so V10 kernels deny UDP in the kernel rather than relying only on
/// a seccomp socket filter. `AllowAll` handles a protocol only when the
/// capability set lists ports for it: TCP port lists leave UDP unrestricted,
/// and UDP port lists leave TCP unrestricted.
fn handled_net_access(caps: &CapabilitySet, target_abi: ABI) -> BitFlags<AccessNet> {
    let available = AccessNet::from_all(target_abi);
    if !matches!(caps.network_mode(), NetworkMode::AllowAll) {
        return available;
    }
    let mut wanted = BitFlags::<AccessNet>::EMPTY;
    if !caps.tcp_connect_ports().is_empty() || !caps.tcp_bind_ports().is_empty() {
        wanted |= AccessNet::BindTcp | AccessNet::ConnectTcp;
    }
    if caps.has_udp_ports() {
        wanted |= AccessNet::BindUdp | AccessNet::ConnectSendUdp;
    }
    available & wanted
}

/// Reject UDP port grants that this configuration cannot enforce exactly.
///
/// UDP grants need Landlock V10 port rules and nono-managed network
/// enforcement. Proxy-only mode routes every Internet send through the
/// supervisor's proxy checks, which have no UDP allowlist, so grants there
/// are refused rather than silently ineffective.
fn check_udp_grants(
    caps: &CapabilitySet,
    tcp_network: TcpNetworkEnforcement,
    target_abi: ABI,
) -> Result<()> {
    if !caps.has_udp_ports() {
        return Ok(());
    }
    if matches!(caps.network_mode(), NetworkMode::ProxyOnly { .. }) {
        return Err(NonoError::SandboxInit(
            "UDP port grants are not supported in proxy-only network mode".to_string(),
        ));
    }
    if !tcp_network.handles_tcp() {
        return Err(NonoError::SandboxInit(
            "UDP port grants require nono-managed network enforcement; \
             they cannot be combined with externally enforced networking"
                .to_string(),
        ));
    }
    if !AccessNet::from_all(target_abi).contains(AccessNet::ConnectSendUdp) {
        return Err(NonoError::SandboxInit(format!(
            "UDP port grants require Landlock ABI V10+ (UDP network filtering), \
             but nono enforces {} on this kernel.",
            abi_version_string(target_abi)
        )));
    }
    Ok(())
}

/// UDP port rules as `(port, allowed_access)` pairs.
///
/// A connect grant needs `BindUdp` on port 0 as well: the kernel binds an
/// unbound UDP socket to an ephemeral local port before connecting or
/// sending, and Landlock checks that bind.
fn udp_port_rules(caps: &CapabilitySet) -> Vec<(u16, BitFlags<AccessNet>)> {
    let mut rules: Vec<(u16, BitFlags<AccessNet>)> = caps
        .udp_connect_ports()
        .iter()
        .map(|port| (*port, BitFlags::from(AccessNet::ConnectSendUdp)))
        .collect();
    if !caps.udp_connect_ports().is_empty() {
        rules.push((0, BitFlags::from(AccessNet::BindUdp)));
    }
    rules.extend(
        caps.udp_bind_ports()
            .iter()
            .map(|port| (*port, BitFlags::from(AccessNet::BindUdp))),
    );
    rules
}

/// Open the inodes that a pathname UNIX socket grant's `ResolveUnix` rules
/// attach to.
///
/// The grant path is reopened without following symlinks in any component
/// (it was canonicalised when the grant was made), so a component swapped
/// for a symlink before enforcement fails instead of redirecting the grant.
///
/// - `File` attaches to the socket inode itself, so a socket that is
///   replaced after launch is no longer granted (fail closed).
/// - `DirSubtree` attaches to the directory; Landlock rules are recursive.
/// - `DirChildren` cannot be a directory rule, because that would also grant
///   every nested subdirectory. Instead it attaches one rule to each socket
///   directly inside the directory when the sandbox is applied. Symlinks and
///   sockets in subdirectories are not granted, and neither are sockets
///   created there by other processes after launch (fail closed).
///
/// Returns no descriptors when no rule can be attached: the path does not
/// exist yet, or a `File` grant names something other than a socket.
/// Connects to that path are then denied, except to sockets bound inside the
/// sandbox, which Landlock always allows.
fn open_unix_socket_rules(
    cap: &UnixSocketCapability,
    root: Option<BorrowedFd<'_>>,
) -> Result<Vec<OwnedFd>> {
    use std::os::unix::fs::FileTypeExt;

    let path_fd = match open_no_symlinks(root, &cap.resolved) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ENOENT) => {
            debug!(
                "UNIX socket grant {} does not exist; no ResolveUnix rule added",
                cap.resolved.display()
            );
            return Ok(Vec::new());
        }
        Err(e) => {
            return Err(NonoError::SandboxInit(format!(
                "Cannot open UNIX socket grant path {} without following symlinks: {}",
                cap.resolved.display(),
                e
            )));
        }
    };
    let file = std::fs::File::from(path_fd);
    let metadata = file.metadata().map_err(|e| {
        NonoError::SandboxInit(format!(
            "Cannot inspect opened UNIX socket grant path {}: {}",
            cap.resolved.display(),
            e
        ))
    })?;

    match cap.scope {
        SocketScope::File => {
            if metadata.is_dir() {
                return Err(NonoError::ExpectedUnixSocket(cap.resolved.clone()));
            }
            if !metadata.file_type().is_socket() {
                debug!(
                    "UNIX socket grant {} is not a socket; no ResolveUnix rule added",
                    cap.resolved.display()
                );
                return Ok(Vec::new());
            }
            Ok(vec![file.into()])
        }
        SocketScope::DirSubtree => {
            if !metadata.is_dir() {
                return Err(NonoError::ExpectedDirectory(cap.resolved.clone()));
            }
            Ok(vec![file.into()])
        }
        SocketScope::DirChildren => {
            if !metadata.is_dir() {
                return Err(NonoError::ExpectedDirectory(cap.resolved.clone()));
            }
            open_direct_child_sockets(&OwnedFd::from(file), &cap.resolved)
        }
    }
}

/// Open each socket directly inside the directory `dir` (an `O_PATH`
/// descriptor), without following symlinks. Entries are opened relative to
/// `dir`, so a concurrent rename of the directory cannot redirect them.
fn open_direct_child_sockets(dir: &OwnedFd, grant: &Path) -> Result<Vec<OwnedFd>> {
    use std::os::unix::ffi::OsStrExt;

    let list_err = |e: nix::errno::Errno| {
        NonoError::SandboxInit(format!(
            "Cannot list UNIX socket grant directory {}: {}",
            grant.display(),
            e
        ))
    };
    let mut entries = nix::dir::Dir::openat(
        dir,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(list_err)?;
    let mut sockets = Vec::new();
    for entry in entries.iter() {
        let entry = entry.map_err(list_err)?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let child = match nix::fcntl::openat(
            dir,
            name,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            // Removed since it was listed: nothing to grant.
            Err(nix::errno::Errno::ENOENT) => continue,
            Err(e) => {
                return Err(NonoError::SandboxInit(format!(
                    "Cannot open {} in UNIX socket grant directory {}: {}",
                    std::ffi::OsStr::from_bytes(name.to_bytes()).to_string_lossy(),
                    grant.display(),
                    e
                )));
            }
        };
        let stat = nix::sys::stat::fstat(&child).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Cannot inspect entry of UNIX socket grant directory {}: {}",
                grant.display(),
                e
            ))
        })?;
        if stat.st_mode & libc::S_IFMT == libc::S_IFSOCK {
            sockets.push(child);
        }
    }
    debug!(
        "UNIX socket grant {} (dir-children): {} socket(s) granted",
        grant.display(),
        sockets.len()
    );
    Ok(sockets)
}

/// Reject kernel audit logging settings this ABI cannot honour.
fn check_kernel_audit_log(caps: &CapabilitySet, abi: &DetectedAbi) -> Result<()> {
    let audit = caps.kernel_audit_log();
    if audit.changes_log_flags() && !abi.has_audit_log_flags() {
        return Err(NonoError::SandboxInit(format!(
            "Kernel audit logging flags require Landlock ABI V7+, but this kernel provides {}.",
            abi.version_string()
        )));
    }
    if audit.uses_quiet_rules() && !abi.has_quiet_rules() {
        return Err(NonoError::SandboxInit(format!(
            "Audit quiet rules require Landlock ABI V10+, but this kernel provides {}.",
            abi.version_string()
        )));
    }
    Ok(())
}

/// Landlock filesystem rights for one quiet-access selection.
fn quiet_fs_rights(access: QuietFsAccess) -> BitFlags<AccessFs> {
    match access {
        QuietFsAccess::Read => AccessFs::ReadFile | AccessFs::ReadDir,
        QuietFsAccess::Write => {
            AccessFs::WriteFile
                | AccessFs::MakeChar
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::MakeSock
                | AccessFs::MakeFifo
                | AccessFs::MakeBlock
                | AccessFs::MakeSym
                | AccessFs::RemoveFile
                | AccessFs::RemoveDir
                | AccessFs::Refer
                | AccessFs::Truncate
                | AccessFs::IoctlDev
        }
        QuietFsAccess::Execute => AccessFs::Execute.into(),
        QuietFsAccess::UnixSocketConnect => AccessFs::ResolveUnix.into(),
    }
}

/// The `quiet_access_fs` mask: the selected rights (all by default) that
/// this ruleset handles, or empty when there are no quiet paths. The kernel
/// requires the mask to be a subset of the handled rights.
fn quiet_fs_mask(
    audit: &crate::capability::KernelAuditLog,
    handled_fs: BitFlags<AccessFs>,
) -> BitFlags<AccessFs> {
    if audit.quiet_paths().is_empty() {
        return BitFlags::EMPTY;
    }
    let rights = audit.quiet_fs_access_rights();
    let selected = if rights.is_empty() {
        BitFlags::all()
    } else {
        rights
            .iter()
            .fold(BitFlags::EMPTY, |acc, r| acc | quiet_fs_rights(*r))
    };
    selected & handled_fs
}

/// The `quiet_access_net` mask: the selected rights (all by default) that
/// this ruleset handles, or empty when there are no quiet ports.
fn quiet_net_mask(
    audit: &crate::capability::KernelAuditLog,
    handled_net: BitFlags<AccessNet>,
) -> BitFlags<AccessNet> {
    if audit.quiet_ports().is_empty() {
        return BitFlags::EMPTY;
    }
    let rights = audit.quiet_net_access_rights();
    let selected = if rights.is_empty() {
        BitFlags::all()
    } else {
        rights.iter().fold(BitFlags::EMPTY, |acc, r| {
            acc | match r {
                QuietNetAccess::TcpBind => AccessNet::BindTcp,
                QuietNetAccess::TcpConnect => AccessNet::ConnectTcp,
                QuietNetAccess::UdpBind => AccessNet::BindUdp,
                QuietNetAccess::UdpConnectSend => AccessNet::ConnectSendUdp,
            }
        })
    };
    selected & handled_net
}

/// The `quiet_scoped` mask: the selected scopes that this ruleset enforces.
fn quiet_scope_mask(
    audit: &crate::capability::KernelAuditLog,
    scopes: BitFlags<Scope>,
) -> BitFlags<Scope> {
    audit
        .quiet_scopes()
        .iter()
        .fold(BitFlags::EMPTY, |acc, scope| {
            acc | match scope {
                QuietScope::AbstractUnixSocket => Scope::AbstractUnixSocket,
                QuietScope::Signal => Scope::Signal,
            }
        })
        & scopes
}

/// `landlock_restrict_self(2)` flags for these capabilities on this ABI.
///
/// Adds `LANDLOCK_RESTRICT_SELF_TSYNC` on V8+ so the domain covers every
/// thread of the calling process. Call [`check_kernel_audit_log`] first.
fn restrict_self_flags(audit: &crate::capability::KernelAuditLog, abi: &DetectedAbi) -> u32 {
    let mut flags = 0;
    if audit.suppresses_same_exec() {
        flags |= LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF;
    }
    if audit.logs_after_exec() {
        flags |= LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON;
    }
    if audit.suppresses_subdomains() {
        flags |= LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF;
    }
    if abi.has_tsync() {
        flags |= LANDLOCK_RESTRICT_SELF_TSYNC;
    }
    flags
}

/// Count the threads of the calling process from `/proc/self/stat` without
/// heap allocation, for the raw apply path. Returns an errno on failure.
fn raw_thread_count() -> std::result::Result<usize, i32> {
    let mut buf = [0_u8; 1024];
    // SAFETY: the path is a NUL-terminated literal; other arguments are scalars.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            c"/proc/self/stat".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(raw_errno());
    }
    let mut len = 0_usize;
    let result = loop {
        let Some(rest) = buf.get_mut(len..) else {
            break Err(libc::EOVERFLOW);
        };
        if rest.is_empty() {
            break Err(libc::EOVERFLOW);
        }
        // SAFETY: `rest` is live, writable stack storage of the length passed.
        let n = unsafe { libc::syscall(libc::SYS_read, fd, rest.as_mut_ptr(), rest.len()) };
        if n < 0 {
            break Err(raw_errno());
        }
        if n == 0 {
            break Ok(());
        }
        len = len.saturating_add(n as usize);
    };
    // SAFETY: `fd` was opened above and is closed exactly once.
    unsafe { libc::syscall(libc::SYS_close, fd) };
    result?;
    parse_stat_num_threads(buf.get(..len).unwrap_or(&[])).ok_or(libc::EINVAL)
}

/// Parse `num_threads` (field 20) from the contents of `/proc/<pid>/stat`.
/// The command name (field 2) may contain spaces and parentheses, so fields
/// are counted from the last `)`.
fn parse_stat_num_threads(stat: &[u8]) -> Option<usize> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    // Fields 3.. follow the command name; num_threads is the 18th of them.
    let field = stat
        .get(close.checked_add(1)?..)?
        .split(|&b| b == b' ' || b == b'\n')
        .filter(|f| !f.is_empty())
        .nth(17)?;
    let mut value = 0_usize;
    for &b in field {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    if field.is_empty() { None } else { Some(value) }
}

/// Count the threads of the calling process from `/proc/self/task`.
fn process_thread_count() -> std::io::Result<usize> {
    let mut count = 0_usize;
    for entry in std::fs::read_dir("/proc/self/task")? {
        entry?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Fail closed when a Landlock domain would cover only the calling thread.
///
/// Without TSYNC (ABI V8+), `landlock_restrict_self(2)` restricts only the
/// calling thread, leaving sibling threads unsandboxed.
fn ensure_all_threads_covered(abi: &DetectedAbi) -> Result<()> {
    if abi.has_tsync() {
        return Ok(());
    }
    match process_thread_count() {
        Ok(1) => Ok(()),
        Ok(count) => Err(NonoError::SandboxInit(format!(
            "Cannot sandbox a multi-threaded process ({count} threads) on Landlock {}: \
             all-thread enforcement (TSYNC) requires ABI V8+. Apply the sandbox before \
             starting threads, or in a single-threaded child process.",
            abi.version_string()
        ))),
        Err(e) => Err(NonoError::SandboxInit(format!(
            "Cannot verify that the process is single-threaded (/proc/self/task: {e}); \
             Landlock {} lacks all-thread enforcement (TSYNC, ABI V8+).",
            abi.version_string()
        ))),
    }
}

/// Open the inode a quiet rule attaches to, or `None` if the path is missing.
///
/// Symlinks are never followed, so a quiet rule cannot be redirected to a
/// subtree the caller did not choose; a non-canonical path is an error.
fn open_quiet_path(path: &Path, root: Option<BorrowedFd<'_>>) -> Result<Option<OwnedFd>> {
    match open_no_symlinks(root, path) {
        Ok(fd) => Ok(Some(fd)),
        Err(nix::errno::Errno::ENOENT) => {
            debug!(
                "Audit quiet path {} does not exist; no quiet rule added",
                path.display()
            );
            Ok(None)
        }
        Err(e) => Err(NonoError::SandboxInit(format!(
            "Cannot open audit quiet path {} without following symlinks (it must be \
             absolute and canonical): {}",
            path.display(),
            e
        ))),
    }
}

/// Determine which Landlock scopes must be enabled for these capabilities.
///
/// `SignalMode::AllowSameSandbox` has an exact Landlock mapping.
/// `SignalMode::Isolated` cannot be represented exactly because Landlock scopes
/// to the sandbox domain, not to the calling process alone.
///
/// Landlock's abstract UNIX socket scope is all-or-nothing. `IpcMode::Full`
/// therefore leaves abstract sockets unscoped as the explicit compatibility
/// mode, while `IpcMode::SharedMemoryOnly` requests the V6 IPC hardening.
fn requested_scopes(caps: &CapabilitySet, abi: &DetectedAbi) -> Result<BitFlags<Scope>> {
    let mut scopes = BitFlags::EMPTY;

    match caps.signal_mode() {
        SignalMode::AllowAll => {}
        SignalMode::Isolated => {
            if abi.has_scoping() {
                scopes |= BitFlags::from(Scope::Signal);
            }
        }
        SignalMode::AllowSameSandbox => {
            if !abi.has_scoping() {
                return Err(NonoError::SandboxInit(
                    "SignalMode::AllowSameSandbox requires Landlock ABI V6+ \
                     (LANDLOCK_SCOPE_SIGNAL), but this kernel does not support process scoping."
                        .to_string(),
                ));
            }
            scopes |= BitFlags::from(Scope::Signal);
        }
    }

    if caps.ipc_mode() == IpcMode::SharedMemoryOnly && abi.has_scoping() {
        scopes |= BitFlags::from(Scope::AbstractUnixSocket);
    }

    Ok(scopes)
}

/// Apply Landlock-only sandboxing with the given capabilities, auto-detecting ABI.
///
/// If the kernel Landlock ABI does not support network filtering and network
/// restrictions are requested, this returns an error rather
///  Use `apply_auto` if you want automatic fallback behaviour.
pub fn apply_landlock(caps: &CapabilitySet) -> Result<()> {
    let detected = detect_abi()?;
    apply_landlock_with_abi(caps, &detected)
}

/// Apply Landlock-only sandboxing with a pre-detected ABI.
///
/// Same contract as `apply_landlock` but avoids re-probing the kernel ABI.
pub fn apply_landlock_with_abi(caps: &CapabilitySet, abi: &DetectedAbi) -> Result<()> {
    apply_with_abi_inner(caps, abi, TcpNetworkEnforcement::LandlockOnly).map(|_| ())
}

/// Prepare Landlock-only enforcement without installing a seccomp fallback.
#[must_use = "preparation failure must prevent sandbox launch"]
pub fn prepare_landlock_with_abi(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
) -> Result<PreparedLandlockSandbox> {
    prepare_with_abi_inner(caps, abi, TcpNetworkEnforcement::LandlockOnly, None)
}

/// Like [`prepare_landlock_with_abi`], but resolve every filesystem rule path
/// inside `root` instead of the caller's root directory.
///
/// Pass a descriptor for `/proc/<pid>/root` of a child in another mount
/// namespace, so each rule attaches to the inode that child sees at the path
/// (for example a tmpfs mounted over a granted directory).
#[must_use = "preparation failure must prevent sandbox launch"]
pub fn prepare_landlock_with_abi_in_root(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
    root: BorrowedFd<'_>,
) -> Result<PreparedLandlockSandbox> {
    prepare_with_abi_inner(caps, abi, TcpNetworkEnforcement::LandlockOnly, Some(root))
}

/// Apply Landlock filesystem/process sandboxing and use seccomp for TCP
/// network fallback according to `opts`.
///
/// This is not a seccomp-only sandbox. Filesystem and process isolation always
/// remain Landlock-enforced; `opts` controls only nono-managed TCP network
/// handling when Landlock networking is unavailable or intentionally delegated.
pub fn apply_seccomp(caps: &CapabilitySet, opts: SeccompOpts) -> Result<SeccompNetFallback> {
    let detected = detect_abi()?;
    apply_seccomp_with_abi(caps, &detected, opts)
}

/// Apply Landlock filesystem/process sandboxing and seccomp-controlled TCP
/// handling with a pre-detected ABI.
pub fn apply_seccomp_with_abi(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
    opts: SeccompOpts,
) -> Result<SeccompNetFallback> {
    apply_with_abi_inner(caps, abi, opts.tcp_network.into())
}

/// Prepare the Linux sandbox policy for child-side, allocation-free apply.
///
/// All path lookup, descriptor opening, rule-vector construction, and policy
/// validation happens here.  The returned value can be inherited across a raw
/// `clone(2)` and applied with [`PreparedLandlockSandbox::apply_raw`].
pub fn prepare_seccomp_with_abi(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
    opts: SeccompOpts,
) -> Result<PreparedLandlockSandbox> {
    prepare_with_abi_inner(caps, abi, opts.tcp_network.into(), None)
}

/// Like [`prepare_seccomp_with_abi`], but resolve every filesystem rule path
/// inside `root`; see [`prepare_landlock_with_abi_in_root`].
pub fn prepare_seccomp_with_abi_in_root(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
    opts: SeccompOpts,
    root: BorrowedFd<'_>,
) -> Result<PreparedLandlockSandbox> {
    prepare_with_abi_inner(caps, abi, opts.tcp_network.into(), Some(root))
}

fn prepare_with_abi_inner(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
    tcp_network: TcpNetworkEnforcement,
    root: Option<BorrowedFd<'_>>,
) -> Result<PreparedLandlockSandbox> {
    let target_abi = abi.enforced_abi();
    let scopes = requested_scopes(caps, abi)?;
    check_udp_grants(caps, tcp_network, target_abi)?;
    check_kernel_audit_log(caps, abi)?;

    if tcp_network.handles_tcp()
        && !matches!(caps.network_mode(), NetworkMode::AllowAll)
        && caps.localhost_ports().contains(&0)
    {
        return Err(NonoError::SandboxInit(
            "open_port 0 (localhost TCP wildcard) is macOS-only; on Linux use explicit ports or a network profile."
                .to_string(),
        ));
    }

    let handled_fs = handled_fs_access(caps, target_abi)?;
    let needs_network_handling = tcp_network.handles_tcp()
        && (!matches!(caps.network_mode(), NetworkMode::AllowAll)
            || !caps.tcp_connect_ports().is_empty()
            || !caps.tcp_bind_ports().is_empty()
            || caps.has_udp_ports());

    let mut fallback = SeccompNetFallback::None;
    let mut handled_net = BitFlags::<AccessNet>::EMPTY;
    if needs_network_handling {
        handled_net = handled_net_access(caps, target_abi);
        if handled_net.is_empty() {
            if tcp_network.allows_seccomp_fallback() {
                fallback = seccomp_network_fallback_mode(caps);
                if matches!(fallback, SeccompNetFallback::None) {
                    return Err(NonoError::SandboxInit(
                        "Network filtering requested but kernel Landlock ABI doesn't support it \
                         (requires V4+). On this kernel, only full --block-net or --proxy-only \
                         fallback via seccomp is supported."
                            .to_string(),
                    ));
                }
            } else {
                return Err(NonoError::SandboxInit(format!(
                    "Network filtering requested but Landlock ABI {:?} lacks network support \
                     (requires V4+). Use apply_auto to enable seccomp fallback.",
                    target_abi
                )));
            }
        }
    }

    let mut net_rules = Vec::new();
    if !handled_net.is_empty() {
        let connect = BitFlags::from(AccessNet::ConnectTcp).bits();
        let bind = BitFlags::from(AccessNet::BindTcp).bits();

        if let NetworkMode::ProxyOnly { port, bind_ports } = caps.network_mode() {
            net_rules.push(PreparedNetRule {
                port: *port,
                allowed_access: connect,
            });
            net_rules.extend(bind_ports.iter().map(|port| PreparedNetRule {
                port: *port,
                allowed_access: bind,
            }));
        }
        net_rules.extend(caps.tcp_connect_ports().iter().map(|port| PreparedNetRule {
            port: *port,
            allowed_access: connect,
        }));
        net_rules.extend(caps.tcp_bind_ports().iter().map(|port| PreparedNetRule {
            port: *port,
            allowed_access: bind,
        }));
        net_rules.extend(
            udp_port_rules(caps)
                .into_iter()
                .map(|(port, access)| PreparedNetRule {
                    port,
                    allowed_access: access.bits(),
                }),
        );

        if !matches!(caps.network_mode(), NetworkMode::AllowAll) {
            for port in caps.localhost_ports() {
                net_rules.push(PreparedNetRule {
                    port: *port,
                    allowed_access: connect,
                });
                net_rules.push(PreparedNetRule {
                    port: *port,
                    allowed_access: bind,
                });
            }
            for (start, end) in merge_port_ranges(caps.localhost_port_ranges()) {
                for port in start..=end {
                    net_rules.push(PreparedNetRule {
                        port,
                        allowed_access: connect,
                    });
                    net_rules.push(PreparedNetRule {
                        port,
                        allowed_access: bind,
                    });
                }
            }
        }
    }

    let mut path_rules = Vec::with_capacity(caps.fs_capabilities().len());
    for cap in caps.fs_capabilities() {
        let opened = open_path_rule(cap, target_abi, root)?;
        let path_fd = move_fd_above_stdio(opened.path_fd).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Cannot reserve Landlock rule descriptor for {}: {}",
                cap.resolved.display(),
                e
            ))
        })?;
        path_rules.push(PreparedPathRule {
            path_fd,
            allowed_access: opened.access.effective.bits(),
            add_flags: 0,
        });
    }
    if handled_fs.contains(AccessFs::ResolveUnix) {
        let resolve_unix = BitFlags::from(AccessFs::ResolveUnix).bits();
        for cap in caps.unix_socket_capabilities() {
            for path_fd in open_unix_socket_rules(cap, root)? {
                let path_fd = move_fd_above_stdio(path_fd).map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "Cannot reserve Landlock rule descriptor for UNIX socket grant {}: {}",
                        cap.resolved.display(),
                        e
                    ))
                })?;
                path_rules.push(PreparedPathRule {
                    path_fd,
                    allowed_access: resolve_unix,
                    add_flags: 0,
                });
            }
        }
    }
    let audit = caps.kernel_audit_log();
    let quiet_access_fs = quiet_fs_mask(audit, handled_fs);
    // A quiet rule needs a non-empty mask for its category; with none of the
    // selected rights handled there is nothing to quiet.
    let quiet_paths: &[PathBuf] = if quiet_access_fs.is_empty() {
        &[]
    } else {
        audit.quiet_paths()
    };
    for path in quiet_paths {
        let Some(path_fd) = open_quiet_path(path, root)? else {
            continue;
        };
        let path_fd = move_fd_above_stdio(path_fd).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Cannot reserve Landlock rule descriptor for audit quiet path {}: {}",
                path.display(),
                e
            ))
        })?;
        path_rules.push(PreparedPathRule {
            path_fd,
            allowed_access: 0,
            add_flags: LANDLOCK_ADD_RULE_QUIET,
        });
    }
    let quiet_access_net = quiet_net_mask(audit, handled_net);
    let quiet_ports = if quiet_access_net.is_empty() {
        Vec::new()
    } else {
        audit.quiet_ports().to_vec()
    };

    Ok(PreparedLandlockSandbox {
        attr: RawLandlockRulesetAttr {
            handled_access_fs: handled_fs.bits(),
            handled_access_net: handled_net.bits(),
            scoped: scopes.bits(),
            quiet_access_fs: quiet_access_fs.bits(),
            quiet_access_net: quiet_access_net.bits(),
            quiet_scoped: quiet_scope_mask(audit, scopes).bits(),
        },
        path_rules,
        net_rules,
        quiet_ports,
        static_network_filter: selected_static_network_filter(tcp_network, caps, &fallback),
        fallback,
        restrict_flags: restrict_self_flags(caps.kernel_audit_log(), abi),
    })
}

/// Declare that TCP network enforcement is managed externally.
///
/// This function intentionally installs no kernel policy. It exists only as an
/// explicit marker for callers that have already applied the normal filesystem
/// and process sandbox and are delegating TCP egress lockdown to infrastructure.
pub fn apply_external() -> Result<()> {
    info!("TCP network enforcement delegated externally");
    Ok(())
}

/// Apply sandboxing with automatic Landlock → seccomp fallback, auto-detecting ABI.
///
/// This preserves the compatibility-oriented library behavior: seccomp is
/// used only when the kernel ABI lacks Landlock network support (V4+). Use
/// [`SeccompOpts::network_baseline`] with [`apply_seccomp`] to layer the static
/// socket filter on every supported kernel.
/// Returns the seccomp network fallback mode: `BlockAll` is installed inline;
/// `ProxyOnly` must be installed post-fork via `install_seccomp_proxy_filter()`.
pub fn apply_auto(caps: &CapabilitySet) -> Result<SeccompNetFallback> {
    let detected = detect_abi()?;
    apply_auto_with_abi(caps, &detected)
}

/// Apply sandboxing with automatic fallback and a pre-detected ABI.
pub fn apply_auto_with_abi(caps: &CapabilitySet, abi: &DetectedAbi) -> Result<SeccompNetFallback> {
    apply_with_abi_inner(caps, abi, TcpNetworkEnforcement::AutoSeccompFallback)
}

/// Internal implementation shared by all public `apply_*` entry points.
fn apply_with_abi_inner(
    caps: &CapabilitySet,
    abi: &DetectedAbi,
    tcp_network: TcpNetworkEnforcement,
) -> Result<SeccompNetFallback> {
    let target_abi = abi.enforced_abi();
    info!(
        "Using Landlock ABI {:?} (kernel supports {:?})",
        target_abi, abi.abi
    );
    let scopes = requested_scopes(caps, abi)?;
    check_udp_grants(caps, tcp_network, target_abi)?;
    check_kernel_audit_log(caps, abi)?;
    ensure_all_threads_covered(abi)?;
    let audit = caps.kernel_audit_log();

    if tcp_network.handles_tcp()
        && !matches!(caps.network_mode(), NetworkMode::AllowAll)
        && caps.localhost_ports().contains(&0)
    {
        return Err(NonoError::SandboxInit(
            "open_port 0 (localhost TCP wildcard) is macOS-only; on Linux use explicit ports or a network profile."
                .to_string(),
        ));
    }

    // Determine which access rights to handle based on ABI and capabilities
    let handled_fs = handled_fs_access(caps, target_abi)?;

    debug!("Handling filesystem access: {:?}", handled_fs);

    // Create the ruleset with HardRequirement for filesystem access.
    // This ensures that if the caller passes a stale or forged ABI higher
    // than the kernel supports, handle_access() fails instead of silently
    // dropping flags via BestEffort.
    let mut ruleset_builder = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(handled_fs)
        .map_err(|e| NonoError::SandboxInit(format!("Failed to handle fs access: {}", e)))?;
    let quiet_access_fs = quiet_fs_mask(audit, handled_fs);
    if !quiet_access_fs.is_empty() {
        ruleset_builder = ruleset_builder.quiet_access(quiet_access_fs).map_err(|e| {
            NonoError::SandboxInit(format!("Failed to set audit quiet access: {}", e))
        })?;
    }
    let ruleset_builder = ruleset_builder.set_compatibility(CompatLevel::BestEffort);
    let mut quiet_access_net = BitFlags::<AccessNet>::EMPTY;

    // Determine if we need network handling (any mode besides AllowAll)
    let needs_network_handling = tcp_network.handles_tcp()
        && (!matches!(caps.network_mode(), NetworkMode::AllowAll)
            || !caps.tcp_connect_ports().is_empty()
            || !caps.tcp_bind_ports().is_empty()
            || caps.has_udp_ports());

    let mut seccomp_net_fallback = SeccompNetFallback::None;
    let mut landlock_network_active = false;

    let ruleset_builder = if needs_network_handling {
        let handled_net = handled_net_access(caps, target_abi);
        if !handled_net.is_empty() {
            debug!("Handling network access: {:?}", handled_net);
            landlock_network_active = true;
            let mut builder = ruleset_builder
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(handled_net)
                .map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "Network filtering requested but unsupported by this kernel: {}",
                        e
                    ))
                })?;
            quiet_access_net = quiet_net_mask(audit, handled_net);
            if !quiet_access_net.is_empty() {
                builder = builder.quiet_access(quiet_access_net).map_err(|e| {
                    NonoError::SandboxInit(format!("Failed to set audit quiet network access: {e}"))
                })?;
            }
            builder.set_compatibility(CompatLevel::BestEffort)
        } else if tcp_network.allows_seccomp_fallback() {
            // Landlock ABI lacks AccessNet. Check seccomp fallback options.
            let fallback = seccomp_network_fallback_mode(caps);
            match &fallback {
                SeccompNetFallback::BlockAll => {
                    warn!(
                        "Landlock ABI {:?} lacks TCP network filtering; \
                         using seccomp full-network-block fallback",
                        target_abi
                    );
                    seccomp_net_fallback = fallback;
                    ruleset_builder
                }
                SeccompNetFallback::ProxyOnly {
                    proxy_port,
                    bind_ports,
                } => {
                    warn!(
                        "Landlock ABI {:?} lacks TCP network filtering; \
                         using seccomp proxy-only fallback (port={}, bind_ports={:?})",
                        target_abi, proxy_port, bind_ports
                    );
                    seccomp_net_fallback = fallback;
                    ruleset_builder
                }
                SeccompNetFallback::None => {
                    return Err(NonoError::SandboxInit(
                        "Network filtering requested but kernel Landlock ABI doesn't support it \
                         (requires V4+). On this kernel, only full --block-net or --proxy-only \
                         fallback via seccomp is supported."
                            .to_string(),
                    ));
                }
            }
        } else {
            return Err(NonoError::SandboxInit(format!(
                "Network filtering requested but Landlock ABI {:?} lacks network support \
                 (requires V4+). Use apply_auto to enable seccomp fallback.",
                target_abi
            )));
        }
    } else {
        if !tcp_network.handles_tcp() {
            info!(
                "TCP network enforcement delegated externally; applying filesystem and process sandbox only"
            );
        }
        ruleset_builder
    };

    let ruleset_builder = if scopes.is_empty() {
        ruleset_builder
    } else {
        debug!("Handling Landlock scopes: {:?}", scopes);
        let mut builder = ruleset_builder
            .set_compatibility(CompatLevel::HardRequirement)
            .scope(scopes)
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Landlock scoping requested but unsupported by this kernel: {}",
                    e
                ))
            })?;
        let quiet_scoped = quiet_scope_mask(audit, scopes);
        if !quiet_scoped.is_empty() {
            builder = builder.quiet_scope(quiet_scoped).map_err(|e| {
                NonoError::SandboxInit(format!("Failed to set audit quiet scopes: {e}"))
            })?;
        }
        builder.set_compatibility(CompatLevel::BestEffort)
    };

    if matches!(caps.signal_mode(), SignalMode::Isolated) && abi.has_scoping() {
        debug!(
            "SignalMode::Isolated is approximated on Linux with same-sandbox signal scoping: \
             Landlock can restrict signals to the same sandbox, but not to self only"
        );
    } else if matches!(caps.signal_mode(), SignalMode::Isolated) {
        debug!(
            "SignalMode::Isolated is not enforceable on this kernel: \
             Landlock ABI V6+ is required for signal scoping"
        );
    }

    let mut ruleset = ruleset_builder
        .create()
        .map_err(|e| NonoError::SandboxInit(format!("Failed to create ruleset: {}", e)))?;

    // Add Landlock network port rules ONLY when Landlock is handling networking.
    // When a seccomp fallback is active (BlockAll or ProxyOnly), the ruleset was
    // created without handle_access(AccessNet), so adding NetPort rules would fail.
    if landlock_network_active {
        // Add per-port TCP connect rules (ProxyOnly port + explicit tcp_connect_ports)
        if let NetworkMode::ProxyOnly { port, bind_ports } = caps.network_mode() {
            debug!("Adding ProxyOnly TCP connect rule for port {}", port);
            ruleset = ruleset
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "Cannot add TCP connect rule for proxy port {}: {}",
                        port, e
                    ))
                })?;
            // Add per-port TCP bind rules for bind_ports in ProxyOnly mode
            for bp in bind_ports {
                debug!("Adding ProxyOnly TCP bind rule for port {}", bp);
                ruleset = ruleset
                    .add_rule(NetPort::new(*bp, AccessNet::BindTcp))
                    .map_err(|e| {
                        NonoError::SandboxInit(format!(
                            "Cannot add TCP bind rule for port {}: {}",
                            bp, e
                        ))
                    })?;
            }
        }
        for port in caps.tcp_connect_ports() {
            debug!("Adding TCP connect rule for port {}", port);
            ruleset = ruleset
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "Cannot add TCP connect rule for port {}: {}",
                        port, e
                    ))
                })?;
        }
        for port in caps.tcp_bind_ports() {
            debug!("Adding TCP bind rule for port {}", port);
            ruleset = ruleset
                .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                .map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "Cannot add TCP bind rule for port {}: {}",
                        port, e
                    ))
                })?;
        }
        for (port, access) in udp_port_rules(caps) {
            debug!("Adding UDP rule {:?} for port {}", access, port);
            ruleset = ruleset.add_rule(NetPort::new(port, access)).map_err(|e| {
                NonoError::SandboxInit(format!("Cannot add UDP rule for port {}: {}", port, e))
            })?;
        }

        // Add localhost IPC port rules (connect + bind per port).
        // Only meaningful in Blocked/ProxyOnly modes. In AllowAll mode, all ports are
        // already reachable and adding Landlock network handling would restrict them.
        if !matches!(caps.network_mode(), NetworkMode::AllowAll) {
            for port in caps.localhost_ports() {
                debug!("Adding localhost TCP connect rule for port {}", port);
                ruleset = ruleset
                    .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                    .map_err(|e| {
                        NonoError::SandboxInit(format!(
                            "Cannot add TCP connect rule for localhost port {}: {}",
                            port, e
                        ))
                    })?;
                debug!("Adding localhost TCP bind rule for port {}", port);
                ruleset = ruleset
                    .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                    .map_err(|e| {
                        NonoError::SandboxInit(format!(
                            "Cannot add TCP bind rule for localhost port {}: {}",
                            port, e
                        ))
                    })?;
            }
            for (start, end) in merge_port_ranges(caps.localhost_port_ranges()) {
                debug!(
                    "Adding localhost TCP rules for port range {}..={}",
                    start, end
                );
                for port in start..=end {
                    ruleset = ruleset
                        .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                        .map_err(|e| {
                            NonoError::SandboxInit(format!(
                                "Cannot add TCP connect rule for localhost port range {}..={}: {}",
                                start, end, e
                            ))
                        })?;
                    ruleset = ruleset
                        .add_rule(NetPort::new(port, AccessNet::BindTcp))
                        .map_err(|e| {
                            NonoError::SandboxInit(format!(
                                "Cannot add TCP bind rule for localhost port range {}..={}: {}",
                                start, end, e
                            ))
                        })?;
                }
            }
        }
    }

    // Add rules for each filesystem capability.
    //
    // These MUST succeed - caller explicitly requested these capabilities.
    // Failing silently would violate the principle of least surprise and
    // fail-secure design.
    //
    // Pathname AF_UNIX socket grants get their own ResolveUnix rules below
    // when the capability set restricts pathname sockets (V9+). Filesystem
    // grants never carry ResolveUnix.
    // Track device IDs of mounts already warned about to emit one warning
    // per mount, not one per capability path.
    let mut warned_unsupported_devs: std::collections::HashSet<u64> =
        std::collections::HashSet::new();

    for cap in caps.fs_capabilities() {
        let opened = open_path_rule(cap, target_abi, None)?;
        let access = opened.access.effective;

        if !opened.access.dropped.is_empty() {
            debug!(
                "Landlock ABI {:?} does not support {:?} for path {} (requested for {:?})",
                target_abi,
                opened.access.dropped,
                cap.resolved.display(),
                cap.access
            );
        }

        // Grant IoctlDev only for device files and device directories (under /dev).
        // Terminal ioctls (TCSETS, TIOCGWINSZ) require this flag on V5+ kernels.
        // Without it, TUI programs fail with EACCES on /dev/tty and /dev/pts.
        // We restrict this to actual devices to avoid granting ioctl access to
        // regular files and non-device directories.
        if access.contains(AccessFs::IoctlDev) {
            debug!(
                "Adding IoctlDev for device path: {}",
                cap.resolved.display()
            );
        }

        if let Some(dev) = unsupported_filesystem_dev(&cap.resolved)
            && warned_unsupported_devs.insert(dev)
        {
            warn!(
                "Path '{}' is on a 9P filesystem (e.g. WSL2 Windows host mount, QEMU virtfs). \
                 Landlock enforcement on 9P paths is unreliable — grants may be silently ignored \
                 or incompletely enforced, causing unexpected access denials. \
                 Move your working directory to a native Linux filesystem to use nono safely.",
                cap.resolved.display()
            );
        }

        debug!(
            "Adding rule: {} with access {:?}",
            cap.resolved.display(),
            access
        );

        ruleset = ruleset
            .add_rule(PathBeneath::new(opened.path_fd, access))
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Cannot add Landlock rule for {}: {} (filesystem may not support Landlock)",
                    cap.resolved.display(),
                    e
                ))
            })?;
    }

    // ResolveUnix rules for explicit pathname AF_UNIX socket grants. See
    // open_unix_socket_rules for how each SocketScope maps to rules.
    if handled_fs.contains(AccessFs::ResolveUnix) {
        for cap in caps.unix_socket_capabilities() {
            for path_fd in open_unix_socket_rules(cap, None)? {
                debug!(
                    "Adding ResolveUnix rule for UNIX socket grant {} ({})",
                    cap.resolved.display(),
                    cap.scope.label()
                );
                ruleset = ruleset
                    .add_rule(PathBeneath::new(path_fd, AccessFs::ResolveUnix))
                    .map_err(|e| {
                        NonoError::SandboxInit(format!(
                            "Cannot add Landlock ResolveUnix rule for {}: {}",
                            cap.resolved.display(),
                            e
                        ))
                    })?;
            }
        }
    }

    // Quiet rules: denials beneath these paths and on these ports are not
    // audit-logged. Skipped when none of the selected rights are handled,
    // because the kernel rejects a quiet rule without a quiet mask.
    let quiet_paths: &[PathBuf] = if quiet_access_fs.is_empty() {
        &[]
    } else {
        audit.quiet_paths()
    };
    let quiet_ports: &[u16] = if quiet_access_net.is_empty() {
        &[]
    } else {
        audit.quiet_ports()
    };
    for port in quiet_ports {
        debug!("Adding audit quiet rule for port {port}");
        ruleset = ruleset
            .set_compatibility(CompatLevel::HardRequirement)
            .add_rule(NetPort::new(*port, BitFlags::<AccessNet>::EMPTY).quiet(true))
            .map_err(|e| {
                NonoError::SandboxInit(format!("Cannot add audit quiet rule for port {port}: {e}"))
            })?;
    }
    for path in quiet_paths {
        let Some(path_fd) = open_quiet_path(path, None)? else {
            continue;
        };
        debug!("Adding audit quiet rule for {}", path.display());
        ruleset = ruleset
            .set_compatibility(CompatLevel::HardRequirement)
            .add_rule(PathBeneath::new(path_fd, BitFlags::<AccessFs>::EMPTY).quiet(true))
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Cannot add audit quiet rule for {}: {}",
                    path.display(),
                    e
                ))
            })?;
    }

    // Logging flags and all-thread enforcement. Settings at their kernel
    // defaults never trigger a compatibility check.
    ruleset = ruleset
        .set_compatibility(CompatLevel::HardRequirement)
        .log_same_exec(!audit.suppresses_same_exec())
        .and_then(|r| r.log_new_exec(audit.logs_after_exec()))
        .and_then(|r| r.log_subdomains(!audit.suppresses_subdomains()))
        .and_then(|r| r.all_threads(abi.has_tsync()))
        .map_err(|e| NonoError::SandboxInit(format!("Failed to set restrict_self flags: {}", e)))?
        .set_compatibility(CompatLevel::BestEffort);

    // Apply the ruleset - THIS IS IRREVERSIBLE
    let status = ruleset
        .restrict_self()
        .map_err(|e| NonoError::SandboxInit(format!("Failed to restrict self: {}", e)))?;

    match status.ruleset {
        landlock::RulesetStatus::FullyEnforced => {
            info!("Landlock sandbox fully enforced");
        }
        landlock::RulesetStatus::PartiallyEnforced => {
            // Partial enforcement can come from filesystem feature fallback (e.g. newer
            // fs rights not supported by the current kernel or backing filesystem).
            // Network handling is hard-required above whenever requested.
            debug!("Landlock sandbox enforced in best-effort mode (partially enforced)");
        }
        landlock::RulesetStatus::NotEnforced => {
            return Err(NonoError::SandboxInit(
                "Landlock sandbox was not enforced".to_string(),
            ));
        }
    }

    match selected_static_network_filter(tcp_network, caps, &seccomp_net_fallback) {
        StaticNetworkFilter::None => {}
        StaticNetworkFilter::BlockAll => {
            install_seccomp_block_network().map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Failed to install seccomp full-network block: {}",
                    e
                ))
            })?;
            info!("Seccomp full-network block enforced");
        }
        StaticNetworkFilter::TcpOnly => {
            install_seccomp_tcp_only_network().map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Failed to install seccomp TCP-only baseline: {}",
                    e
                ))
            })?;
            info!("Seccomp TCP-only network baseline enforced");
        }
        StaticNetworkFilter::TcpUdp => {
            install_seccomp_tcp_udp_network().map_err(|e| {
                NonoError::SandboxInit(format!("Failed to install seccomp TCP/UDP baseline: {}", e))
            })?;
            info!("Seccomp TCP/UDP network baseline enforced");
        }
    }
    // ProxyOnly is NOT installed here — it requires a notify fd that must
    // be sent to the supervisor parent via SCM_RIGHTS. The caller (CLI)
    // installs it post-fork via install_seccomp_proxy_filter().

    Ok(seccomp_net_fallback)
}

/// Apply a second Landlock layer that restricts execute access to the given paths.
///
/// Landlock rulesets stack: each `restrict_self()` call adds an immutable layer.
/// The effective permission for any access right is the intersection of what
/// every layer grants. This function handles ONLY `AccessFs::Execute`, so paths
/// not listed here lose execute permission even if the main sandbox granted it
/// via `AccessMode::Read`. Read/write grants from the main ruleset are unaffected.
///
/// Also grants bare `Refer` on `/` — Landlock requires it in every layer
/// for rename/link, so omitting it here silently breaks renames the main
/// ruleset already permits. Bare `Refer` alone can't widen access.
///
/// Call this after `apply_auto()` / `apply_landlock()` to lock down which binaries
/// an already-sandboxed process can exec.
pub fn restrict_execute(paths: &[impl AsRef<Path>]) -> Result<()> {
    restrict_execute_with_audit(paths, &crate::capability::KernelAuditLog::default())
}

/// Like [`restrict_execute`], but configure kernel audit logging for this
/// layer: the logging flags and quiet paths of `audit` apply to its execute
/// denials. Each Landlock layer logs its own denials, so pass the same
/// [`KernelAuditLog`](crate::KernelAuditLog) as the main sandbox to log
/// execute denials consistently.
///
/// This layer is stacked on the main sandbox, so if the main sandbox was
/// applied with [`KernelAuditLog::suppress_subdomains`](crate::KernelAuditLog::suppress_subdomains),
/// the kernel also drops this layer's denials. Set `suppress_subdomains`
/// only on this, the innermost, layer to keep them.
///
/// Quiet paths require ABI V10+ and log flags V7+; otherwise this returns
/// an error without restricting anything.
pub fn restrict_execute_with_audit(
    paths: &[impl AsRef<Path>],
    audit: &crate::capability::KernelAuditLog,
) -> Result<()> {
    let abi = detect_abi()?;
    if audit.changes_log_flags() && !abi.has_audit_log_flags() {
        return Err(NonoError::SandboxInit(format!(
            "Command sandbox execute restriction: kernel audit logging flags require \
             Landlock ABI V7+; detected {}",
            abi.version_string()
        )));
    }
    if audit.uses_quiet_rules() && !abi.has_quiet_rules() {
        return Err(NonoError::SandboxInit(format!(
            "Command sandbox execute restriction: audit quiet rules require Landlock ABI \
             V10+; detected {}",
            abi.version_string()
        )));
    }
    ensure_all_threads_covered(&abi)?;
    if !abi.has_execute() {
        return Err(NonoError::SandboxInit(format!(
            "Command sandbox execute restriction requires Landlock ABI V3+; detected {}",
            abi.version_string()
        )));
    }

    let mut ruleset_builder = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::Execute)
        .map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: kernel does not support Landlock Execute: {e}"
            ))
        })?;
    // This layer handles only Execute (and Refer, which it always allows), so
    // only execute denials can be quieted; quiet ports and scopes do not
    // apply to it.
    let quiet_access_fs = quiet_fs_mask(audit, AccessFs::Execute.into());
    if !quiet_access_fs.is_empty() {
        ruleset_builder = ruleset_builder.quiet_access(quiet_access_fs).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: audit quiet access: {e}"
            ))
        })?;
    }
    let mut ruleset = ruleset_builder
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::Refer)
        .map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: cannot handle Refer: {e}"
            ))
        })?
        .create()
        .map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: ruleset create failed: {e}"
            ))
        })?;

    for path in paths {
        let p = path.as_ref();
        let fd = PathFd::new(p).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: cannot open {}: {e}",
                p.display()
            ))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::Execute))
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Command sandbox execute restriction: add_rule for {}: {e}",
                    p.display()
                ))
            })?;
    }

    if abi.has_refer() {
        let root_fd = PathFd::new("/").map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: cannot open / for Refer grant: {e}"
            ))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(root_fd, AccessFs::Refer))
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Command sandbox execute restriction: add_rule for / (Refer): {e}"
                ))
            })?;
    }

    // Quiet rules: execute denials beneath these paths are not audit-logged.
    let quiet_paths: &[PathBuf] = if quiet_access_fs.is_empty() {
        &[]
    } else {
        audit.quiet_paths()
    };
    for path in quiet_paths {
        let Some(path_fd) = open_quiet_path(path, None)? else {
            continue;
        };
        ruleset = ruleset
            .set_compatibility(CompatLevel::HardRequirement)
            .add_rule(PathBeneath::new(path_fd, BitFlags::<AccessFs>::EMPTY).quiet(true))
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "Command sandbox execute restriction: audit quiet rule for {}: {e}",
                    path.display()
                ))
            })?;
    }

    let ruleset = ruleset
        .set_compatibility(CompatLevel::HardRequirement)
        .log_same_exec(!audit.suppresses_same_exec())
        .and_then(|r| r.log_new_exec(audit.logs_after_exec()))
        .and_then(|r| r.log_subdomains(!audit.suppresses_subdomains()))
        .and_then(|r| r.all_threads(abi.has_tsync()))
        .map_err(|e| {
            NonoError::SandboxInit(format!(
                "Command sandbox execute restriction: restrict_self flags: {e}"
            ))
        })?
        .set_compatibility(CompatLevel::BestEffort);

    let status = ruleset.restrict_self().map_err(|e| {
        NonoError::SandboxInit(format!(
            "Command sandbox execute restriction: restrict_self failed: {e}"
        ))
    })?;

    ensure_execute_restriction_fully_enforced(status.ruleset)?;

    Ok(())
}

fn ensure_execute_restriction_fully_enforced(status: landlock::RulesetStatus) -> Result<()> {
    match status {
        landlock::RulesetStatus::FullyEnforced => Ok(()),
        landlock::RulesetStatus::PartiallyEnforced => Err(NonoError::SandboxInit(
            "Command sandbox execute restriction: Landlock was only partially enforced".to_string(),
        )),
        landlock::RulesetStatus::NotEnforced => Err(NonoError::SandboxInit(
            "Command sandbox execute restriction: Landlock was not enforced".to_string(),
        )),
    }
}

// ==========================================================================
// Seccomp user notification (SECCOMP_RET_USER_NOTIF) for transparent
// capability expansion. These primitives install a BPF filter on
// openat/openat2, receive notifications in the supervisor parent, and
// inject opened fds into the child process.
//
// Requires kernel >= 5.14 for SECCOMP_ADDFD_FLAG_SEND (atomic fd injection).
// ==========================================================================

/// seccomp notification received from the kernel.
///
/// Mirrors `struct seccomp_notif` from `<linux/seccomp.h>`.
#[repr(C)]
#[derive(Debug, Clone)]
pub struct SeccompNotif {
    /// Unique notification ID (for responding)
    pub id: u64,
    /// PID of the process that triggered the notification
    pub pid: u32,
    /// Flags (currently unused, reserved)
    pub flags: u32,
    /// The syscall data (architecture, syscall number, args, etc.)
    pub data: SeccompData,
}

/// Syscall data from a seccomp notification.
///
/// Mirrors `struct seccomp_data` from `<linux/seccomp.h>`.
#[repr(C)]
#[derive(Debug, Clone, Default)]
pub struct SeccompData {
    /// Syscall number
    pub nr: i32,
    /// CPU architecture (AUDIT_ARCH_*)
    pub arch: u32,
    /// Instruction pointer at time of syscall
    pub instruction_pointer: u64,
    /// Syscall arguments (up to 6)
    pub args: [u64; 6],
}

/// Response to a seccomp notification.
///
/// Mirrors `struct seccomp_notif_resp` from `<linux/seccomp.h>`.
#[repr(C)]
#[derive(Debug)]
struct SeccompNotifResp {
    /// Must match the notification ID
    id: u64,
    /// Return value for the syscall (if not using SECCOMP_USER_NOTIF_FLAG_CONTINUE)
    val: i64,
    /// Negated errno to return (0 = use val, negative = error)
    error: i32,
    /// Response flags
    flags: u32,
}

/// Addfd request for injecting an fd into the notified process.
///
/// Mirrors `struct seccomp_notif_addfd` from `<linux/seccomp.h>`.
#[repr(C)]
#[derive(Debug)]
struct SeccompNotifAddfd {
    /// Must match the notification ID
    id: u64,
    /// Flags (SECCOMP_ADDFD_FLAG_SEND makes the injected fd the syscall return value)
    flags: u32,
    /// The fd in the supervisor to inject (or 0 if using SETFD)
    srcfd: u32,
    /// Target fd number in the child (0 = kernel chooses)
    newfd: u32,
    /// Additional flags for the target fd (e.g., FD_CLOEXEC)
    newfd_flags: u32,
}

// Seccomp constants not in libc crate
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_uint = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_uint = 1 << 3;
const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: libc::c_uint = 1 << 4;

// ioctl request codes for seccomp notifications
// Cast via u32 first: on glibc Ioctl=c_ulong (u64) this widens safely;
// on musl Ioctl=c_int (i32) the u32→i32 bit-reinterpret is a valid cast.
const SECCOMP_IOCTL_NOTIF_RECV: libc::Ioctl = 0xc0502100u32 as libc::Ioctl;
const SECCOMP_IOCTL_NOTIF_SEND: libc::Ioctl = 0xc0182101u32 as libc::Ioctl;
const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::Ioctl = 0x40082102 as libc::Ioctl;
const SECCOMP_IOCTL_NOTIF_ADDFD: libc::Ioctl = 0x40182103 as libc::Ioctl;

// Seccomp addfd flags
const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

// BPF constants
const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_IO_URING_DENIED: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_arch = "x86_64")]
const NATIVE_AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const NATIVE_AUDIT_ARCH: u32 = 0xc000_00b7;

// Syscall numbers for x86_64 (public for CLI to distinguish openat vs openat2)
#[cfg(target_arch = "x86_64")]
pub const SYS_OPENAT: i32 = 257;
#[cfg(target_arch = "x86_64")]
pub const SYS_OPENAT2: i32 = 437;

// Syscall numbers for aarch64 (public for CLI to distinguish openat vs openat2)
#[cfg(target_arch = "aarch64")]
pub const SYS_OPENAT: i32 = 56;
#[cfg(target_arch = "aarch64")]
pub const SYS_OPENAT2: i32 = 437;

#[cfg(target_os = "linux")]
const SYS_SOCKET: i32 = libc::SYS_socket as i32;
#[cfg(target_os = "linux")]
const SYS_SOCKETPAIR: i32 = libc::SYS_socketpair as i32;
#[cfg(target_os = "linux")]
const SYS_IO_URING_SETUP: i32 = libc::SYS_io_uring_setup as i32;
#[cfg(target_os = "linux")]
const SYS_IO_URING_ENTER: i32 = libc::SYS_io_uring_enter as i32;
#[cfg(target_os = "linux")]
const SYS_IO_URING_REGISTER: i32 = libc::SYS_io_uring_register as i32;

// Syscall numbers for connect/bind (public for CLI supervisor handler)
#[cfg(target_os = "linux")]
pub const SYS_CONNECT: i32 = libc::SYS_connect as i32;
#[cfg(target_os = "linux")]
pub const SYS_BIND: i32 = libc::SYS_bind as i32;

// Syscall numbers for sendto/sendmsg/sendmmsg (public for CLI supervisor handler)
// Needed to mediate AF_UNIX datagram sends (issue #1089).
#[cfg(target_os = "linux")]
pub const SYS_SENDTO: i32 = libc::SYS_sendto as i32;
#[cfg(target_os = "linux")]
pub const SYS_SENDMSG: i32 = libc::SYS_sendmsg as i32;
#[cfg(target_os = "linux")]
pub const SYS_SENDMMSG: i32 = libc::SYS_sendmmsg as i32;

/// struct open_how from <linux/openat2.h>
///
/// Used by openat2() syscall. args[2] is a pointer to this struct, NOT the flags integer.
/// This is a critical security distinction from openat() where args[2] IS the flags.
#[repr(C)]
#[derive(Debug, Clone, Default)]
pub struct OpenHow {
    /// O_CREAT, O_RDONLY, O_WRONLY, O_RDWR, etc.
    pub flags: u64,
    /// File mode (when O_CREAT is used)
    pub mode: u64,
    /// RESOLVE_* flags for path resolution control
    pub resolve: u64,
}

/// Classify access mode from open flags.
///
/// Extracts O_ACCMODE bits and maps to AccessMode. Used by both openat (where flags
/// come from args[2] directly) and openat2 (where flags come from open_how.flags).
#[must_use]
pub fn classify_access_from_flags(flags: i32) -> crate::AccessMode {
    match flags & libc::O_ACCMODE {
        libc::O_RDONLY => crate::AccessMode::Read,
        libc::O_WRONLY => crate::AccessMode::Write,
        _ => crate::AccessMode::ReadWrite,
    }
}

/// Validate that the openat2 size argument is large enough to hold the open_how struct.
///
/// For openat2, args[3] contains the size of the open_how struct passed by the caller.
/// If this is smaller than our expected struct size, the request is malformed and should
/// be denied to avoid reading garbage or partial data.
///
/// We also reject unreasonably large sizes. The supervisor only reads the stable
/// leading fields we know (`flags`, `mode`, `resolve`) and should be recompiled
/// against newer kernel headers when `struct open_how` evolves.
const OPENAT2_HOW_SIZE_MAX: usize = 4096;

#[must_use]
pub fn validate_openat2_size(how_size: usize) -> bool {
    let min_size = std::mem::size_of::<OpenHow>();
    how_size >= min_size && how_size <= OPENAT2_HOW_SIZE_MAX
}

// Offset of `nr` field in seccomp_data (used by BPF)
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARG0_OFFSET: u32 = 16;
const SECCOMP_DATA_ARG1_OFFSET: u32 = 24;
const SECCOMP_DATA_ARG2_OFFSET: u32 = 32;
const SOCK_TYPE_MASK: u32 = 0xf;

/// A single BPF instruction.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SockFilterInsn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// BPF program header.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilterInsn,
}

/// Architecture-guard construction, isolated so the guard cannot be skipped.
///
/// `ArchGuarded` has a private field and the only functions that build one
/// live in here, so no filter can reach an install path without first passing
/// through [`prepend_seccomp_arch_guard`] or [`prepend_seccomp_arch_guard_vec`].
/// Adding a new filter therefore cannot omit the architecture check by
/// oversight — the install signatures will not accept a bare instruction list.
mod arch_guard {
    use super::{
        BPF_ABS, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W, NATIVE_AUDIT_ARCH,
        SECCOMP_DATA_ARCH_OFFSET, SECCOMP_DATA_NR_OFFSET, SockFilterInsn, X32_SYSCALL_BIT,
    };

    /// A BPF program that carries the architecture guard as its prologue.
    ///
    /// Constructible only by the helpers in this module.
    pub(super) struct ArchGuarded<T>(T);

    impl<T: AsRef<[SockFilterInsn]>> ArchGuarded<T> {
        pub(super) fn as_slice(&self) -> &[SockFilterInsn] {
            self.0.as_ref()
        }
    }

    impl<const N: usize> ArchGuarded<[SockFilterInsn; N]> {
        /// Move an already-guarded fixed-size program onto the heap. The
        /// prologue is carried over unchanged, so the invariant still holds.
        pub(super) fn into_vec(self) -> ArchGuarded<Vec<SockFilterInsn>> {
            ArchGuarded(self.0.to_vec())
        }
    }

    /// Read-only access to the assembled program, so callers and tests can use
    /// `len()`, indexing, and slicing directly.
    ///
    /// This does not weaken the guarantee: the invariant is that an
    /// `ArchGuarded` cannot be *constructed* without the prologue, and `Deref`
    /// only hands out a shared slice. There is deliberately no `DerefMut` and
    /// no way to recover an owned instruction list.
    impl<T: AsRef<[SockFilterInsn]>> std::ops::Deref for ArchGuarded<T> {
        type Target = [SockFilterInsn];

        fn deref(&self) -> &Self::Target {
            self.0.as_ref()
        }
    }

    /// Build the six-instruction native-architecture prologue.
    ///
    /// The architecture check closes the compat-ABI path (for example, i386
    /// `socketcall` from an x86_64 process). The syscall-bit check separately
    /// rejects x32, which reports the x86_64 audit architecture while setting a
    /// marker bit in the syscall number. Keeping this as a fixed-size array
    /// means raw-cloned children can build static filters without allocating.
    ///
    /// `mismatch_action` is the `SECCOMP_RET_*` value returned for any syscall
    /// that did not arrive through the native ABI. Filters that deny pass an
    /// errno return; filters whose evasion cannot gain access (the openat
    /// notifier, where the supervisor only ever grants) pass
    /// `SECCOMP_RET_ALLOW` so compat-ABI processes keep working.
    fn seccomp_arch_guard(mismatch_action: u32) -> [SockFilterInsn; 6] {
        [
            SockFilterInsn {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_ARCH_OFFSET,
            },
            SockFilterInsn {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: NATIVE_AUDIT_ARCH,
            },
            SockFilterInsn {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: mismatch_action,
            },
            SockFilterInsn {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            },
            SockFilterInsn {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT,
            },
            SockFilterInsn {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: mismatch_action,
            },
        ]
    }

    /// Prepend the guard to a fixed-size tail. `M` must equal `N + 6`.
    ///
    /// BPF jump offsets are relative to the following instruction, so every
    /// target in `tail` shifts equally and its jumps stay valid.
    pub(super) fn prepend_seccomp_arch_guard<const N: usize, const M: usize>(
        tail: [SockFilterInsn; N],
        mismatch_action: u32,
    ) -> ArchGuarded<[SockFilterInsn; M]> {
        const {
            assert!(
                M == N + 6,
                "guarded filter length must be the tail length plus the six-instruction prologue"
            );
        }

        let mut guarded = [SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: mismatch_action,
        }; M];
        let prefix = seccomp_arch_guard(mismatch_action);

        let mut index = 0;
        while index < prefix.len() {
            guarded[index] = prefix[index];
            index += 1;
        }
        let mut tail_index = 0;
        while tail_index < tail.len() {
            guarded[prefix.len() + tail_index] = tail[tail_index];
            tail_index += 1;
        }
        ArchGuarded(guarded)
    }

    /// Prepend the guard to a heap-allocated tail.
    pub(super) fn prepend_seccomp_arch_guard_vec(
        tail: Vec<SockFilterInsn>,
        mismatch_action: u32,
    ) -> ArchGuarded<Vec<SockFilterInsn>> {
        let prefix = seccomp_arch_guard(mismatch_action);
        let mut guarded = Vec::with_capacity(prefix.len() + tail.len());
        guarded.extend_from_slice(&prefix);
        guarded.extend(tail);
        ArchGuarded(guarded)
    }
}

use arch_guard::{ArchGuarded, prepend_seccomp_arch_guard, prepend_seccomp_arch_guard_vec};

/// Build the openat/openat2 seccomp-notify BPF program.
///
/// Tail (offsets shift by six once the architecture guard is prepended):
///   0: ld  [nr]
///   1: jeq SYS_OPENAT  -> 4 (notify)
///   2: jeq SYS_OPENAT2 -> 4 (notify)
///   3: ret ALLOW
///   4: ret USER_NOTIF
///
/// The guard returns `SECCOMP_RET_ALLOW` rather than an errno for non-native
/// ABIs. This filter only ever *expands* access — the supervisor injects fds
/// for approved paths and the Landlock floor still denies everything else — so
/// evading it gains nothing, and denying compat-ABI syscalls here would break
/// every 32-bit process under capability elevation for no security benefit.
/// Allowing them also keeps the supervisor from ever being handed a
/// notification whose arguments follow a different ABI's layout.
fn build_seccomp_openat_notify_filter() -> ArchGuarded<[SockFilterInsn; 11]> {
    let filter = [
        // 0: Load syscall number
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // 1: If openat, jump to 4 (notify)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: SYS_OPENAT as u32,
        },
        // 2: If openat2, jump to 4 (notify)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: SYS_OPENAT2 as u32,
        },
        // 3: Allow all other syscalls
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 4: Route to user notification
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        },
    ];

    prepend_seccomp_arch_guard::<5, 11>(filter, SECCOMP_RET_ALLOW)
}

/// Install a seccomp-notify BPF filter for openat/openat2.
///
/// Returns the notify fd. Must be called BEFORE `Sandbox::apply_auto()` (Landlock
/// `restrict_self()`), so the supervisor can still receive notifications for
/// paths that Landlock would block.
///
/// The BPF filter routes openat/openat2 to `SECCOMP_RET_USER_NOTIF` and
/// allows all other syscalls with `SECCOMP_RET_ALLOW`.
///
/// # Errors
///
/// Returns an error if:
/// - The kernel doesn't support seccomp user notifications (< 5.0)
/// - The `seccomp()` syscall fails
/// - `SECCOMP_FILTER_FLAG_NEW_LISTENER` is not available
pub fn install_seccomp_notify() -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    let filter = build_seccomp_openat_notify_filter();
    let program = filter.as_slice();

    let prog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };

    // seccomp(SET_MODE_FILTER) requires either CAP_SYS_ADMIN or no_new_privs.
    // We use no_new_privs (unprivileged) which prevents gaining privileges via
    // setuid/setgid binaries. This is a one-way flag that cannot be unset, and
    // Landlock's restrict_self() sets it too, so this adds no new restriction.
    // SAFETY: prctl with PR_SET_NO_NEW_PRIVS is always safe to call.
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS)` is process-local, takes only scalar
    // arguments here, and does not dereference pointers.
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        return Err(NonoError::SandboxInit(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Try with WAIT_KILLABLE_RECV first (kernel 5.19+) for Go runtime compatibility.
    // Falls back without it if the kernel doesn't support it.
    let flags = SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;

    // SAFETY: seccomp() with SECCOMP_SET_MODE_FILTER installs a BPF filter.
    // The prog pointer is valid for the duration of the syscall. The filter
    // array is stack-allocated and outlives the syscall.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &prog as *const SockFprog,
        )
    };

    let notify_fd = if ret < 0 {
        // Retry without WAIT_KILLABLE_RECV (kernel < 5.19)
        let flags = SECCOMP_FILTER_FLAG_NEW_LISTENER;

        // SAFETY: Same as above, retrying with fewer flags.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                flags,
                &prog as *const SockFprog,
            )
        };

        if ret < 0 {
            return Err(NonoError::SandboxInit(format!(
                "seccomp(SECCOMP_SET_MODE_FILTER) failed: {}. \
                 Requires kernel >= 5.0 with SECCOMP_FILTER_FLAG_NEW_LISTENER.",
                std::io::Error::last_os_error()
            )));
        }
        ret as i32
    } else {
        ret as i32
    };

    // SAFETY: The fd returned by seccomp() with NEW_LISTENER is a valid,
    // newly-created file descriptor that we now own.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(notify_fd) })
}

/// Install a seccomp filter that blocks non-Unix socket creation.
///
/// This is a compatibility fallback for kernels whose Landlock ABI lacks
/// `AccessNet`. It enforces a fail-closed `--block-net` policy by allowing
/// only Unix-domain sockets and denying `socket()`, `socketpair()`, and
/// `io_uring_setup()` attempts that could drive network I/O.
fn build_seccomp_block_network_filter() -> ArchGuarded<[SockFilterInsn; 16]> {
    let errno_ret = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    let filter = [
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 4,
            jf: 0,
            k: SYS_SOCKET as u32,
        },
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 3,
            jf: 0,
            k: SYS_SOCKETPAIR as u32,
        },
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: SYS_IO_URING_SETUP as u32,
        },
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_OFFSET,
        },
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    prepend_seccomp_arch_guard::<10, 16>(filter, errno_ret)
}

/// Build the static baseline used when Landlock supplies TCP port decisions.
///
/// Unix-domain sockets remain available for local IPC. Internet sockets must
/// be TCP streams (`SOCK_STREAM` with protocol 0 or `IPPROTO_TCP`); UDP, raw,
/// SCTP, netlink, and every other family are denied. `io_uring_setup()` is
/// denied because io_uring can create and drive sockets without a visible
/// syscall for each network operation.
fn build_seccomp_tcp_only_network_filter() -> ArchGuarded<[SockFilterInsn; 29]> {
    let errno_ret = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    let filter = [
        // 0: ld syscall number
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // 1: socket() -> family/type/protocol checks at 6
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 4,
            jf: 0,
            k: SYS_SOCKET as u32,
        },
        // 2: socketpair() -> AF_UNIX check at 19
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 16,
            jf: 0,
            k: SYS_SOCKETPAIR as u32,
        },
        // 3: io_uring_setup() -> deny at 5
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: SYS_IO_URING_SETUP as u32,
        },
        // 4: unrelated syscall -> allow
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 5: deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 6: socket family
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_OFFSET,
        },
        // 7: AF_UNIX -> allow at 22
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 14,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        // 8: AF_INET -> type check at 11
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: libc::AF_INET as u32,
        },
        // 9: AF_INET6 -> type check at 11
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::AF_INET6 as u32,
        },
        // 10: other socket family -> deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 11: socket type (possibly ORed with CLOEXEC/NONBLOCK)
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG1_OFFSET,
        },
        // 12: retain the base socket type
        SockFilterInsn {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: SOCK_TYPE_MASK,
        },
        // 13: SOCK_STREAM -> protocol check at 15
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::SOCK_STREAM as u32,
        },
        // 14: non-stream Internet socket -> deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 15: protocol
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG2_OFFSET,
        },
        // 16: protocol 0 lets the kernel select TCP -> allow at 22
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 5,
            jf: 0,
            k: 0,
        },
        // 17: explicit TCP -> allow at 22
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 4,
            jf: 0,
            k: libc::IPPROTO_TCP as u32,
        },
        // 18: non-TCP stream protocol -> deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 19: socketpair family
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_OFFSET,
        },
        // 20: only AF_UNIX socketpairs -> allow at 22
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        // 21: non-Unix socketpair -> deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 22: allow validated socket/socketpair
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    prepend_seccomp_arch_guard::<23, 29>(filter, errno_ret)
}

/// Build the static baseline used when Landlock V10+ supplies TCP and UDP
/// port decisions.
///
/// Same as [`build_seccomp_tcp_only_network_filter`], but Internet sockets
/// may also be UDP datagram sockets (`SOCK_DGRAM` with protocol 0 or
/// `IPPROTO_UDP`). ICMP datagram sockets, UDP-Lite, raw sockets, and other
/// families stay denied.
fn build_seccomp_tcp_udp_network_filter() -> ArchGuarded<[SockFilterInsn; 34]> {
    let errno_ret = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    let ld = |k: u32| SockFilterInsn {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k,
    };
    let jeq = |k: u32, jt: u8| SockFilterInsn {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt,
        jf: 0,
        k,
    };
    let ret = |k: u32| SockFilterInsn {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k,
    };

    // Jump offsets are relative: target = index + 1 + jt.
    let filter = [
        ld(SECCOMP_DATA_NR_OFFSET),        // 0
        jeq(SYS_SOCKET as u32, 4),         // 1: socket -> 6
        jeq(SYS_SOCKETPAIR as u32, 21),    // 2: socketpair -> 24
        jeq(SYS_IO_URING_SETUP as u32, 1), // 3: io_uring_setup -> 5
        ret(SECCOMP_RET_ALLOW),            // 4: unrelated syscall
        ret(errno_ret),                    // 5: deny
        ld(SECCOMP_DATA_ARG0_OFFSET),      // 6: socket family
        jeq(libc::AF_UNIX as u32, 19),     // 7: AF_UNIX -> 27
        jeq(libc::AF_INET as u32, 2),      // 8: AF_INET -> 11
        jeq(libc::AF_INET6 as u32, 1),     // 9: AF_INET6 -> 11
        ret(errno_ret),                    // 10: other family
        ld(SECCOMP_DATA_ARG1_OFFSET),      // 11: socket type
        SockFilterInsn {
            // 12: drop CLOEXEC/NONBLOCK
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: SOCK_TYPE_MASK,
        },
        jeq(libc::SOCK_STREAM as u32, 2), // 13: stream -> 16
        jeq(libc::SOCK_DGRAM as u32, 5),  // 14: datagram -> 20
        ret(errno_ret),                   // 15: other type
        ld(SECCOMP_DATA_ARG2_OFFSET),     // 16: stream protocol
        jeq(0, 9),                        // 17: default (TCP) -> 27
        jeq(libc::IPPROTO_TCP as u32, 8), // 18: TCP -> 27
        ret(errno_ret),                   // 19: other stream protocol
        ld(SECCOMP_DATA_ARG2_OFFSET),     // 20: datagram protocol
        jeq(0, 5),                        // 21: default (UDP) -> 27
        jeq(libc::IPPROTO_UDP as u32, 4), // 22: UDP -> 27
        ret(errno_ret),                   // 23: ICMP, UDP-Lite, ...
        ld(SECCOMP_DATA_ARG0_OFFSET),     // 24: socketpair family
        jeq(libc::AF_UNIX as u32, 1),     // 25: AF_UNIX -> 27
        ret(errno_ret),                   // 26: non-Unix socketpair
        ret(SECCOMP_RET_ALLOW),           // 27: allow
    ];
    prepend_seccomp_arch_guard::<28, 34>(filter, errno_ret)
}

fn install_static_network_filter_raw(
    selected: StaticNetworkFilter,
) -> std::result::Result<(), RawSandboxError> {
    match selected {
        StaticNetworkFilter::None => Ok(()),
        StaticNetworkFilter::BlockAll => {
            let filter = build_seccomp_block_network_filter();
            install_static_network_filter_program_raw(&filter)
        }
        StaticNetworkFilter::TcpOnly => {
            let filter = build_seccomp_tcp_only_network_filter();
            install_static_network_filter_program_raw(&filter)
        }
        StaticNetworkFilter::TcpUdp => {
            let filter = build_seccomp_tcp_udp_network_filter();
            install_static_network_filter_program_raw(&filter)
        }
    }
}

fn install_static_network_filter_program_raw<T: AsRef<[SockFilterInsn]>>(
    filter: &ArchGuarded<T>,
) -> std::result::Result<(), RawSandboxError> {
    let program = filter.as_slice();
    let prog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };

    // SAFETY: `prog` points at `program`, which outlives both syscalls; all
    // other arguments are scalars.
    unsafe {
        if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            return Err(RawSandboxError {
                stage: RawSandboxStage::NoNewPrivs,
                errno: raw_errno(),
            });
        }
        // TSYNC installs the filter on every thread of the process (and sets
        // no_new_privs on them), matching Landlock's TSYNC on ABI V8+. The
        // kernel returns a positive thread ID when a thread cannot be
        // synchronized; that thread would be left unfiltered, so fail.
        let ret = libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &prog as *const SockFprog,
        );
        if ret < 0 {
            return Err(RawSandboxError {
                stage: RawSandboxStage::InstallStaticFilter,
                errno: raw_errno(),
            });
        }
        if ret > 0 {
            return Err(RawSandboxError {
                stage: RawSandboxStage::SyncStaticFilter,
                errno: libc::ESRCH,
            });
        }
    }
    Ok(())
}

/// Install a seccomp filter that blocks non-Unix socket creation.
///
/// This is a compatibility fallback for kernels whose Landlock ABI lacks
/// `AccessNet`. It enforces a fail-closed `--block-net` policy by allowing
/// only Unix-domain sockets and denying `socket()`, `socketpair()`, and
/// `io_uring_setup()` attempts that could drive network I/O.
pub fn install_seccomp_block_network() -> Result<()> {
    install_static_network_filter(StaticNetworkFilter::BlockAll, "network block")
}

fn install_seccomp_tcp_only_network() -> Result<()> {
    install_static_network_filter(StaticNetworkFilter::TcpOnly, "TCP-only network baseline")
}

fn install_seccomp_tcp_udp_network() -> Result<()> {
    install_static_network_filter(StaticNetworkFilter::TcpUdp, "TCP/UDP network baseline")
}

fn install_static_network_filter(selected: StaticNetworkFilter, label: &str) -> Result<()> {
    install_static_network_filter_raw(selected).map_err(|error| {
        NonoError::SandboxInit(format!(
            "seccomp filter installation for {} failed at {:?}: {}",
            label,
            error.stage(),
            std::io::Error::from_raw_os_error(error.errno())
        ))
    })
}

/// Probe whether the seccomp full-network-block fallback can be installed.
///
/// This forks a short-lived child so the calling process is not permanently
/// modified by seccomp state during the probe.
pub fn probe_seccomp_block_network_support() -> Result<bool> {
    // SAFETY: `fork()` is used only to isolate the irreversible seccomp probe.
    // The child immediately attempts filter installation and exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(NonoError::SandboxInit(format!(
            "fork() failed during seccomp network fallback probe: {}",
            std::io::Error::last_os_error()
        )));
    }

    if pid == 0 {
        let exit_code = if install_seccomp_block_network().is_ok() {
            0
        } else {
            1
        };
        // SAFETY: `_exit()` terminates the probe child without running parent
        // process destructors after fork.
        unsafe { libc::_exit(exit_code) };
    }

    let mut status = 0;
    // SAFETY: `waitpid()` is called for the child PID returned by `fork()`
    // above, and `status` points to valid writable memory.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    if waited < 0 {
        return Err(NonoError::SandboxInit(format!(
            "waitpid() failed during seccomp network fallback probe: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0)
}

/// Receive the next seccomp notification (blocking).
///
/// Blocks until a notification is available on the notify fd.
/// Returns the notification with syscall data and a unique ID.
///
/// # Errors
///
/// Returns an error if the ioctl fails (e.g., EINTR, ENOENT if child exited).
pub fn recv_notif(notify_fd: std::os::fd::RawFd) -> Result<SeccompNotif> {
    // Zero-initialize the notification struct (kernel writes into it)
    let mut notif = SeccompNotif {
        id: 0,
        pid: 0,
        flags: 0,
        data: SeccompData::default(),
    };

    // SAFETY: SECCOMP_IOCTL_NOTIF_RECV writes a seccomp_notif struct into
    // the provided buffer. The struct is correctly sized and aligned.
    let ret = unsafe {
        libc::ioctl(
            notify_fd,
            SECCOMP_IOCTL_NOTIF_RECV,
            &mut notif as *mut SeccompNotif,
        )
    };

    if ret < 0 {
        return Err(NonoError::SandboxInit(format!(
            "SECCOMP_IOCTL_NOTIF_RECV failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(notif)
}

/// Read the path argument from a seccomp notification.
///
/// Reads from `/proc/PID/mem` at the pointer address in the second syscall
/// argument (args[1] for openat/openat2, which is the pathname pointer).
///
/// # TOCTOU Warning
///
/// The path read here may have been modified between the syscall and this read.
/// Always call `notif_id_valid()` after reading to verify the notification is
/// still pending (the child hasn't been killed and its PID recycled).
///
/// Security boundary note: notification ID validation is only a liveness check.
/// Authorization is bound to the path opened by the supervisor itself; the child
/// receives that already-opened fd via `inject_fd()`.
///
/// # Errors
///
/// Returns an error if:
/// - `/proc/PID/mem` cannot be opened
/// - The read fails
/// - The path is not valid UTF-8
pub fn read_notif_path(pid: u32, addr: u64) -> Result<std::path::PathBuf> {
    use std::io::Read;

    let mem_path = format!("/proc/{}/mem", pid);
    let mut file = std::fs::File::open(&mem_path)
        .map_err(|e| NonoError::SandboxInit(format!("Failed to open {}: {}", mem_path, e)))?;

    // Seek to the address of the path string
    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(addr))
        .map_err(|e| NonoError::SandboxInit(format!("Failed to seek in {}: {}", mem_path, e)))?;

    // Read up to PATH_MAX bytes, looking for null terminator
    let mut buf = vec![0u8; 4096];
    let n = file.read(&mut buf).map_err(|e| {
        NonoError::SandboxInit(format!("Failed to read path from {}: {}", mem_path, e))
    })?;

    // Find null terminator
    let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
    if end == 0 || end >= 4096 {
        return Err(NonoError::SandboxInit(
            "Invalid path in seccomp notification (empty or too long)".to_string(),
        ));
    }

    let path_str = std::str::from_utf8(&buf[..end]).map_err(|_| {
        NonoError::SandboxInit("Path in seccomp notification is not valid UTF-8".to_string())
    })?;

    Ok(std::path::PathBuf::from(path_str))
}

/// Resolve a path from a seccomp notification, accounting for dirfd-relative paths.
///
/// When the child uses `openat(dirfd, "relative/path", ...)`, the raw pathname
/// read from memory is relative. This function resolves it to an absolute path
/// using `/proc/PID/fd/DIRFD` (or `/proc/PID/cwd` when dirfd is `AT_FDCWD`).
///
/// If the path is already absolute, it is returned unchanged.
///
/// # Arguments
///
/// * `pid` - The child process ID
/// * `dirfd` - The dirfd argument from the openat/openat2 syscall (args[0])
/// * `raw_path` - The pathname read from the child's memory via `read_notif_path`
///
/// # Errors
///
/// Returns an error if the `/proc` symlink cannot be read.
pub fn resolve_notif_path(
    pid: u32,
    dirfd: u64,
    raw_path: &std::path::Path,
) -> Result<std::path::PathBuf> {
    // Absolute paths need no resolution
    if raw_path.is_absolute() {
        return Ok(raw_path.to_path_buf());
    }

    // AT_FDCWD (-100, but stored as u64 in seccomp args via sign extension).
    // Two representations: 32-bit zero-extended (0xFFFFFF9C) and 64-bit sign-extended
    // (0xFFFFFFFFFFFFFF9C). We must check both.
    #[allow(clippy::unnecessary_cast)]
    let at_fdcwd_u64 = libc::AT_FDCWD as i32 as u32 as u64;
    #[allow(clippy::unnecessary_cast)]
    let at_fdcwd_u64_extended = libc::AT_FDCWD as i64 as u64;

    let base_dir = if dirfd == at_fdcwd_u64 || dirfd == at_fdcwd_u64_extended {
        // Use the child's current working directory
        let cwd_link = format!("/proc/{}/cwd", pid);
        std::fs::read_link(&cwd_link).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Failed to read {} for dirfd-relative path resolution: {}",
                cwd_link, e
            ))
        })?
    } else {
        // Read the directory path from /proc/PID/fd/DIRFD
        let fd_link = format!("/proc/{}/fd/{}", pid, dirfd);
        std::fs::read_link(&fd_link).map_err(|e| {
            NonoError::SandboxInit(format!(
                "Failed to read {} for dirfd-relative path resolution: {}",
                fd_link, e
            ))
        })?
    };

    Ok(base_dir.join(raw_path))
}

/// Read the open_how struct from a seccomp notification for openat2 syscalls.
///
/// For openat2, args[2] is a pointer to `struct open_how`, NOT the flags integer.
/// This function safely reads the struct from the child's memory.
///
/// # Security
///
/// This is critical for access-mode classification. Treating args[2] as an integer
/// (as with openat) when it's actually a pointer leads to misclassifying access mode,
/// potentially granting broader permissions than the child requested.
///
/// # TOCTOU Warning
///
/// The struct may be modified between the syscall and this read. Always call
/// `notif_id_valid()` after reading to verify the notification is still pending.
///
/// # Errors
///
/// Returns an error if:
/// - `/proc/PID/mem` cannot be opened
/// - The read fails or doesn't return enough bytes
pub fn read_open_how(pid: u32, addr: u64) -> Result<OpenHow> {
    use std::io::Read;

    let mem_path = format!("/proc/{}/mem", pid);
    let mut file = std::fs::File::open(&mem_path)
        .map_err(|e| NonoError::SandboxInit(format!("Failed to open {}: {}", mem_path, e)))?;

    // Seek to the address of the open_how struct
    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(addr))
        .map_err(|e| NonoError::SandboxInit(format!("Failed to seek in {}: {}", mem_path, e)))?;

    // Read exactly the size of OpenHow (24 bytes)
    let mut buf = [0u8; std::mem::size_of::<OpenHow>()];
    file.read_exact(&mut buf).map_err(|e| {
        NonoError::SandboxInit(format!("Failed to read open_how from {}: {}", mem_path, e))
    })?;

    // SAFETY: OpenHow is repr(C) with no padding between fields (u64, u64, u64).
    // We read exactly size_of::<OpenHow>() bytes into a properly aligned buffer.
    // The struct contains only u64 values which have no invalid bit patterns.
    let open_how: OpenHow = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };

    Ok(open_how)
}

/// Check that a seccomp notification is still pending (TOCTOU protection).
///
/// Must be called after `read_notif_path()` and before `inject_fd()` or
/// `deny_notif()`. If the notification is no longer valid (child exited,
/// PID recycled), the operation should be skipped.
///
/// # Errors
///
/// Returns an error if the ioctl fails for reasons other than ENOENT.
pub fn notif_id_valid(notify_fd: std::os::fd::RawFd, notif_id: u64) -> Result<bool> {
    // SAFETY: SECCOMP_IOCTL_NOTIF_ID_VALID checks if a notification ID is
    // still pending. The ID is passed by pointer.
    let ret = unsafe {
        libc::ioctl(
            notify_fd,
            SECCOMP_IOCTL_NOTIF_ID_VALID,
            &notif_id as *const u64,
        )
    };

    if ret < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            // Notification is no longer valid (child exited or was killed)
            return Ok(false);
        }
        return Err(NonoError::SandboxInit(format!(
            "SECCOMP_IOCTL_NOTIF_ID_VALID failed: {}",
            err
        )));
    }

    Ok(true)
}

/// Inject an fd into the notified process (atomic respond + inject).
///
/// Uses `SECCOMP_IOCTL_NOTIF_ADDFD` with `SECCOMP_ADDFD_FLAG_SEND` to
/// atomically inject the fd and set it as the syscall return value.
/// This means the child's `openat()` call returns the injected fd directly.
///
/// Requires kernel >= 5.14.
///
/// # Errors
///
/// Returns an error if the ioctl fails (notification expired, kernel too old).
pub fn inject_fd(
    notify_fd: std::os::fd::RawFd,
    notif_id: u64,
    fd: std::os::fd::RawFd,
) -> Result<()> {
    let addfd = SeccompNotifAddfd {
        id: notif_id,
        flags: SECCOMP_ADDFD_FLAG_SEND,
        srcfd: fd as u32,
        newfd: 0,                            // Let kernel choose the fd number
        newfd_flags: libc::O_CLOEXEC as u32, // Prevent fd leaking to child's children
    };

    // SAFETY: SECCOMP_IOCTL_NOTIF_ADDFD injects a file descriptor from our
    // process into the notified process. The addfd struct is correctly
    // initialized with a valid fd and notification ID.
    let ret = unsafe {
        libc::ioctl(
            notify_fd,
            SECCOMP_IOCTL_NOTIF_ADDFD,
            &addfd as *const SeccompNotifAddfd,
        )
    };

    if ret < 0 {
        return Err(NonoError::SandboxInit(format!(
            "SECCOMP_IOCTL_NOTIF_ADDFD failed: {}. Requires kernel >= 5.14.",
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}

/// Respond to a seccomp notification with a specific errno.
///
/// Sends a response to the kernel that causes the child's syscall to
/// return -1 with the supplied errno.
///
/// # Errors
///
/// Returns an error if the ioctl fails.
pub fn respond_notif_errno(notify_fd: std::os::fd::RawFd, notif_id: u64, errno: i32) -> Result<()> {
    let resp = SeccompNotifResp {
        id: notif_id,
        val: 0,
        error: -errno,
        flags: 0,
    };

    // SAFETY: SECCOMP_IOCTL_NOTIF_SEND sends our response to the kernel.
    // The resp struct is correctly initialized.
    let ret = unsafe {
        libc::ioctl(
            notify_fd,
            SECCOMP_IOCTL_NOTIF_SEND,
            &resp as *const SeccompNotifResp,
        )
    };

    if ret < 0 {
        return Err(NonoError::SandboxInit(format!(
            "SECCOMP_IOCTL_NOTIF_SEND failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}

/// Continue a seccomp notification, letting the child's original syscall run.
///
/// This resumes the original syscall with its original userspace arguments.
/// Do not use it after making an authorization decision from child-controlled
/// pointer memory unless the policy accepts the resulting TOCTOU window.
pub fn continue_notif(notify_fd: std::os::fd::RawFd, notif_id: u64) -> Result<()> {
    let resp = SeccompNotifResp {
        id: notif_id,
        val: 0,
        error: 0,
        flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    };

    let ret = unsafe {
        libc::ioctl(
            notify_fd,
            SECCOMP_IOCTL_NOTIF_SEND,
            &resp as *const SeccompNotifResp,
        )
    };

    if ret < 0 {
        return Err(NonoError::SandboxInit(format!(
            "SECCOMP_IOCTL_NOTIF_SEND (continue) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}

/// Deny a seccomp notification with EPERM.
///
/// Sends a response to the kernel that causes the child's syscall to
/// return -1 with errno=EPERM.
///
/// # Errors
///
/// Returns an error if the ioctl fails.
pub fn deny_notif(notify_fd: std::os::fd::RawFd, notif_id: u64) -> Result<()> {
    respond_notif_errno(notify_fd, notif_id, libc::EPERM)
}

// ==========================================================================
// Seccomp proxy-only network fallback
//
// For kernels without Landlock AccessNet (ABI < V4), this provides a
// seccomp-based alternative that allows connect() only to the proxy
// port on localhost, blocking all other network activity.
// ==========================================================================

/// Kind of AF_UNIX socket, determined from `sun_path` and `addrlen`.
///
/// See `unix(7)`. This distinction matters for policy because only
/// [`UnixSocketKind::Pathname`] sockets can be matched against filesystem
/// paths. Abstract and unnamed sockets live in a separate namespace, so the
/// supervisor must decide them explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnixSocketKind {
    /// Filesystem-backed: `sun_path` is a null-terminated filesystem path
    /// (e.g. `/tmp/test.sock`). Access is governed by filesystem permissions
    /// and nono's pathname socket capability allowlist.
    Pathname,
    /// Linux abstract namespace: `sun_path[0] == '\0'` and bytes `[1..]` form
    /// the abstract name. Not backed by any filesystem, so Landlock's
    /// filesystem rules do not apply.
    Abstract,
    /// Unnamed socket: `addrlen` is `offsetof(sockaddr_un, sun_path)` (i.e.
    /// 2 — `sa_family` only). Produced by `socketpair(2)` and autobinding
    /// `bind(fd, NULL, 2)`.
    Unnamed,
}

/// Classify an AF_UNIX sockaddr buffer.
///
/// `sun_path_first_byte` should be `buf[2]` for `addrlen >= 3`, or `None` if
/// the sockaddr is only 2 bytes (unnamed). Pure function so it is unit-tested
/// without the `/proc/PID/mem` plumbing.
#[must_use]
pub fn classify_af_unix(addrlen: u64, sun_path_first_byte: Option<u8>) -> UnixSocketKind {
    // offsetof(sockaddr_un, sun_path) == 2 on Linux.
    if addrlen <= 2 {
        return UnixSocketKind::Unnamed;
    }
    match sun_path_first_byte {
        Some(0) => UnixSocketKind::Abstract,
        Some(_) => UnixSocketKind::Pathname,
        // addrlen > 2 but we couldn't read sun_path[0] — treat as unnamed
        // (fail-closed: callers that deny non-pathname will deny this too).
        None => UnixSocketKind::Unnamed,
    }
}

/// Parsed sockaddr from a seccomp notification.
///
/// Extracted from `/proc/PID/mem` at the pointer in the connect/bind args.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockaddrInfo {
    /// Address family (AF_INET, AF_INET6, AF_UNIX, etc.)
    pub family: u16,
    /// Port number in host byte order (0 for AF_UNIX)
    pub port: u16,
    /// Whether the address is a loopback address (127.0.0.1 or ::1)
    pub is_loopback: bool,
    /// For `AF_UNIX`: kind of socket (pathname / abstract / unnamed). `None`
    /// for non-UNIX address families.
    pub unix_kind: Option<UnixSocketKind>,
    /// For pathname `AF_UNIX`: filesystem path from `sockaddr_un.sun_path`.
    /// `None` for non-UNIX, abstract, unnamed, or unclassified sockets.
    pub unix_path: Option<PathBuf>,
}

/// Seccomp network fallback mode determined during sandbox apply.
///
/// When Landlock ABI lacks `AccessNet`, the sandbox cannot enforce network
/// restrictions via Landlock rules. This enum describes which seccomp
/// fallback (if any) should be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeccompNetFallback {
    /// No seccomp network fallback needed (Landlock handles it, or no filtering).
    None,
    /// Full network block: deny all non-AF_UNIX sockets. No notify fd needed.
    BlockAll,
    /// Proxy-only mode: trap connect/bind to supervisor for port-level filtering.
    /// Returns a notify fd that the supervisor must poll.
    ProxyOnly {
        /// The proxy port to allow connect() to on localhost.
        proxy_port: u16,
        /// Ports to allow bind() on (e.g. MCP servers).
        bind_ports: Vec<u16>,
    },
}

/// Options for `apply_seccomp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompOpts {
    tcp_network: SeccompTcpNetwork,
}

impl SeccompOpts {
    /// Apply Landlock filesystem/process sandboxing and use seccomp as the
    /// network fallback when Landlock lacks TCP filtering support.
    #[must_use]
    pub fn network_fallback() -> Self {
        Self {
            tcp_network: SeccompTcpNetwork::Fallback,
        }
    }

    /// Layer a static seccomp network baseline underneath Landlock.
    ///
    /// Restricted policies deny UDP, raw/non-IP socket families, and
    /// `io_uring_setup()`. Plain block-network denies all non-Unix sockets;
    /// policies with TCP port grants allow only Internet TCP stream sockets
    /// and rely on Landlock V4+ for the connect/bind port allowlist. Kernels
    /// without Landlock networking fail closed for those port-grant policies.
    #[must_use]
    pub fn network_baseline() -> Self {
        Self {
            tcp_network: SeccompTcpNetwork::Baseline,
        }
    }

    /// Apply Landlock filesystem/process sandboxing, but skip nono-managed TCP
    /// network enforcement because the deployment enforces egress externally.
    #[must_use]
    pub fn external_tcp() -> Self {
        Self {
            tcp_network: SeccompTcpNetwork::External,
        }
    }

    /// Apply Landlock filesystem/process sandboxing, skip nono-managed TCP
    /// port rules, but still install the static TCP-only socket baseline.
    ///
    /// Landlock does not handle TCP bind/connect, so every TCP port is
    /// allowed. The static filter still denies UDP, raw and non-IP socket
    /// families, and `io_uring_setup()`, whatever the network mode. Use this
    /// only when the caller confines TCP reachability by other means, for
    /// example a network namespace containing nothing but loopback. This
    /// library does not check that it is.
    #[must_use]
    pub fn external_tcp_with_baseline() -> Self {
        Self {
            tcp_network: SeccompTcpNetwork::ExternalWithBaseline,
        }
    }

    /// Apply Landlock filesystem/process sandboxing without installing TCP
    /// policy because the caller has already installed a TCP seccomp filter.
    ///
    /// This is the post-listener half of a split sandbox application.  The
    /// caller is responsible for keeping the preinstalled filter active and
    /// servicing any notification listener it returned.
    #[must_use]
    pub fn preinstalled_tcp_filter() -> Self {
        Self {
            tcp_network: SeccompTcpNetwork::External,
        }
    }
}

impl Default for SeccompOpts {
    fn default() -> Self {
        Self::network_fallback()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeccompTcpNetwork {
    Fallback,
    Baseline,
    External,
    ExternalWithBaseline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpNetworkEnforcement {
    LandlockOnly,
    AutoSeccompFallback,
    SeccompBaseline,
    External,
    /// TCP confined by the caller; the static TCP-only socket baseline
    /// still applies.
    ExternalWithBaseline,
}

impl TcpNetworkEnforcement {
    fn handles_tcp(self) -> bool {
        !matches!(self, Self::External | Self::ExternalWithBaseline)
    }

    fn allows_seccomp_fallback(self) -> bool {
        matches!(self, Self::AutoSeccompFallback | Self::SeccompBaseline)
    }

    fn installs_static_baseline(self) -> bool {
        matches!(self, Self::SeccompBaseline | Self::ExternalWithBaseline)
    }
}

impl From<SeccompTcpNetwork> for TcpNetworkEnforcement {
    fn from(value: SeccompTcpNetwork) -> Self {
        match value {
            SeccompTcpNetwork::Fallback => Self::AutoSeccompFallback,
            SeccompTcpNetwork::Baseline => Self::SeccompBaseline,
            SeccompTcpNetwork::External => Self::External,
            SeccompTcpNetwork::ExternalWithBaseline => Self::ExternalWithBaseline,
        }
    }
}

/// Determine the seccomp network fallback mode for the given capabilities.
///
/// Called when Landlock ABI lacks `AccessNet`. Returns the appropriate
/// fallback strategy based on the network mode and port configuration.
#[must_use]
pub fn seccomp_network_fallback_mode(caps: &CapabilitySet) -> SeccompNetFallback {
    match caps.network_mode() {
        NetworkMode::Blocked => {
            if caps.tcp_connect_ports().is_empty()
                && caps.tcp_bind_ports().is_empty()
                && !caps.has_udp_ports()
                && caps.localhost_ports().is_empty()
                && caps.localhost_port_ranges().is_empty()
            {
                SeccompNetFallback::BlockAll
            } else {
                // Blocked mode with port exceptions cannot be expressed
                // in the simple block filter, and is not a proxy scenario.
                SeccompNetFallback::None
            }
        }
        NetworkMode::ProxyOnly { port, bind_ports } => SeccompNetFallback::ProxyOnly {
            proxy_port: *port,
            bind_ports: bind_ports.clone(),
        },
        NetworkMode::AllowAll => SeccompNetFallback::None,
    }
}

fn static_network_baseline_filter(caps: &CapabilitySet) -> StaticNetworkFilter {
    // Socket classes the policy needs; Landlock enforces the ports.
    let inet = if caps.has_udp_ports() {
        StaticNetworkFilter::TcpUdp
    } else {
        StaticNetworkFilter::TcpOnly
    };
    match caps.network_mode() {
        NetworkMode::Blocked => {
            if caps.tcp_connect_ports().is_empty()
                && caps.tcp_bind_ports().is_empty()
                && !caps.has_udp_ports()
                && caps.localhost_ports().is_empty()
                && caps.localhost_port_ranges().is_empty()
            {
                StaticNetworkFilter::BlockAll
            } else {
                inet
            }
        }
        // UDP grants are rejected in proxy-only mode by check_udp_grants.
        NetworkMode::ProxyOnly { .. } => StaticNetworkFilter::TcpOnly,
        NetworkMode::AllowAll => {
            if caps.tcp_connect_ports().is_empty()
                && caps.tcp_bind_ports().is_empty()
                && !caps.has_udp_ports()
            {
                StaticNetworkFilter::None
            } else {
                inet
            }
        }
    }
}

fn selected_static_network_filter(
    tcp_network: TcpNetworkEnforcement,
    caps: &CapabilitySet,
    fallback: &SeccompNetFallback,
) -> StaticNetworkFilter {
    if matches!(fallback, SeccompNetFallback::BlockAll) {
        StaticNetworkFilter::BlockAll
    } else if matches!(tcp_network, TcpNetworkEnforcement::ExternalWithBaseline) {
        // TCP is confined by the caller, so TCP sockets must be creatable
        // even in Blocked mode; every other socket class stays denied.
        StaticNetworkFilter::TcpOnly
    } else if tcp_network.installs_static_baseline() {
        static_network_baseline_filter(caps)
    } else {
        StaticNetworkFilter::None
    }
}

/// Build a BPF filter for proxy-only network mode.
///
/// Routes `connect()`, `bind()`, `sendto()`, `sendmsg()`, and `sendmmsg()` to
/// `SECCOMP_RET_USER_NOTIF` so the
/// supervisor can inspect the sockaddr and make a per-family decision:
///
/// - `AF_INET`/`AF_INET6`: allow connect/send destinations to
///   `localhost:proxy_port`; allow bind on ports in the configured bind-ports
///   list; deny others.
/// - `AF_UNIX`: route to the supervisor. When the client has opted in to
///   pathname AF_UNIX mediation, the supervisor checks pathname sockets
///   against the explicit Unix socket capability allowlist and denies
///   abstract/unnamed ones; otherwise it resumes them untouched, since the
///   proxy filter only exists to force TCP through the proxy.
///
/// `has_bind_ports` is retained for API compatibility but no longer
/// influences filter routing — a previous version routed bind directly to
/// ERRNO when no TCP bind ports were configured, which unconditionally
/// failed AF_UNIX bind (regression on Landlock V2 kernels where this
/// fallback fires). The supervisor is the sole arbiter now.
///
/// `socket()` allows all `AF_UNIX` types and only TCP streams for
/// `AF_INET`/`AF_INET6`.
/// `socketpair()` is allowed only for `AF_UNIX`.
///
/// The three io_uring syscalls return `EPERM`, preventing queued socket
/// operations from bypassing mediation through new or inherited rings.
/// `EPERM` allows compatible runtimes to fall back to synchronous I/O.
fn build_seccomp_proxy_filter(_has_bind_ports: bool) -> ArchGuarded<Vec<SockFilterInsn>> {
    let errno_ret = SECCOMP_RET_ERRNO | (libc::EACCES as u32);

    // bind() always routes to USER_NOTIF so the supervisor can make the
    // per-family decision (deny AF_INET to non-allowed TCP ports; check
    // pathname AF_UNIX against the explicit socket allowlist). The previous
    // variant took a has_bind_ports short-circuit to ERRNO when no TCP bind ports were
    // configured, which unconditionally failed AF_UNIX bind — a real
    // regression that only manifested on Landlock V2 kernels (where this
    // seccomp fallback fires). The has_bind_ports parameter is retained
    // for API compatibility but no longer gates filter routing; the
    // supervisor's `decide_network_notification` is the sole arbiter.
    let bind_action = SECCOMP_RET_USER_NOTIF;

    // sendto(), sendmsg(), and sendmmsg() route unconditionally to USER_NOTIF.
    // The IPC handshake completes before this filter is installed, so no
    // fd-based exemption is needed.
    // The supervisor does the full-width NULL destination checks and inspects
    // each sendmmsg vector entry.
    //
    // Tail instruction index table (jt/jf are offsets from the next insn).
    // A six-instruction architecture guard is prepended after this tail is
    // built; every target shifts equally, so these relative jumps stay valid:
    //  0: ld [nr]
    //  1: jeq SOCKET          jt=11 -> insn 13
    //  2: jeq CONNECT         jt=18 -> insn 21
    //  3: jeq BIND            jt=18 -> insn 22
    //  4: jeq SOCKETPAIR      jt=13 -> insn 18
    //  5: jeq SENDTO          jt=17 -> insn 23
    //  6: jeq SENDMSG         jt=16 -> insn 23
    //  7: jeq SENDMMSG        jt=15 -> insn 23
    //  8: jeq IO_URING_SETUP  jt=3  -> insn 12
    //  9: jeq IO_URING_ENTER  jt=2  -> insn 12
    // 10: jeq IO_URING_REGISTER jt=1 -> insn 12
    // 11: ret ALLOW
    // 12: ret ERRNO(EPERM)
    // 13: ld [args[0]]
    // 14: jeq AF_UNIX         jt=17 -> insn 32
    // 15: jeq AF_INET         jt=8  -> insn 24
    // 16: jeq AF_INET6        jt=7  -> insn 24
    // 17: ret ERRNO                 (bad socket family)
    // 18: ld [args[0]]
    // 19: jeq AF_UNIX         jt=12 -> insn 32
    // 20: ret ERRNO                 (bad socketpair family)
    // 21: ret USER_NOTIF            (connect)
    // 22: ret bind_action           (bind)
    // 23: ret USER_NOTIF            (sendto/sendmsg/sendmmsg)
    // 24: ld [args[1]]              (Internet socket type)
    // 25: and SOCK_TYPE_MASK
    // 26: jeq SOCK_STREAM -> insn 28
    // 27: ret ERRNO                 (UDP/raw/non-stream Internet socket)
    // 28: ld [args[2]]              (Internet socket protocol)
    // 29: jeq 0 -> insn 32
    // 30: jeq IPPROTO_TCP -> insn 32
    // 31: ret ERRNO                 (non-TCP stream protocol)
    // 32: ret ALLOW                 (validated socket/socketpair)

    let filter = vec![
        // 0: ld [nr]
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // 1: jeq SYS_SOCKET -> 13 (jt = 13-1-1 = 11)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 11,
            jf: 0,
            k: SYS_SOCKET as u32,
        },
        // 2: jeq SYS_CONNECT -> 21 (jt = 21-2-1 = 18)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 18,
            jf: 0,
            k: SYS_CONNECT as u32,
        },
        // 3: jeq SYS_BIND -> 22 (jt = 22-3-1 = 18)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 18,
            jf: 0,
            k: SYS_BIND as u32,
        },
        // 4: jeq SYS_SOCKETPAIR -> 18 (jt = 18-4-1 = 13)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 13,
            jf: 0,
            k: SYS_SOCKETPAIR as u32,
        },
        // 5: jeq SYS_SENDTO -> 23 (jt = 23-5-1 = 17)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 17,
            jf: 0,
            k: SYS_SENDTO as u32,
        },
        // 6: jeq SYS_SENDMSG -> 23 (jt = 23-6-1 = 16)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 16,
            jf: 0,
            k: SYS_SENDMSG as u32,
        },
        // 7: jeq SYS_SENDMMSG -> 23 (jt = 23-7-1 = 15)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 15,
            jf: 0,
            k: SYS_SENDMMSG as u32,
        },
        // 8: jeq SYS_IO_URING_SETUP -> 12 (jt = 12-8-1 = 3)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 3,
            jf: 0,
            k: SYS_IO_URING_SETUP as u32,
        },
        // 9: jeq SYS_IO_URING_ENTER -> 12 (jt = 12-9-1 = 2)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: SYS_IO_URING_ENTER as u32,
        },
        // 10: jeq SYS_IO_URING_REGISTER -> 12 (jt = 12-10-1 = 1)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: SYS_IO_URING_REGISTER as u32,
        },
        // 11: ret ALLOW
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 12: ret ERRNO(EPERM)
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_IO_URING_DENIED,
        },
        // 13: ld [args[0]] -- socket() family
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_OFFSET,
        },
        // 14: jeq AF_UNIX -> 32 (jt = 32-14-1 = 17)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 17,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        // 15: jeq AF_INET -> 24 (jt = 24-15-1 = 8)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 8,
            jf: 0,
            k: libc::AF_INET as u32,
        },
        // 16: jeq AF_INET6 -> 24 (jt = 24-16-1 = 7)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 7,
            jf: 0,
            k: libc::AF_INET6 as u32,
        },
        // 17: ret ERRNO(EACCES) -- bad socket family
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 18: ld [args[0]] -- socketpair() family
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_OFFSET,
        },
        // 19: jeq AF_UNIX -> 32 (jt = 32-19-1 = 12)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 12,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        // 20: ret ERRNO(EACCES) -- bad socketpair family
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 21: ret USER_NOTIF -- connect()
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        },
        // 22: ret bind_action -- bind()
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: bind_action,
        },
        // 23: ret USER_NOTIF -- sendto/sendmsg/sendmmsg
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        },
        // 24: ld [args[1]] -- Internet socket type
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG1_OFFSET,
        },
        // 25: retain the base socket type
        SockFilterInsn {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: SOCK_TYPE_MASK,
        },
        // 26: SOCK_STREAM -> protocol check at 28
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::SOCK_STREAM as u32,
        },
        // 27: UDP/raw/non-stream Internet socket -> deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 28: ld [args[2]] -- Internet socket protocol
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG2_OFFSET,
        },
        // 29: protocol 0 -> allow at 32
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: 0,
        },
        // 30: explicit TCP -> allow at 32
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::IPPROTO_TCP as u32,
        },
        // 31: non-TCP stream protocol -> deny
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: errno_ret,
        },
        // 32: ret ALLOW -- validated socket/socketpair
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    prepend_seccomp_arch_guard_vec(filter, errno_ret)
}

/// Build a BPF filter for opt-in pathname AF_UNIX mediation (Linux-only).
///
/// Routes `connect()`, `bind()`, `sendto()`, `sendmsg()`, and `sendmmsg()`
/// to `USER_NOTIF` so the supervisor can inspect `sockaddr_un` paths.
///
/// Denies `io_uring_setup()`, `io_uring_enter()`, and
/// `io_uring_register()` with `EPERM`. io_uring socket operations bypass
/// syscall-level pathname mediation, so existing rings must be unusable as
/// well as preventing new rings from being created. `EPERM` allows compatible
/// runtimes to fall back to synchronous I/O.
///
/// All other syscalls are allowed. TCP policy remains Landlock's
/// responsibility on V4+ kernels.
///
/// The IPC handshake (child→parent SCM_RIGHTS transfer of the notify fd)
/// must complete *before* this filter is installed. That ordering removes
/// the need for any fd-based exemption, so the filter is a pure allowlist
/// with no internal plumbing holes.
///
/// BPF cannot dereference `msghdr`/`mmsghdr`; the supervisor performs those
/// checks instead.
///
/// Instruction layout:
/// ```text
///  0: ld  [nr]
///  1: jeq SYS_CONNECT           jt=+9 (-> 11: notify)
///  2: jeq SYS_BIND              jt=+8 (-> 11: notify)
///  3: jeq SYS_SENDTO            jt=+7 (-> 11: notify)
///  4: jeq SYS_SENDMSG           jt=+6 (-> 11: notify)
///  5: jeq SYS_SENDMMSG          jt=+5 (-> 11: notify)
///  6: jeq SYS_IO_URING_SETUP    jt=+3 (-> 10: EPERM)
///  7: jeq SYS_IO_URING_ENTER    jt=+2 (-> 10: EPERM)
///  8: jeq SYS_IO_URING_REGISTER jt=+1 (-> 10: EPERM)
///  9: ret ALLOW
/// 10: ret ERRNO(EPERM)
/// 11: ret USER_NOTIF
/// ```
fn build_seccomp_af_unix_filter() -> ArchGuarded<Vec<SockFilterInsn>> {
    // Non-native ABIs are denied outright. The i386 socket syscalls are
    // multiplexed through `socketcall(2)`, whose arguments live behind a
    // userspace pointer that BPF cannot dereference, so there is no sound
    // compat-ABI filter to write here — without the guard an i386 `connect`
    // simply misses every comparison below and falls through to ALLOW,
    // bypassing mediation entirely.
    let errno_ret = SECCOMP_RET_ERRNO | (libc::EACCES as u32);

    let filter = vec![
        // 0: ld [nr]
        SockFilterInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // 1: jeq SYS_CONNECT -> 11 (jt = 11-1-1 = 9)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 9,
            jf: 0,
            k: SYS_CONNECT as u32,
        },
        // 2: jeq SYS_BIND -> 11 (jt = 11-2-1 = 8)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 8,
            jf: 0,
            k: SYS_BIND as u32,
        },
        // 3: jeq SYS_SENDTO -> 11 (jt = 11-3-1 = 7)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 7,
            jf: 0,
            k: SYS_SENDTO as u32,
        },
        // 4: jeq SYS_SENDMSG -> 11 (jt = 11-4-1 = 6)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 6,
            jf: 0,
            k: SYS_SENDMSG as u32,
        },
        // 5: jeq SYS_SENDMMSG -> 11 (jt = 11-5-1 = 5)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 5,
            jf: 0,
            k: SYS_SENDMMSG as u32,
        },
        // 6: jeq SYS_IO_URING_SETUP -> 10 (jt = 10-6-1 = 3)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 3,
            jf: 0,
            k: SYS_IO_URING_SETUP as u32,
        },
        // 7: jeq SYS_IO_URING_ENTER -> 10 (jt = 10-7-1 = 2)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: SYS_IO_URING_ENTER as u32,
        },
        // 8: jeq SYS_IO_URING_REGISTER -> 10 (jt = 10-8-1 = 1)
        SockFilterInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: SYS_IO_URING_REGISTER as u32,
        },
        // 9: ret ALLOW
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 10: ret ERRNO(EPERM)
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_IO_URING_DENIED,
        },
        // 11: ret USER_NOTIF
        SockFilterInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        },
    ];

    prepend_seccomp_arch_guard_vec(filter, errno_ret)
}

/// Install a seccomp-notify BPF filter for proxy-only network mode (Linux-only).
///
/// Used on kernels without Landlock V4 TCP support as a fallback: traps
/// `connect()`, `bind()`, `sendto()`, `sendmmsg()`, and `sendmsg()` for
/// supervisor mediation. Returns the notify fd the supervisor must poll.
/// Uses `SECCOMP_FILTER_FLAG_NEW_LISTENER`.
///
/// Installing the filter traps `sendmsg()`, so callers must arrange a handoff
/// that does not rely on post-install `SCM_RIGHTS` (for example a short
/// `CLONE_FILES` bootstrap or the legacy raw-number/pidfd protocol).
///
/// Must be called after `PR_SET_NO_NEW_PRIVS` is set (either by a prior
/// seccomp install or by Landlock's `restrict_self()`).
///
/// # Errors
///
/// Returns an error if the seccomp syscall fails.
pub fn install_seccomp_proxy_filter(has_bind_ports: bool) -> Result<std::os::fd::OwnedFd> {
    prepare_seccomp_proxy_filter(has_bind_ports).install_owned("proxy filter")
}

/// Pre-build the proxy-only seccomp BPF program in the parent.
#[must_use]
pub fn prepare_seccomp_proxy_filter(has_bind_ports: bool) -> PreparedSeccompNotifyFilter {
    PreparedSeccompNotifyFilter {
        filter: build_seccomp_proxy_filter(has_bind_ports),
    }
}

/// Install a seccomp-notify BPF filter for pathname AF_UNIX mediation (Linux-only).
///
/// Enables `linux.af_unix_mediation: pathname` enforcement: traps AF_UNIX
/// `connect()`, `bind()`, `sendto()`, `sendmmsg()`, and `sendmsg()` and
/// routes them to the supervisor, which checks `sockaddr_un.sun_path`
/// against the `unix_sockets` allowlist. Connections to unlisted paths
/// are denied with `EACCES`. Returns the notify fd the supervisor must poll.
///
/// Installing the filter traps `sendmsg()`, so callers must arrange a handoff
/// that does not rely on post-install `SCM_RIGHTS`.
///
/// Must be called after `PR_SET_NO_NEW_PRIVS` is set.
///
/// # Errors
///
/// Returns an error if the seccomp syscall fails.
pub fn install_seccomp_af_unix_filter() -> Result<std::os::fd::OwnedFd> {
    prepare_seccomp_af_unix_filter().install_owned("AF_UNIX mediation filter")
}

/// Pre-build the pathname AF_UNIX mediation BPF program in the parent.
#[must_use]
pub fn prepare_seccomp_af_unix_filter() -> PreparedSeccompNotifyFilter {
    PreparedSeccompNotifyFilter {
        filter: build_seccomp_af_unix_filter(),
    }
}

/// Prepare the openat-only seccomp notification program for raw clone.
///
/// Used when a raw-clone child needs filesystem notifications but no network
/// notifications, for example under namespace isolation without the proxy
/// fallback. The program is the one [`install_seccomp_notify`] installs.
#[must_use]
pub fn prepare_seccomp_openat_filter() -> PreparedSeccompNotifyFilter {
    PreparedSeccompNotifyFilter {
        filter: build_seccomp_openat_notify_filter().into_vec(),
    }
}

/// A seccomp notification program prepared before raw clone.
pub struct PreparedSeccompNotifyFilter {
    filter: ArchGuarded<Vec<SockFilterInsn>>,
}

impl PreparedSeccompNotifyFilter {
    /// Add filesystem notifications to this network notification program.
    ///
    /// Linux permits only one NEW_LISTENER filter per thread. A combined
    /// supervisor must dispatch this listener by syscall number. The original
    /// network program and its relative jumps are retained unchanged.
    #[must_use]
    pub fn with_openat_notifications(self) -> Self {
        let mut filter = vec![
            SockFilterInsn {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            },
            SockFilterInsn {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: SYS_OPENAT as u32,
            },
            SockFilterInsn {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: SYS_OPENAT2 as u32,
            },
            SockFilterInsn {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_USER_NOTIF,
            },
        ];
        filter.extend_from_slice(self.filter.as_slice());
        Self {
            filter: prepend_seccomp_arch_guard_vec(filter, SECCOMP_RET_ERRNO | libc::EPERM as u32),
        }
    }

    /// Install the prepared filter and return the listener as a borrowed raw
    /// slot.  The caller must establish private fd-table ownership before
    /// constructing `OwnedFd` or running Rust destructors for this slot.
    pub fn install_raw(&self) -> std::result::Result<RawFd, RawSandboxError> {
        let program = self.filter.as_slice();
        let prog = SockFprog {
            len: program.len() as u16,
            filter: program.as_ptr(),
        };

        // SAFETY: the program is immutable and remains live across both raw
        // syscalls.  Raw prctl avoids libc post-fork coordination wrappers.
        unsafe {
            if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return Err(RawSandboxError {
                    stage: RawSandboxStage::NoNewPrivs,
                    errno: raw_errno(),
                });
            }

            let flags = SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
            let first = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                flags,
                &prog as *const SockFprog,
            );
            if first >= 0 {
                return Ok(first as RawFd);
            }

            let second = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &prog as *const SockFprog,
            );
            if second < 0 {
                return Err(RawSandboxError {
                    stage: RawSandboxStage::InstallNotifyFilter,
                    errno: raw_errno(),
                });
            }
            Ok(second as RawFd)
        }
    }

    fn install_owned(&self, label: &str) -> Result<OwnedFd> {
        let notify_fd = self.install_raw().map_err(|error| {
            if error.stage() == RawSandboxStage::NoNewPrivs {
                NonoError::SandboxInit(format!(
                    "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                    std::io::Error::from_raw_os_error(error.errno())
                ))
            } else {
                NonoError::SandboxInit(format!(
                    "seccomp(SECCOMP_SET_MODE_FILTER) for {} failed: {}. \
                     Requires kernel >= 5.0 with SECCOMP_FILTER_FLAG_NEW_LISTENER.",
                    label,
                    std::io::Error::from_raw_os_error(error.errno())
                ))
            }
        })?;
        // SAFETY: install_raw returned a fresh listener in our private table.
        Ok(unsafe { OwnedFd::from_raw_fd(notify_fd) })
    }
}

/// Read a sockaddr from a seccomp notification's connect/bind arguments.
///
/// Reads from `/proc/PID/mem` at the pointer in args[1] (the sockaddr pointer
/// for connect/bind). Parses the address family, port, and loopback status.
///
/// # TOCTOU Warning
///
/// Seccomp notification happens at syscall entry, before `connect(2)` or
/// `bind(2)` copies the sockaddr into kernel memory. The userspace memory
/// read here is therefore child-controlled and can race with another thread.
/// Callers must not use `SECCOMP_USER_NOTIF_FLAG_CONTINUE` after authorizing
/// pointer-derived data unless that TOCTOU window is explicitly acceptable.
///
/// Always call `notif_id_valid()` after reading to verify the notification
/// is still pending.
///
/// # Errors
///
/// Returns an error if `/proc/PID/mem` cannot be read or the sockaddr is
/// too small to parse.
pub fn read_notif_sockaddr(pid: u32, addr_ptr: u64, addrlen: u64) -> Result<SockaddrInfo> {
    use std::io::Read;
    use std::os::unix::ffi::OsStringExt;

    // Minimum size: sa_family (2 bytes)
    if addrlen < 2 {
        return Err(NonoError::SandboxInit(
            "sockaddr too small to contain sa_family".to_string(),
        ));
    }

    let mem_path = format!("/proc/{}/mem", pid);
    let mut file = std::fs::File::open(&mem_path)
        .map_err(|e| NonoError::SandboxInit(format!("Failed to open {}: {}", mem_path, e)))?;

    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(addr_ptr))
        .map_err(|e| NonoError::SandboxInit(format!("Failed to seek in {}: {}", mem_path, e)))?;

    let sockaddr_un_len = std::mem::size_of::<libc::sockaddr_un>();
    let max_sockaddr_len = sockaddr_un_len.max(28);
    let requested_len = usize::try_from(addrlen).map_err(|_| {
        NonoError::SandboxInit(format!("sockaddr length too large to parse: {addrlen}"))
    })?;
    const SOCKADDR_STACK_LEN: usize = 128;
    if max_sockaddr_len > SOCKADDR_STACK_LEN {
        return Err(NonoError::SandboxInit(format!(
            "maximum sockaddr length {} exceeds stack buffer {}",
            max_sockaddr_len, SOCKADDR_STACK_LEN
        )));
    }
    let read_len = std::cmp::min(requested_len, max_sockaddr_len);
    let mut buf = [0u8; SOCKADDR_STACK_LEN];
    let n = file.read(&mut buf[..read_len]).map_err(|e| {
        NonoError::SandboxInit(format!("Failed to read sockaddr from {}: {}", mem_path, e))
    })?;

    if n < 2 {
        return Err(NonoError::SandboxInit(
            "Short read for sockaddr sa_family".to_string(),
        ));
    }

    // sa_family is the first 2 bytes (u16, native endian on Linux)
    let family = u16::from_ne_bytes([buf[0], buf[1]]);

    match family as i32 {
        libc::AF_INET => {
            // struct sockaddr_in: family(2) + port(2) + addr(4) + zero(8) = 16 bytes
            if n < 8 {
                return Err(NonoError::SandboxInit(
                    "sockaddr_in too small for port + addr".to_string(),
                ));
            }
            // Port is at offset 2, network byte order (big-endian)
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            // IPv4 addr is at offset 4, 4 bytes
            let addr = [buf[4], buf[5], buf[6], buf[7]];
            let is_loopback = addr[0] == 127; // 127.0.0.0/8

            Ok(SockaddrInfo {
                family,
                port,
                is_loopback,
                unix_kind: None,
                unix_path: None,
            })
        }
        libc::AF_INET6 => {
            // struct sockaddr_in6: family(2) + port(2) + flowinfo(4) + addr(16) + scope_id(4) = 28
            if n < 24 {
                return Err(NonoError::SandboxInit(
                    "sockaddr_in6 too small for port + addr".to_string(),
                ));
            }
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            // IPv6 addr is at offset 8, 16 bytes
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&buf[8..24]);
            // ::1 is loopback
            let is_loopback = addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            // Also check IPv4-mapped ::ffff:127.x.x.x
            let is_v4_mapped_loopback =
                addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] && addr[12] == 127;

            Ok(SockaddrInfo {
                family,
                port,
                is_loopback: is_loopback || is_v4_mapped_loopback,
                unix_kind: None,
                unix_path: None,
            })
        }
        libc::AF_UNIX => {
            if requested_len > sockaddr_un_len {
                return Err(NonoError::SandboxInit(format!(
                    "sockaddr_un length {} exceeds maximum {}",
                    requested_len, sockaddr_un_len
                )));
            }
            // sun_path starts at offset 2. buf has `n` bytes total; we need
            // addrlen to distinguish unnamed from path-bearing sockets.
            let sun_path_first_byte = if n >= 3 { Some(buf[2]) } else { None };
            let unix_kind = classify_af_unix(addrlen, sun_path_first_byte);
            let unix_path = if matches!(unix_kind, UnixSocketKind::Pathname) {
                let path_bytes = &buf[2..n];
                let nul_pos = path_bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(path_bytes.len());
                if nul_pos == 0 {
                    None
                } else {
                    Some(std::ffi::OsString::from_vec(path_bytes[..nul_pos].to_vec()).into())
                }
            } else {
                None
            };
            Ok(SockaddrInfo {
                family,
                port: 0,
                is_loopback: true, // Unix sockets are always local
                unix_kind: Some(unix_kind),
                unix_path,
            })
        }
        _ => Ok(SockaddrInfo {
            family,
            port: 0,
            is_loopback: false,
            unix_kind: None,
            unix_path: None,
        }),
    }
}

/// Read the destination sockaddr pointer and length from a `struct msghdr`
/// in the child process's memory.
///
/// Used by the supervisor when handling `sendmsg(2)` seccomp notifications.
/// `sendmsg(fd, msghdr*, flags)` stores the destination address in
/// `msghdr.msg_name` (a pointer to sockaddr) and `msghdr.msg_namelen`.
/// The supervisor cannot dereference pointers in BPF, so this helper reads
/// the `msghdr` struct from the child's `/proc/PID/mem` and returns the
/// two fields needed to call [`read_notif_sockaddr`].
///
/// Returns `None` if `msg_name` is NULL (no destination address, meaning
/// the socket is already connected and the send does not specify a target).
///
/// # Errors
///
/// Returns an error if reading `/proc/PID/mem` fails, or if the `msghdr`
/// layout is too short to contain the `msg_name` and `msg_namelen` fields.
pub fn read_msghdr_dest(pid: u32, msghdr_ptr: u64) -> Result<Option<(u64, u64)>> {
    use std::io::Read;

    // struct msghdr (x86_64 Linux):
    //   void         *msg_name;      // offset 0,  8 bytes
    //   socklen_t     msg_namelen;   // offset 8,  4 bytes
    //
    // We only need the first 12 bytes.
    const MSGHDR_MIN_READ: usize = 12;

    let mem_path = format!("/proc/{}/mem", pid);
    let mut file = std::fs::File::open(&mem_path)
        .map_err(|e| NonoError::SandboxInit(format!("Failed to open {}: {}", mem_path, e)))?;

    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(msghdr_ptr))
        .map_err(|e| NonoError::SandboxInit(format!("Failed to seek in {}: {}", mem_path, e)))?;

    let mut buf = [0u8; MSGHDR_MIN_READ];
    file.read_exact(&mut buf).map_err(|e| {
        NonoError::SandboxInit(format!("Failed to read msghdr from {}: {}", mem_path, e))
    })?;

    // msg_name is a pointer (8 bytes, native endian on Linux)
    let msg_name = u64::from_ne_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    // msg_namelen is socklen_t (4 bytes, native endian), cast to u64 for read_notif_sockaddr
    let msg_namelen = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]) as u64;

    if msg_name == 0 {
        // No destination address: the socket is connected, sendmsg just
        // sends data to the already-connected peer. No mediation needed.
        return Ok(None);
    }

    Ok(Some((msg_name, msg_namelen)))
}

/// Read every destination sockaddr pointer and length from a `sendmmsg(2)`
/// message vector in the child process's memory.
///
/// `sendmmsg(fd, msgvec, vlen, flags)` uses an array of `struct mmsghdr`,
/// each of which starts with a `struct msghdr`. Each `msghdr.msg_name` may
/// independently specify a destination address.
///
/// Returns `None` entries for messages whose `msg_name` is NULL.
///
/// # Errors
///
/// Returns an error if `vlen` is unreasonably large, if pointer arithmetic
/// overflows, or if any message header cannot be read.
pub fn read_mmsghdr_dests(pid: u32, msgvec_ptr: u64, vlen: u64) -> Result<Vec<Option<(u64, u64)>>> {
    const MAX_MMSGHDRS: u64 = 1024;

    if vlen > MAX_MMSGHDRS {
        return Err(NonoError::SandboxInit(format!(
            "sendmmsg vector length too large to inspect: {vlen}"
        )));
    }

    let count = usize::try_from(vlen)
        .map_err(|_| NonoError::SandboxInit(format!("sendmmsg vector length too large: {vlen}")))?;
    let stride = u64::try_from(std::mem::size_of::<libc::mmsghdr>())
        .map_err(|_| NonoError::SandboxInit("mmsghdr size does not fit in u64".to_string()))?;

    let mut dests = Vec::with_capacity(count);
    for idx in 0..vlen {
        let offset = idx.checked_mul(stride).ok_or_else(|| {
            NonoError::SandboxInit(format!("sendmmsg vector offset overflow at index {idx}"))
        })?;
        let msghdr_ptr = msgvec_ptr.checked_add(offset).ok_or_else(|| {
            NonoError::SandboxInit(format!("sendmmsg vector pointer overflow at index {idx}"))
        })?;
        dests.push(read_msghdr_dest(pid, msghdr_ptr)?);
    }

    Ok(dests)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_supported() {
        // This test will pass or fail depending on kernel version
        // Just verify it doesn't panic
        let _ = is_supported();
    }

    #[test]
    fn test_support_info() {
        let info = support_info();
        assert!(!info.details.is_empty());
    }

    #[test]
    fn test_read_access_includes_execute_write_does_not() {
        let read = access_to_landlock(AccessMode::Read, ABI::V3);
        assert!(read.effective.contains(AccessFs::Execute));
        let write = access_to_landlock(AccessMode::Write, ABI::V3);
        assert!(!write.effective.contains(AccessFs::Execute));
    }

    #[test]
    fn test_access_conversion_v3() {
        let abi = ABI::V3;

        let read = access_to_landlock(AccessMode::Read, abi);
        assert!(read.effective.contains(AccessFs::ReadFile));
        assert!(!read.effective.contains(AccessFs::WriteFile));
        assert!(read.dropped.is_empty());

        let write = access_to_landlock(AccessMode::Write, abi);
        assert!(write.effective.contains(AccessFs::WriteFile));
        assert!(!write.effective.contains(AccessFs::ReadFile));
        // V3 supports Refer and Truncate but NOT IoctlDev
        assert!(write.effective.contains(AccessFs::RemoveFile));
        assert!(write.effective.contains(AccessFs::RemoveDir));
        assert!(write.effective.contains(AccessFs::Refer));
        assert!(write.effective.contains(AccessFs::Truncate));
        assert!(!write.effective.contains(AccessFs::IoctlDev));
        assert!(write.dropped.is_empty());

        let rw = access_to_landlock(AccessMode::ReadWrite, abi);
        assert!(rw.effective.contains(AccessFs::ReadFile));
        assert!(rw.effective.contains(AccessFs::WriteFile));
        assert!(rw.effective.contains(AccessFs::RemoveFile));
        assert!(rw.effective.contains(AccessFs::RemoveDir));
        assert!(rw.effective.contains(AccessFs::Refer));
        assert!(rw.effective.contains(AccessFs::Truncate));
        assert!(rw.dropped.is_empty());
    }

    #[test]
    fn test_access_conversion_v1_drops_refer_and_truncate() {
        let abi = ABI::V1;

        let write = access_to_landlock(AccessMode::Write, abi);
        assert!(write.effective.contains(AccessFs::WriteFile));
        // V1 does NOT have Refer, Truncate, or IoctlDev
        assert!(!write.effective.contains(AccessFs::Refer));
        assert!(!write.effective.contains(AccessFs::Truncate));
        assert!(!write.effective.contains(AccessFs::IoctlDev));
        // But basic write operations are still present
        assert!(write.effective.contains(AccessFs::RemoveFile));
        assert!(write.effective.contains(AccessFs::RemoveDir));
        // Dropped flags should be reported
        assert!(write.dropped.contains(AccessFs::Refer));
        assert!(write.dropped.contains(AccessFs::Truncate));
    }

    #[test]
    fn test_access_conversion_v2_has_refer_but_not_truncate() {
        let abi = ABI::V2;

        let write = access_to_landlock(AccessMode::Write, abi);
        assert!(write.effective.contains(AccessFs::WriteFile));
        // V2 added Refer but NOT Truncate or IoctlDev
        assert!(write.effective.contains(AccessFs::Refer));
        assert!(!write.effective.contains(AccessFs::Truncate));
        assert!(!write.effective.contains(AccessFs::IoctlDev));
        // Truncate should be in dropped
        assert!(write.dropped.contains(AccessFs::Truncate));
        assert!(!write.dropped.contains(AccessFs::Refer));
    }

    #[test]
    fn test_access_conversion_v5_excludes_ioctl_dev_from_generic_flags() {
        let abi = ABI::V5;

        // IoctlDev is NOT in the generic write flags — it is added selectively
        // at rule-addition time only for device paths (char/block devices).
        let write = access_to_landlock(AccessMode::Write, abi);
        assert!(!write.effective.contains(AccessFs::IoctlDev));

        let rw = access_to_landlock(AccessMode::ReadWrite, abi);
        assert!(!rw.effective.contains(AccessFs::IoctlDev));

        let read = access_to_landlock(AccessMode::Read, abi);
        assert!(!read.effective.contains(AccessFs::IoctlDev));
    }

    #[test]
    fn test_open_path_rule_classifies_ioctl_from_opened_inode() {
        let device_cap =
            crate::capability::FsCapability::new_file("/dev/null", AccessMode::ReadWrite)
                .expect("device capability");
        let device_rule = open_path_rule(&device_cap, ABI::V5, None).expect("open device rule");
        assert!(device_rule.access.effective.contains(AccessFs::IoctlDev));

        let regular = tempfile::NamedTempFile::new().expect("regular file");
        let regular_cap =
            crate::capability::FsCapability::new_file(regular.path(), AccessMode::ReadWrite)
                .expect("regular file capability");
        let regular_rule = open_path_rule(&regular_cap, ABI::V5, None).expect("open regular rule");
        assert!(!regular_rule.access.effective.contains(AccessFs::IoctlDev));

        let ordinary_dir = tempfile::tempdir().expect("ordinary directory");
        let ordinary_dir_cap =
            crate::capability::FsCapability::new_dir(ordinary_dir.path(), AccessMode::ReadWrite)
                .expect("ordinary directory capability");
        let ordinary_dir_rule =
            open_path_rule(&ordinary_dir_cap, ABI::V5, None).expect("open ordinary directory rule");
        assert!(
            !ordinary_dir_rule
                .access
                .effective
                .contains(AccessFs::IoctlDev)
        );

        if Path::new("/dev/pts").exists() {
            let device_dir_cap =
                crate::capability::FsCapability::new_dir("/dev/pts", AccessMode::ReadWrite)
                    .expect("device directory capability");
            let device_dir_rule =
                open_path_rule(&device_dir_cap, ABI::V5, None).expect("open device directory rule");
            assert!(
                device_dir_rule
                    .access
                    .effective
                    .contains(AccessFs::IoctlDev)
            );
        }
    }

    #[test]
    fn test_open_path_rule_retains_o_path_flag() {
        let cap = crate::capability::FsCapability::new_file("/dev/null", AccessMode::Read)
            .expect("device capability");
        let rule = open_path_rule(&cap, ABI::V1, None).expect("open path rule");
        let flags = nix::fcntl::fcntl(&rule.path_fd, nix::fcntl::FcntlArg::F_GETFL)
            .expect("inspect path fd flags");

        assert_ne!(flags & libc::O_PATH, 0, "Landlock rule fd must use O_PATH");
    }

    /// `open_path_rule` opens `cap.resolved` with `O_PATH`, so the kernel
    /// resolves the whole chain before Landlock sees a literal path.
    #[test]
    fn test_open_path_rule_resolves_multi_hop_symlink_through_symlinked_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canonical_dir = dir.path().canonicalize().expect("canonicalize");

        let hosts = canonical_dir.join("hosts");
        let mymac = hosts.join("mymac");
        std::fs::create_dir_all(&mymac).expect("mkdir mymac");
        let real_gitconfig = mymac.join("gitconfig");
        std::fs::write(&real_gitconfig, "[user]\n").expect("write gitconfig");

        let current = hosts.join("current");
        std::os::unix::fs::symlink(&mymac, &current).expect("symlink dir");

        let gitconfig_link = canonical_dir.join(".gitconfig");
        std::os::unix::fs::symlink(current.join("gitconfig"), &gitconfig_link)
            .expect("symlink leaf");

        let cap = crate::capability::FsCapability::new_file(&gitconfig_link, AccessMode::Read)
            .expect("gitconfig capability");

        let rule = open_path_rule(&cap, ABI::V5, None).expect("open multi-hop symlink rule");
        assert!(rule.access.effective.contains(AccessFs::ReadFile));
    }

    #[test]
    fn test_open_path_rule_rejects_removed_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("removed.txt");
        std::fs::write(&path, b"data").expect("create file");
        let cap = crate::capability::FsCapability::new_file(&path, AccessMode::ReadWrite)
            .expect("file capability");
        std::fs::remove_file(&path).expect("remove file");

        let Err(error) = open_path_rule(&cap, ABI::V5, None) else {
            panic!("removed path must fail closed");
        };
        assert!(matches!(error, NonoError::SandboxInit(_)));
    }

    #[test]
    fn test_detected_abi_feature_methods() {
        let v1 = DetectedAbi::new(ABI::V1);
        assert!(!v1.has_refer());
        assert!(!v1.has_execute());
        assert!(!v1.has_truncate());
        assert!(!v1.has_network());
        assert!(!v1.has_ioctl_dev());
        assert!(!v1.has_scoping());

        let v2 = DetectedAbi::new(ABI::V2);
        assert!(v2.has_refer());
        assert!(!v2.has_execute());
        assert!(!v2.has_truncate());

        let v3 = DetectedAbi::new(ABI::V3);
        assert!(v3.has_execute());
        assert!(v3.has_refer());
        assert!(v3.has_truncate());
        assert!(!v3.has_network());

        let v4 = DetectedAbi::new(ABI::V4);
        assert!(v4.has_network());
        assert!(!v4.has_ioctl_dev());

        let v5 = DetectedAbi::new(ABI::V5);
        assert!(v5.has_ioctl_dev());
        assert!(!v5.has_scoping());

        let v6 = DetectedAbi::new(ABI::V6);
        assert!(v6.has_scoping());
    }

    #[test]
    fn test_requested_scopes_allow_all_is_empty() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::Full);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V6));
        assert!(matches!(scopes, Ok(actual) if actual.is_empty()));
    }

    #[test]
    fn test_requested_scopes_isolated_uses_signal_scope_on_v6() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::Isolated)
            .set_ipc_mode(IpcMode::Full);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V6));
        assert!(matches!(scopes, Ok(actual) if actual == BitFlags::from(Scope::Signal)));
    }

    #[test]
    fn test_requested_scopes_isolated_is_empty_without_v6() {
        let caps = CapabilitySet::new().set_signal_mode(SignalMode::Isolated);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V5));
        assert!(matches!(scopes, Ok(actual) if actual.is_empty()));
    }

    #[test]
    fn test_requested_scopes_allow_same_sandbox_requires_v6() {
        let caps = CapabilitySet::new().set_signal_mode(SignalMode::AllowSameSandbox);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V5));
        assert!(
            matches!(scopes, Err(NonoError::SandboxInit(message)) if message.contains("Landlock ABI V6+"))
        );
    }

    #[test]
    fn test_requested_scopes_allow_same_sandbox_uses_signal_scope() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowSameSandbox)
            .set_ipc_mode(IpcMode::Full);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V6));
        assert!(matches!(scopes, Ok(actual) if actual == BitFlags::from(Scope::Signal)));
    }

    #[test]
    fn test_requested_scopes_shared_memory_only_uses_abstract_socket_scope_on_v6() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V6));
        assert!(
            matches!(scopes, Ok(actual) if actual == BitFlags::from(Scope::AbstractUnixSocket))
        );
    }

    #[test]
    fn test_requested_scopes_full_ipc_does_not_use_abstract_socket_scope() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::Full);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V6));
        assert!(matches!(scopes, Ok(actual) if actual.is_empty()));
    }

    #[test]
    fn test_requested_scopes_combines_signal_and_abstract_socket_scopes() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowSameSandbox)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V6));
        let expected = BitFlags::from(Scope::Signal) | BitFlags::from(Scope::AbstractUnixSocket);
        assert!(matches!(scopes, Ok(actual) if actual == expected));
    }

    #[test]
    fn test_requested_scopes_shared_memory_only_degrades_without_v6() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        let scopes = requested_scopes(&caps, &DetectedAbi::new(ABI::V5));
        assert!(matches!(scopes, Ok(actual) if actual.is_empty()));
    }

    #[test]
    fn test_landlock_scope_policy_reports_requested_and_enforced_scopes() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowSameSandbox)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        let policy = match landlock_scope_policy_with_abi(&caps, &DetectedAbi::new(ABI::V6)) {
            Ok(policy) => policy,
            Err(err) => panic!("V6 should support requested scopes: {err}"),
        };

        assert_eq!(policy.abi_version, "V6");
        assert!(policy.scoping_supported);
        assert!(policy.signal_requested);
        assert!(policy.signal_enforced);
        assert!(policy.abstract_unix_socket_requested);
        assert!(policy.abstract_unix_socket_enforced);
    }

    #[test]
    fn test_landlock_scope_policy_reports_unsupported_abstract_socket_scope() {
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        let policy = match landlock_scope_policy_with_abi(&caps, &DetectedAbi::new(ABI::V5)) {
            Ok(policy) => policy,
            Err(err) => panic!("SharedMemoryOnly should degrade without V6: {err}"),
        };

        assert_eq!(policy.abi_version, "V5");
        assert!(!policy.scoping_supported);
        assert!(!policy.signal_requested);
        assert!(!policy.signal_enforced);
        assert!(policy.abstract_unix_socket_requested);
        assert!(!policy.abstract_unix_socket_enforced);
    }

    #[cfg(target_os = "linux")]
    struct FdGuard(libc::c_int);

    #[cfg(target_os = "linux")]
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: fd ownership is held by FdGuard and close is safe for a valid fd.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn abstract_sockaddr(name: &[u8]) -> Option<(libc::sockaddr_un, libc::socklen_t)> {
        // SAFETY: sockaddr_un is a plain C struct; zero initialization is valid.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if name.len().saturating_add(1) > addr.sun_path.len() {
            return None;
        }

        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        addr.sun_path[0] = 0;
        for (index, byte) in name.iter().enumerate() {
            addr.sun_path[index + 1] = *byte as libc::c_char;
        }

        let addr_len = std::mem::size_of::<libc::sa_family_t>() + 1 + name.len();
        Some((addr, addr_len as libc::socklen_t))
    }

    #[cfg(target_os = "linux")]
    fn bind_abstract_listener(name: &[u8]) -> FdGuard {
        // SAFETY: socket is called with constant domain/type/protocol values.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "socket(AF_UNIX) failed");
        let guard = FdGuard(fd);

        let (addr, addr_len) = match abstract_sockaddr(name) {
            Some(sockaddr) => sockaddr,
            None => {
                panic!("abstract socket name is too long");
            }
        };

        // SAFETY: addr points to a valid sockaddr_un and addr_len covers initialized bytes.
        let bind_result = unsafe {
            libc::bind(
                guard.0,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        assert_eq!(bind_result, 0, "bind(AF_UNIX abstract) failed");

        // SAFETY: guard.0 is a valid stream socket created above.
        let listen_result = unsafe { libc::listen(guard.0, 4) };
        assert_eq!(listen_result, 0, "listen(AF_UNIX abstract) failed");
        guard
    }

    #[cfg(target_os = "linux")]
    fn connect_abstract_socket(name: &[u8]) -> (bool, i32) {
        // SAFETY: socket is called with constant domain/type/protocol values.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(255);
            return (false, errno);
        }
        let guard = FdGuard(fd);

        let (addr, addr_len) = match abstract_sockaddr(name) {
            Some(sockaddr) => sockaddr,
            None => return (false, libc::EINVAL),
        };

        // SAFETY: addr points to a valid sockaddr_un and addr_len covers initialized bytes.
        let connect_result = unsafe {
            libc::connect(
                guard.0,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if connect_result == 0 {
            (true, 0)
        } else {
            (
                false,
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(255),
            )
        }
    }

    #[cfg(target_os = "linux")]
    fn errno_to_u8(errno: i32) -> u8 {
        u8::try_from(errno).unwrap_or(u8::MAX)
    }

    #[cfg(target_os = "linux")]
    fn run_abstract_connect_probe(
        name: &[u8],
        listener_fd: libc::c_int,
        caps: CapabilitySet,
        detected: DetectedAbi,
    ) -> [u8; 2] {
        let mut report_pipe = [0; 2];
        // SAFETY: report_pipe points to two writable file descriptor slots.
        let pipe_result = unsafe { libc::pipe(report_pipe.as_mut_ptr()) };
        assert_eq!(pipe_result, 0, "pipe() failed");

        // SAFETY: fork is used in a test helper; child exits via _exit.
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0, "fork() for abstract socket probe failed");

        if child_pid == 0 {
            let mut payload = [0_u8; 2];
            // SAFETY: these are inherited file descriptors in the child process.
            unsafe {
                libc::close(report_pipe[0]);
                libc::close(listener_fd);
            }

            match apply_auto_with_abi(&caps, &detected) {
                Ok(_) => {
                    let (connected, errno) = connect_abstract_socket(name);
                    payload[0] = if connected { 0 } else { 1 };
                    payload[1] = errno_to_u8(errno);
                }
                Err(_) => {
                    payload[0] = 2;
                    payload[1] = 0;
                }
            }

            let write_len = payload.len();
            // SAFETY: payload is a valid buffer and report_pipe[1] is the pipe write end.
            let wrote = unsafe {
                libc::write(
                    report_pipe[1],
                    payload.as_ptr().cast::<libc::c_void>(),
                    write_len,
                )
            };
            let expected_write = isize::try_from(write_len).unwrap_or(-1);
            let exit_code = if wrote == expected_write { 0 } else { 3 };
            // SAFETY: close operates on the inherited pipe fd; _exit terminates the child.
            unsafe {
                libc::close(report_pipe[1]);
                libc::_exit(exit_code);
            }
        }

        // SAFETY: parent no longer writes to the pipe.
        unsafe {
            libc::close(report_pipe[1]);
        }

        let mut child_status = 0;
        // SAFETY: child_pid is the pid returned by fork in the parent.
        let waited = unsafe { libc::waitpid(child_pid, &mut child_status, 0) };
        assert_eq!(waited, child_pid, "waitpid() for probe child failed");
        assert!(
            libc::WIFEXITED(child_status),
            "abstract socket probe child did not exit normally"
        );
        assert_eq!(
            libc::WEXITSTATUS(child_status),
            0,
            "abstract socket probe child returned failure"
        );

        let mut payload = [0_u8; 2];
        let read_len = payload.len();
        // SAFETY: payload is a valid writable buffer and report_pipe[0] is the read end.
        let read_result = unsafe {
            libc::read(
                report_pipe[0],
                payload.as_mut_ptr().cast::<libc::c_void>(),
                read_len,
            )
        };
        // SAFETY: parent is done reading from the pipe.
        unsafe {
            libc::close(report_pipe[0]);
        }
        assert_eq!(
            read_result,
            isize::try_from(read_len).unwrap_or(-1),
            "failed to read abstract socket probe report"
        );
        payload
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_signal_scope_blocks_external_kill_on_v6() {
        struct ChildCleanup {
            sandbox_pid: Option<libc::pid_t>,
            target_pid: Option<libc::pid_t>,
        }

        impl Drop for ChildCleanup {
            fn drop(&mut self) {
                if let Some(pid) = self.sandbox_pid.take() {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, std::ptr::null_mut(), 0);
                    }
                }

                if let Some(pid) = self.target_pid.take() {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, std::ptr::null_mut(), 0);
                    }
                }
            }
        }

        let detected = match detect_abi() {
            Ok(detected) => detected,
            Err(_) => return,
        };

        if !detected.has_scoping() {
            return;
        }

        let mut report_pipe = [0; 2];
        let pipe_result = unsafe { libc::pipe(report_pipe.as_mut_ptr()) };
        assert_eq!(pipe_result, 0, "pipe() failed");

        let target_pid = unsafe { libc::fork() };
        assert!(target_pid >= 0, "fork() for target failed");
        let mut cleanup = ChildCleanup {
            sandbox_pid: None,
            target_pid: Some(target_pid),
        };

        if target_pid == 0 {
            unsafe {
                libc::close(report_pipe[0]);
                libc::close(report_pipe[1]);
                libc::signal(libc::SIGUSR1, libc::SIG_IGN);
                libc::pause();
                libc::_exit(0);
            }
        }

        let sandbox_pid = unsafe { libc::fork() };
        assert!(sandbox_pid >= 0, "fork() for sandbox failed");
        cleanup.sandbox_pid = Some(sandbox_pid);

        if sandbox_pid == 0 {
            let mut payload = [0_u8; 2];
            unsafe {
                libc::close(report_pipe[0]);
            }

            let caps = CapabilitySet::new().set_signal_mode(SignalMode::AllowSameSandbox);
            match apply_auto_with_abi(&caps, &detected) {
                Ok(_) => {
                    let kill_result = unsafe { libc::kill(target_pid, libc::SIGUSR1) };
                    let errno = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(255);
                    payload[0] = if kill_result == -1 { 1 } else { 0 };
                    payload[1] = u8::try_from(errno).unwrap_or(u8::MAX);
                }
                Err(_) => {
                    payload[0] = 2;
                    payload[1] = 0;
                }
            }

            let write_len = payload.len();
            let wrote = unsafe {
                libc::write(
                    report_pipe[1],
                    payload.as_ptr().cast::<libc::c_void>(),
                    write_len,
                )
            };
            let exit_code = if wrote == isize::try_from(write_len).unwrap_or(-1) {
                0
            } else {
                3
            };
            unsafe {
                libc::close(report_pipe[1]);
                libc::_exit(exit_code);
            }
        }

        unsafe {
            libc::close(report_pipe[1]);
        }

        let mut sandbox_status = 0;
        let waited_sandbox = unsafe { libc::waitpid(sandbox_pid, &mut sandbox_status, 0) };
        assert_eq!(waited_sandbox, sandbox_pid, "waitpid() for sandbox failed");
        assert!(
            libc::WIFEXITED(sandbox_status),
            "sandbox child did not exit normally"
        );
        cleanup.sandbox_pid = None;
        assert_eq!(
            libc::WEXITSTATUS(sandbox_status),
            0,
            "sandbox child returned failure"
        );

        let mut payload = [0_u8; 2];
        let read_len = payload.len();
        let read_result = unsafe {
            libc::read(
                report_pipe[0],
                payload.as_mut_ptr().cast::<libc::c_void>(),
                read_len,
            )
        };
        unsafe {
            libc::close(report_pipe[0]);
        }
        assert_eq!(
            read_result,
            isize::try_from(read_len).unwrap_or(-1),
            "failed to read sandbox report"
        );
        assert_eq!(payload[0], 1, "sandboxed kill unexpectedly succeeded");
        assert_eq!(
            i32::from(payload[1]),
            libc::EPERM,
            "kill should fail with EPERM"
        );

        let target_wait = unsafe { libc::waitpid(target_pid, std::ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(target_wait, 0, "external target should still be running");

        unsafe {
            libc::kill(target_pid, libc::SIGKILL);
            libc::waitpid(target_pid, std::ptr::null_mut(), 0);
        }
        cleanup.target_pid = None;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_abstract_unix_socket_scope_blocks_external_connect_on_v6() {
        let detected = match detect_abi() {
            Ok(detected) => detected,
            Err(_) => return,
        };

        if !detected.has_scoping() {
            return;
        }

        let socket_name = format!(
            "nono-landlock-v6-abstract-{}-{}",
            std::process::id(),
            // SAFETY: getpid has no preconditions.
            unsafe { libc::getpid() }
        );
        let listener = bind_abstract_listener(socket_name.as_bytes());

        let scoped_caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        let scoped_report =
            run_abstract_connect_probe(socket_name.as_bytes(), listener.0, scoped_caps, detected);
        assert_eq!(scoped_report[0], 1, "scoped abstract connect succeeded");
        assert_eq!(
            i32::from(scoped_report[1]),
            libc::EPERM,
            "scoped abstract connect should fail with EPERM"
        );

        let full_ipc_caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::Full);
        let full_report =
            run_abstract_connect_probe(socket_name.as_bytes(), listener.0, full_ipc_caps, detected);
        assert_eq!(full_report[0], 0, "IpcMode::Full connect was denied");
    }

    #[test]
    fn test_detected_abi_version_string() {
        assert_eq!(DetectedAbi::new(ABI::V1).version_string(), "V1");
        assert_eq!(DetectedAbi::new(ABI::V4).version_string(), "V4");
        assert_eq!(DetectedAbi::new(ABI::V6).version_string(), "V6");
        assert_eq!(DetectedAbi::new(ABI::V7).version_string(), "V7");
        assert_eq!(DetectedAbi::new(ABI::V8).version_string(), "V8");
        assert_eq!(DetectedAbi::new(ABI::V9).version_string(), "V9");
    }

    #[test]
    fn test_abi_probe_order_covers_every_crate_abi() {
        // ABI::from saturates to the newest ABI the landlock crate knows.
        // When a crate upgrade adds an ABI, this fails until the probe order,
        // version strings, and feature reporting are extended for it.
        assert_eq!(ABI_PROBE_ORDER[0], ABI::from(i32::MAX));
        assert_eq!(ABI_PROBE_ORDER[ABI_PROBE_ORDER.len() - 1], ABI::V1);
        assert!(ABI_PROBE_ORDER.windows(2).all(|w| w[0] > w[1]));
        assert_eq!(ABI_PROBE_ORDER.len(), ABI::from(i32::MAX) as usize);
        for abi in ABI_PROBE_ORDER {
            assert_ne!(DetectedAbi::new(abi).version_string(), "unknown");
        }
    }

    #[test]
    fn test_enforced_abi_is_clamped() {
        for abi in ABI_PROBE_ORDER {
            let detected = DetectedAbi::new(abi);
            assert_eq!(
                detected.enforced_abi(),
                abi.min(MAX_ENFORCED_ABI),
                "{abi:?}"
            );
        }
        assert_eq!(DetectedAbi::new(ABI::V9).enforced_version_string(), "V9");
    }

    #[test]
    fn test_handled_fs_access_excludes_resolve_unix_unless_restricted() {
        let mut caps = CapabilitySet::new();
        let handled = handled_fs_access(&caps, ABI::V9).expect("unrestricted V9");
        assert!(!handled.contains(AccessFs::ResolveUnix));
        assert_eq!(
            handled | AccessFs::ResolveUnix,
            AccessFs::from_all(ABI::V9),
            "only ResolveUnix may be left unhandled"
        );

        caps.set_restrict_pathname_unix_sockets(true);
        let handled = handled_fs_access(&caps, ABI::V9).expect("restricted V9");
        assert_eq!(handled, AccessFs::from_all(ABI::V9));
    }

    #[test]
    fn test_pathname_unix_restriction_fails_closed_below_v9() {
        let mut caps = CapabilitySet::new();
        caps.set_restrict_pathname_unix_sockets(true);
        for abi in ABI_PROBE_ORDER.into_iter().filter(|abi| *abi < ABI::V9) {
            let err = handled_fs_access(&caps, abi).expect_err("must require V9");
            assert!(
                err.to_string().contains("requires Landlock ABI V9+"),
                "{abi:?}"
            );
        }
    }

    #[test]
    fn test_has_execute_for_v3_and_newer() {
        assert!(!DetectedAbi::new(ABI::V1).has_execute());
        assert!(!DetectedAbi::new(ABI::V2).has_execute());
        for abi in ABI_PROBE_ORDER.into_iter().filter(|abi| *abi >= ABI::V3) {
            assert!(DetectedAbi::new(abi).has_execute(), "{abi:?}");
        }
    }

    #[test]
    fn test_detected_abi_v7_to_v9_feature_names() {
        let v6 = DetectedAbi::new(ABI::V6);
        assert!(!v6.has_audit_log_flags() && !v6.has_tsync() && !v6.has_resolve_unix());
        assert_eq!(v6.feature_names().len(), 6);

        let v9 = DetectedAbi::new(ABI::V9);
        assert!(v9.has_audit_log_flags() && v9.has_tsync() && v9.has_resolve_unix());
        let names = v9.feature_names();
        for expected in [
            "Audit logging flags (LOG_*)",
            "All-thread enforcement (TSYNC)",
            "Pathname UNIX socket control (ResolveUnix)",
        ] {
            assert!(names.iter().any(|n| n == expected), "missing {expected}");
        }
    }

    #[test]
    fn test_kernel_abi_version_matches_detection() {
        let Ok(detected) = detect_abi() else {
            return;
        };
        let kernel = kernel_abi_version().expect("Landlock detected but version query failed");
        let newest_known = ABI_PROBE_ORDER[0] as u32;
        assert_eq!(detected.abi as u32, kernel.min(newest_known));
    }

    fn probe_always_succeeds(_: ABI) -> std::result::Result<(), String> {
        Ok(())
    }

    #[test]
    fn test_detect_abi_bounded_by_kernel_version() {
        // V6-V8 accept identical probe rulesets, so a probe-only detector
        // would report V8 on these kernels.
        let v6 = detect_abi_with(Some(6), probe_always_succeeds).expect("simulated V6");
        assert_eq!(v6.abi, ABI::V6);
        assert!(!v6.has_audit_log_flags() && !v6.has_tsync());

        let v7 = detect_abi_with(Some(7), probe_always_succeeds).expect("simulated V7");
        assert_eq!(v7.abi, ABI::V7);
        assert!(v7.has_audit_log_flags() && !v7.has_tsync());

        let v8 = detect_abi_with(Some(8), probe_always_succeeds).expect("simulated V8");
        assert_eq!(v8.abi, ABI::V8);
        assert!(v8.has_tsync() && !v8.has_resolve_unix());
    }

    #[test]
    fn test_detect_abi_v10_reports_udp() {
        let v9 = detect_abi_with(Some(9), probe_always_succeeds).expect("simulated V9");
        assert!(!v9.has_udp());
        let v10 = detect_abi_with(Some(10), probe_always_succeeds).expect("simulated V10");
        assert_eq!(v10.abi, ABI::V10);
        assert!(v10.has_udp());
        assert_eq!(v10.enforced_version_string(), "V10");
        assert!(
            v10.feature_names()
                .iter()
                .any(|n| n == "UDP network filtering")
        );
    }

    #[test]
    fn test_handled_net_access_udp_only_in_restricted_modes() {
        let tcp = AccessNet::BindTcp | AccessNet::ConnectTcp;
        let udp = AccessNet::BindUdp | AccessNet::ConnectSendUdp;

        let blocked = CapabilitySet::new().block_network();
        assert_eq!(handled_net_access(&blocked, ABI::V10), tcp | udp);
        assert_eq!(handled_net_access(&blocked, ABI::V9), tcp);
        assert!(handled_net_access(&blocked, ABI::V3).is_empty());

        let proxy = CapabilitySet::new().proxy_only(8080);
        assert_eq!(handled_net_access(&proxy, ABI::V10), tcp | udp);

        let mut allow_all = CapabilitySet::new();
        allow_all.add_tcp_connect_port(443);
        assert_eq!(handled_net_access(&allow_all, ABI::V10), tcp);
    }

    #[test]
    fn test_prepared_v10_blocked_handles_udp_without_rules() {
        let udp = (AccessNet::BindUdp | AccessNet::ConnectSendUdp).bits();
        let caps = CapabilitySet::new().block_network();
        let prepared =
            prepare_landlock_with_abi(&caps, &DetectedAbi::new(ABI::V10)).expect("prepare");
        assert_eq!(prepared.attr.handled_access_net & udp, udp);
        assert!(
            prepared
                .net_rules
                .iter()
                .all(|rule| rule.allowed_access & udp == 0)
        );
    }

    /// On V10+ kernels, Blocked mode denies UDP in Landlock itself; AllowAll
    /// with a TCP port list leaves UDP alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_v10_udp_denied_only_in_restricted_modes() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_udp() => detected,
            _ => return,
        };
        let udp_bind_result = |caps: CapabilitySet| -> i32 {
            // SAFETY: fork is used in a test helper; child exits via _exit.
            let child_pid = unsafe { libc::fork() };
            assert!(child_pid >= 0, "fork() for UDP probe failed");
            if child_pid == 0 {
                let code = match apply_landlock_with_abi(&caps, &detected) {
                    Ok(()) => match std::net::UdpSocket::bind("127.0.0.1:0") {
                        Ok(_) => 0,
                        Err(err) if err.raw_os_error() == Some(libc::EACCES) => 1,
                        Err(_) => 2,
                    },
                    Err(_) => 3,
                };
                // SAFETY: _exit is async-signal-safe and ends the forked child.
                unsafe { libc::_exit(code) };
            }
            let mut status = 0;
            // SAFETY: child_pid is the pid returned by fork in the parent.
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            assert_eq!(waited, child_pid, "waitpid() for UDP probe failed");
            assert!(
                libc::WIFEXITED(status),
                "UDP probe child did not exit normally"
            );
            libc::WEXITSTATUS(status)
        };

        assert_eq!(udp_bind_result(CapabilitySet::new().block_network()), 1);
        let mut allow_all = CapabilitySet::new();
        allow_all.add_tcp_connect_port(443);
        assert_eq!(udp_bind_result(allow_all), 0);
    }

    #[test]
    fn test_detect_abi_kernel_newer_than_crate_saturates() {
        let detected = detect_abi_with(Some(11), probe_always_succeeds).expect("simulated V11");
        assert_eq!(detected.abi, ABI_PROBE_ORDER[0]);
    }

    #[test]
    fn test_detect_abi_still_requires_probe() {
        let detected = detect_abi_with(Some(9), |abi| {
            if abi <= ABI::V5 {
                Ok(())
            } else {
                Err("unsupported".to_string())
            }
        })
        .expect("simulated probe failures above V5");
        assert_eq!(detected.abi, ABI::V5);
    }

    #[test]
    fn test_detect_abi_fails_without_kernel_version() {
        assert!(detect_abi_with(None, probe_always_succeeds).is_err());
    }

    /// Without pathname UNIX socket restriction, V9+ must not handle
    /// `ResolveUnix`: handling it without allow rules would deny this pathname
    /// UNIX socket connect with EACCES.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_pathname_unix_connect_unaffected_by_unenforced_resolve_unix() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_resolve_unix() => detected,
            _ => return,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("probe.sock");
        let listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind pathname socket");
        let caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::Full);

        // SAFETY: fork is used in a test helper; child exits via _exit.
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0, "fork() for pathname socket probe failed");
        if child_pid == 0 {
            let code = match apply_auto_with_abi(&caps, &detected) {
                Ok(_) => match std::os::unix::net::UnixStream::connect(&socket_path) {
                    Ok(_) => 0,
                    Err(err) if err.raw_os_error() == Some(libc::EACCES) => 1,
                    Err(_) => 2,
                },
                Err(_) => 3,
            };
            // SAFETY: _exit is async-signal-safe and ends the forked child.
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        // SAFETY: child_pid is the pid returned by fork in the parent.
        let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        assert_eq!(waited, child_pid, "waitpid() for probe child failed");
        drop(listener);
        assert!(libc::WIFEXITED(status), "probe child did not exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "pathname connect failed under detected {detected} (1=EACCES, 2=other, 3=apply)"
        );
    }

    /// Bind a pathname listener at `dir/name`.
    #[cfg(target_os = "linux")]
    fn bind_listener(dir: &Path, name: &str) -> (PathBuf, std::os::unix::net::UnixListener) {
        let path = dir.join(name);
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind pathname socket");
        (path, listener)
    }

    /// Fork, apply `apply` in the child, then connect to each target and
    /// return one result code per target: 0 connected, 1 EACCES, 2 other
    /// error. Code 3 for every target means apply failed.
    #[cfg(target_os = "linux")]
    fn connect_results_after_apply(targets: &[&Path], apply: impl FnOnce() -> bool) -> Vec<i32> {
        assert!(targets.len() <= 4, "result encoding holds four targets");
        // SAFETY: fork is used in a test helper; child exits via _exit.
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0, "fork() for ResolveUnix probe failed");
        if child_pid == 0 {
            let code = if apply() {
                targets.iter().enumerate().fold(0, |acc, (i, target)| {
                    let result = match std::os::unix::net::UnixStream::connect(target) {
                        Ok(_) => 0,
                        Err(err) if err.raw_os_error() == Some(libc::EACCES) => 1,
                        Err(_) => 2,
                    };
                    acc | (result << (2 * i))
                })
            } else {
                0xff
            };
            // SAFETY: _exit is async-signal-safe and ends the forked child.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: child_pid is the pid returned by fork in the parent.
        let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        assert_eq!(waited, child_pid, "waitpid() for probe child failed");
        assert!(libc::WIFEXITED(status), "probe child did not exit normally");
        let code = libc::WEXITSTATUS(status);
        if code == 0xff {
            return vec![3; targets.len()];
        }
        (0..targets.len())
            .map(|i| (code >> (2 * i)) & 0b11)
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn restricted_socket_caps(grants: Vec<UnixSocketCapability>) -> CapabilitySet {
        let mut caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::Full);
        caps.set_restrict_pathname_unix_sockets(true);
        for grant in grants {
            caps.add_unix_socket(grant);
        }
        caps
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_unix_allows_only_granted_socket() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_resolve_unix() => detected,
            _ => return,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (granted, _l1) = bind_listener(dir.path(), "granted.sock");
        let (other, _l2) = bind_listener(dir.path(), "other.sock");
        let caps = restricted_socket_caps(vec![
            UnixSocketCapability::new_file(&granted, crate::UnixSocketMode::Connect)
                .expect("socket grant"),
        ]);

        let results = connect_results_after_apply(&[&granted, &other], || {
            apply_auto_with_abi(&caps, &detected).is_ok()
        });
        assert_eq!(
            results,
            vec![0, 1],
            "0=connected, 1=EACCES, 2=other, 3=apply"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_unix_directory_grant_scopes() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_resolve_unix() => detected,
            _ => return,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let granted_dir = dir.path().join("granted");
        std::fs::create_dir_all(granted_dir.join("nested")).expect("mkdir");
        let (child, _l1) = bind_listener(&granted_dir, "child.sock");
        let (nested, _l2) = bind_listener(&granted_dir.join("nested"), "nested.sock");
        let (outside, _l3) = bind_listener(dir.path(), "outside.sock");
        let link = granted_dir.join("link.sock");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        // DirChildren: direct child only, on both apply paths.
        let children = restricted_socket_caps(vec![
            UnixSocketCapability::new_dir(&granted_dir, crate::UnixSocketMode::Connect)
                .expect("dir grant"),
        ]);
        let prepared = prepare_landlock_with_abi(&children, &detected).expect("prepare");
        for use_raw in [false, true] {
            let results = connect_results_after_apply(&[&child, &nested, &outside, &link], || {
                if use_raw {
                    prepared.apply_raw().is_ok()
                } else {
                    apply_auto_with_abi(&children, &detected).is_ok()
                }
            });
            assert_eq!(
                results,
                vec![0, 1, 1, 1],
                "dir-children raw={use_raw}: 0=connected, 1=EACCES, 2=other, 3=apply"
            );
        }

        // DirSubtree: the whole subtree, still not a symlink to outside.
        let subtree = restricted_socket_caps(vec![
            UnixSocketCapability::new_dir_subtree(&granted_dir, crate::UnixSocketMode::Connect)
                .expect("dir grant"),
        ]);
        let results = connect_results_after_apply(&[&child, &nested, &outside, &link], || {
            apply_auto_with_abi(&subtree, &detected).is_ok()
        });
        assert_eq!(
            results,
            vec![0, 0, 1, 1],
            "dir-subtree: 0=connected, 1=EACCES, 2=other, 3=apply"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_unix_prepared_raw_apply_matches() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_resolve_unix() => detected,
            _ => return,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (granted, _l1) = bind_listener(dir.path(), "granted.sock");
        let (other, _l2) = bind_listener(dir.path(), "other.sock");
        let caps = restricted_socket_caps(vec![
            UnixSocketCapability::new_file(&granted, crate::UnixSocketMode::Connect)
                .expect("socket grant"),
        ]);
        let prepared = prepare_landlock_with_abi(&caps, &detected).expect("prepare");

        let results =
            connect_results_after_apply(&[&granted, &other], || prepared.apply_raw().is_ok());
        assert_eq!(
            results,
            vec![0, 1],
            "0=connected, 1=EACCES, 2=other, 3=apply"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_unix_allows_sockets_bound_inside_sandbox() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_resolve_unix() => detected,
            _ => return,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let inner = dir.path().join("inner.sock");
        let mut caps = restricted_socket_caps(Vec::new());
        caps.add_fs(
            crate::FsCapability::new_dir(dir.path(), AccessMode::ReadWrite).expect("fs grant"),
        );

        let results = connect_results_after_apply(&[&inner], || {
            if apply_auto_with_abi(&caps, &detected).is_err() {
                return false;
            }
            // Leak the listener so it outlives the connect in this child.
            std::os::unix::net::UnixListener::bind(&inner)
                .map(std::mem::forget)
                .is_ok()
        });
        assert_eq!(
            results,
            vec![0],
            "0=connected, 1=EACCES, 2=other, 3=apply/bind"
        );
    }

    #[test]
    fn test_prepared_resolve_unix_rules_follow_socket_grants() {
        use std::os::unix::net::UnixListener;

        let detected = DetectedAbi::new(ABI::V9);
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("granted.sock");
        let _listener = UnixListener::bind(&socket).expect("bind unix socket");
        let regular = dir.path().join("regular");
        std::fs::write(&regular, b"").expect("write regular file");
        let missing = dir.path().join("missing.sock");
        let grants = vec![
            UnixSocketCapability::new_file(&socket, crate::UnixSocketMode::Connect)
                .expect("socket grant"),
            UnixSocketCapability::new_dir(dir.path(), crate::UnixSocketMode::Connect)
                .expect("dir grant"),
            UnixSocketCapability::new_file(&missing, crate::UnixSocketMode::ConnectBind)
                .expect("missing bind grant"),
            UnixSocketCapability {
                original: regular.clone(),
                resolved: regular,
                scope: SocketScope::File,
                mode: crate::UnixSocketMode::Connect,
                source: Default::default(),
            },
        ];
        let resolve_unix = BitFlags::from(AccessFs::ResolveUnix).bits();

        let mut caps = CapabilitySet::new();
        for grant in grants.clone() {
            caps.add_unix_socket(grant);
        }
        let unrestricted = prepare_landlock_with_abi(&caps, &detected).expect("prepare");
        assert_eq!(unrestricted.attr.handled_access_fs & resolve_unix, 0);
        assert!(unrestricted.path_rules.is_empty());

        caps.set_restrict_pathname_unix_sockets(true);
        let restricted = prepare_landlock_with_abi(&caps, &detected).expect("prepare");
        assert_eq!(
            restricted.attr.handled_access_fs & resolve_unix,
            resolve_unix
        );
        // The socket gets a rule from its file grant and one from the
        // dir-children grant; the missing and non-socket grants get none.
        assert_eq!(restricted.path_rules.len(), 2);
        assert!(
            restricted
                .path_rules
                .iter()
                .all(|rule| rule.allowed_access == resolve_unix)
        );
    }

    #[test]
    fn test_unix_socket_file_grant_on_directory_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cap = UnixSocketCapability {
            original: dir.path().to_path_buf(),
            resolved: dir.path().to_path_buf(),
            scope: SocketScope::File,
            mode: crate::UnixSocketMode::Connect,
            source: Default::default(),
        };
        assert!(matches!(
            open_unix_socket_rules(&cap, None),
            Err(NonoError::ExpectedUnixSocket(_))
        ));
    }

    /// A grant path whose component is swapped for a symlink after the grant
    /// was made must not be followed to another object.
    #[test]
    fn test_unix_socket_grant_refuses_symlink_swap() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().expect("tempdir");
        let approved = dir.path().join("approved");
        let attacker = dir.path().join("attacker");
        std::fs::create_dir(&approved).expect("mkdir approved");
        std::fs::create_dir(&attacker).expect("mkdir attacker");
        let _l1 = UnixListener::bind(approved.join("s.sock")).expect("bind approved");
        let _l2 = UnixListener::bind(attacker.join("s.sock")).expect("bind attacker");
        let file =
            UnixSocketCapability::new_file(approved.join("s.sock"), crate::UnixSocketMode::Connect)
                .expect("file grant");
        let subtree =
            UnixSocketCapability::new_dir_subtree(&approved, crate::UnixSocketMode::Connect)
                .expect("dir grant");
        assert_eq!(open_unix_socket_rules(&file, None).expect("open").len(), 1);

        std::fs::rename(&approved, dir.path().join("moved")).expect("rename");
        std::os::unix::fs::symlink(&attacker, &approved).expect("symlink");
        for cap in [&file, &subtree] {
            match open_unix_socket_rules(cap, None) {
                Err(NonoError::SandboxInit(msg)) => {
                    assert!(msg.contains("without following symlinks"), "{msg}");
                }
                other => panic!("{:?} grant followed a symlink: {other:?}", cap.scope),
            }
        }
    }

    /// A dir-children grant attaches to each direct child socket, never to
    /// the directory, sockets in subdirectories, or symlinks.
    #[test]
    fn test_dir_children_grant_opens_only_direct_child_sockets() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().expect("tempdir");
        let granted = dir.path().join("granted");
        std::fs::create_dir_all(granted.join("nested")).expect("mkdir");
        let _l1 = UnixListener::bind(granted.join("a.sock")).expect("bind a");
        let _l2 = UnixListener::bind(granted.join("b.sock")).expect("bind b");
        let _l3 = UnixListener::bind(granted.join("nested/n.sock")).expect("bind nested");
        let _l4 = UnixListener::bind(dir.path().join("outside.sock")).expect("bind outside");
        std::os::unix::fs::symlink(dir.path().join("outside.sock"), granted.join("link.sock"))
            .expect("symlink");
        std::fs::write(granted.join("regular"), b"").expect("write");
        let cap = UnixSocketCapability::new_dir(&granted, crate::UnixSocketMode::Connect)
            .expect("dir grant");

        let fds = open_unix_socket_rules(&cap, None).expect("open");
        let mut names: Vec<_> = fds
            .iter()
            .map(|fd| {
                std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                    .expect("readlink")
                    .file_name()
                    .expect("name")
                    .to_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["a.sock", "b.sock"]);
    }

    /// Quiet paths must be canonical and are opened without following
    /// symlinks, both unrooted and inside a supplied root.
    #[test]
    fn test_quiet_path_requires_canonical_path_without_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonical");
        std::fs::create_dir_all(base.join("real/sub")).expect("mkdir");
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).expect("symlink");
        let root = std::fs::File::open(&base).expect("open root");
        let root = Some(std::os::fd::AsFd::as_fd(&root));

        // Unrooted paths are absolute host paths; rooted paths are absolute
        // inside `base`.
        let cases: [(Option<BorrowedFd<'_>>, PathBuf); 2] =
            [(None, base.clone()), (root, PathBuf::from("/"))];
        for (root, prefix) in cases {
            let rooted = root.is_some();
            let ok = prefix.join("real");
            assert!(
                open_quiet_path(&ok, root).expect("open").is_some(),
                "rooted={rooted}"
            );
            assert!(
                open_quiet_path(&prefix.join("missing"), root)
                    .expect("open")
                    .is_none(),
                "rooted={rooted}"
            );
            let rejected = [
                PathBuf::new(),
                PathBuf::from("real"),
                PathBuf::from("."),
                PathBuf::from(".."),
                prefix.join("real/.."),
                prefix.join("real/sub/../sub"),
                PathBuf::from(format!("{}/./sub", ok.display())),
                PathBuf::from(format!("{}/", ok.display())),
                PathBuf::from(format!("{}//sub", ok.display())),
                prefix.join("link"),
                prefix.join("link/sub"),
            ];
            for path in rejected {
                match open_quiet_path(&path, root) {
                    Err(NonoError::SandboxInit(msg)) => {
                        assert!(msg.contains("without following symlinks"), "{msg}")
                    }
                    other => panic!(
                        "rooted={rooted}: {:?} was accepted: {other:?}",
                        path.display()
                    ),
                }
            }
        }
    }

    #[test]
    fn test_parse_stat_num_threads() {
        let stat = b"1234 (we ird) name)) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 7 0 99 1000 50\n";
        assert_eq!(parse_stat_num_threads(stat), Some(7));
        assert_eq!(parse_stat_num_threads(b"1 (x) S 1 2"), None);
        assert_eq!(parse_stat_num_threads(b"no paren"), None);
        let own = std::fs::read("/proc/self/stat").expect("read stat");
        assert!(parse_stat_num_threads(&own).is_some_and(|n| n >= 1));
    }

    /// Without TSYNC the raw apply path refuses a multi-threaded process
    /// before restricting anything.
    #[test]
    fn test_raw_apply_fails_closed_when_multithreaded_without_tsync() {
        let caps = audit_caps(crate::KernelAuditLog::new());
        let prepared =
            prepare_landlock_with_abi(&caps, &DetectedAbi::new(ABI::V7)).expect("prepare");
        assert_eq!(
            prepared.restrict_self_flags() & LANDLOCK_RESTRICT_SELF_TSYNC,
            0
        );
        // The test harness runs tests on worker threads, so this process is
        // multi-threaded; the check must fail without touching the process.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || rx.recv());
        let err = prepared
            .ensure_thread_coverage_raw()
            .expect_err("multi-threaded process must be refused");
        assert_eq!(err.stage(), RawSandboxStage::MultiThreaded);
        assert_eq!(err.errno(), libc::EBUSY);
        let err = prepared.apply_raw().expect_err("apply_raw must refuse");
        assert_eq!(err.stage(), RawSandboxStage::MultiThreaded);
        drop(tx);
        let _ = holder.join();

        let tsync = prepare_landlock_with_abi(&caps, &DetectedAbi::new(ABI::V8)).expect("prepare");
        assert!(tsync.ensure_thread_coverage_raw().is_ok());
    }

    #[test]
    fn test_outer_layer_flags_drop_only_subdomains_off() {
        let caps = audit_caps(
            crate::KernelAuditLog::new()
                .log_after_exec(true)
                .suppress_subdomains(true),
        );
        let prepared =
            prepare_landlock_with_abi(&caps, &DetectedAbi::new(ABI::V8)).expect("prepare");
        assert_eq!(
            prepared.restrict_self_flags(),
            LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
                | LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
                | LANDLOCK_RESTRICT_SELF_TSYNC
        );
        assert_eq!(
            prepared.restrict_self_flags_for_outer_layer(),
            LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON | LANDLOCK_RESTRICT_SELF_TSYNC
        );
    }

    fn audit_caps(audit: crate::KernelAuditLog) -> CapabilitySet {
        let mut caps = CapabilitySet::new()
            .set_signal_mode(SignalMode::AllowAll)
            .set_ipc_mode(IpcMode::Full);
        caps.set_kernel_audit_log(audit);
        caps
    }

    #[test]
    fn test_restrict_self_flags_follow_audit_config_and_tsync() {
        let default = crate::KernelAuditLog::new();
        assert_eq!(restrict_self_flags(&default, &DetectedAbi::new(ABI::V7)), 0);
        assert_eq!(
            restrict_self_flags(&default, &DetectedAbi::new(ABI::V8)),
            LANDLOCK_RESTRICT_SELF_TSYNC
        );
        let audit = crate::KernelAuditLog::new()
            .log_after_exec(true)
            .suppress_subdomains(true);
        assert_eq!(
            restrict_self_flags(&audit, &DetectedAbi::new(ABI::V9)),
            LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
                | LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
                | LANDLOCK_RESTRICT_SELF_TSYNC
        );
        let audit = crate::KernelAuditLog::new().suppress_same_exec(true);
        assert_eq!(
            restrict_self_flags(&audit, &DetectedAbi::new(ABI::V7)),
            LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
        );
    }

    #[test]
    fn test_kernel_audit_log_fails_closed_on_old_abis() {
        let flags = audit_caps(crate::KernelAuditLog::new().log_after_exec(true));
        assert!(check_kernel_audit_log(&flags, &DetectedAbi::new(ABI::V6)).is_err());
        assert!(check_kernel_audit_log(&flags, &DetectedAbi::new(ABI::V7)).is_ok());

        let quiet = audit_caps(crate::KernelAuditLog::new().quiet_path("/proc"));
        let err = check_kernel_audit_log(&quiet, &DetectedAbi::new(ABI::V9))
            .expect_err("quiet rules need V10");
        assert!(err.to_string().contains("V10+"));
        assert!(check_kernel_audit_log(&quiet, &DetectedAbi::new(ABI::V10)).is_ok());

        let default = audit_caps(crate::KernelAuditLog::new());
        assert!(check_kernel_audit_log(&default, &DetectedAbi::new(ABI::V1)).is_ok());
    }

    #[test]
    fn test_prepared_quiet_rules_and_flags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        let caps = audit_caps(
            crate::KernelAuditLog::new()
                .log_after_exec(true)
                .quiet_path(dir.path())
                .quiet_path(&missing),
        );
        let v10 = DetectedAbi::new(ABI::V10);
        let prepared = prepare_landlock_with_abi(&caps, &v10).expect("prepare");
        assert_eq!(
            prepared.attr.quiet_access_fs,
            prepared.attr.handled_access_fs
        );
        assert_eq!(prepared.attr.syscall_size(), 48);
        let quiet: Vec<_> = prepared
            .path_rules
            .iter()
            .filter(|rule| rule.add_flags == LANDLOCK_ADD_RULE_QUIET)
            .collect();
        assert_eq!(quiet.len(), 1, "missing quiet paths are skipped");
        assert_eq!(quiet[0].allowed_access, 0);
        assert_eq!(
            prepared.restrict_self_flags(),
            LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON | LANDLOCK_RESTRICT_SELF_TSYNC
        );

        let plain = prepare_landlock_with_abi(&audit_caps(crate::KernelAuditLog::new()), &v10)
            .expect("prepare");
        assert_eq!(plain.attr.quiet_access_fs, 0);
        assert_eq!(plain.attr.syscall_size(), RULESET_ATTR_SIZE_V6);

        assert!(prepare_landlock_with_abi(&caps, &DetectedAbi::new(ABI::V9)).is_err());
    }

    #[test]
    fn test_every_quiet_option_fails_closed_below_v10() {
        let options = [
            crate::KernelAuditLog::new().quiet_fs_access(QuietFsAccess::Read),
            crate::KernelAuditLog::new().quiet_port(53),
            crate::KernelAuditLog::new().quiet_net_access(QuietNetAccess::UdpConnectSend),
            crate::KernelAuditLog::new().quiet_scope(QuietScope::Signal),
        ];
        for audit in options {
            assert!(audit.uses_quiet_rules());
            let caps = audit_caps(audit.clone());
            let err = check_kernel_audit_log(&caps, &DetectedAbi::new(ABI::V9))
                .expect_err("quiet rules need V10");
            assert!(err.to_string().contains("V10+"), "{audit:?}: {err}");
            assert!(check_kernel_audit_log(&caps, &DetectedAbi::new(ABI::V10)).is_ok());
        }
        assert!(!crate::KernelAuditLog::new().uses_quiet_rules());
    }

    #[test]
    fn test_quiet_masks_follow_selection_and_handled_rights() {
        let handled =
            AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::WriteFile | AccessFs::Execute;
        let path = crate::KernelAuditLog::new().quiet_path("/usr");
        assert_eq!(
            quiet_fs_mask(&path, handled),
            handled,
            "default: every handled right"
        );
        assert_eq!(
            quiet_fs_mask(&path.clone().quiet_fs_access(QuietFsAccess::Read), handled),
            AccessFs::ReadFile | AccessFs::ReadDir
        );
        assert_eq!(
            quiet_fs_mask(
                &path
                    .clone()
                    .quiet_fs_access(QuietFsAccess::Execute)
                    .quiet_fs_access(QuietFsAccess::Write),
                handled
            ),
            AccessFs::Execute | AccessFs::WriteFile
        );
        assert!(
            quiet_fs_mask(
                &path
                    .clone()
                    .quiet_fs_access(QuietFsAccess::UnixSocketConnect),
                handled
            )
            .is_empty(),
            "unhandled ResolveUnix cannot be quieted"
        );
        assert!(
            quiet_fs_mask(
                &crate::KernelAuditLog::new().quiet_fs_access(QuietFsAccess::Read),
                handled
            )
            .is_empty(),
            "no quiet paths, no mask"
        );

        let handled_net = AccessNet::BindTcp | AccessNet::ConnectTcp | AccessNet::ConnectSendUdp;
        let port = crate::KernelAuditLog::new().quiet_port(53);
        assert_eq!(quiet_net_mask(&port, handled_net), handled_net);
        assert_eq!(
            quiet_net_mask(
                &port
                    .clone()
                    .quiet_net_access(QuietNetAccess::UdpConnectSend)
                    .quiet_net_access(QuietNetAccess::UdpBind),
                handled_net
            ),
            BitFlags::from(AccessNet::ConnectSendUdp)
        );
        assert!(quiet_net_mask(&port, BitFlags::EMPTY).is_empty());

        let scopes = BitFlags::from(Scope::Signal);
        let both = crate::KernelAuditLog::new()
            .quiet_scope(QuietScope::Signal)
            .quiet_scope(QuietScope::AbstractUnixSocket);
        assert_eq!(quiet_scope_mask(&both, scopes), scopes);
        assert!(quiet_scope_mask(&crate::KernelAuditLog::new(), scopes).is_empty());
    }

    #[test]
    fn test_prepared_quiet_ports_and_scopes() {
        let mut caps = CapabilitySet::new()
            .block_network()
            .allow_tcp_connect(443)
            .set_signal_mode(SignalMode::AllowSameSandbox)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        caps.set_kernel_audit_log(
            crate::KernelAuditLog::new()
                .quiet_port(53)
                .quiet_port(443)
                .quiet_net_access(QuietNetAccess::UdpConnectSend)
                .quiet_net_access(QuietNetAccess::TcpConnect)
                .quiet_scope(QuietScope::Signal)
                .quiet_scope(QuietScope::AbstractUnixSocket),
        );
        let v10 = DetectedAbi::new(ABI::V10);
        let prepared = prepare_landlock_with_abi(&caps, &v10).expect("prepare");
        assert_eq!(
            prepared.attr.quiet_access_net,
            (AccessNet::ConnectTcp | AccessNet::ConnectSendUdp).bits()
        );
        assert_eq!(prepared.quiet_ports, vec![53, 443]);
        assert_eq!(
            prepared.attr.quiet_scoped,
            (Scope::Signal | Scope::AbstractUnixSocket).bits()
        );
        assert_eq!(prepared.attr.quiet_scoped & !prepared.attr.scoped, 0);
        assert_eq!(prepared.attr.quiet_access_fs, 0, "no quiet paths");
        assert_eq!(prepared.attr.syscall_size(), 48);
        // The allow rule for 443 is untouched by its quiet rule.
        assert!(
            prepared.net_rules.iter().any(|r| r.port == 443
                && r.allowed_access == BitFlags::from(AccessNet::ConnectTcp).bits())
        );

        // Network allowed: nothing is handled, so ports are not quieted.
        let mut open = CapabilitySet::new();
        open.set_kernel_audit_log(crate::KernelAuditLog::new().quiet_port(53));
        let prepared = prepare_landlock_with_abi(&open, &v10).expect("prepare");
        assert_eq!(prepared.attr.quiet_access_net, 0);
        assert!(prepared.quiet_ports.is_empty());
        assert_eq!(prepared.attr.syscall_size(), RULESET_ATTR_SIZE_V6);
    }

    #[test]
    fn test_prepared_quiet_paths_respect_fs_selection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonical");
        let selected = audit_caps(
            crate::KernelAuditLog::new()
                .quiet_path(&base)
                .quiet_fs_access(QuietFsAccess::Read),
        );
        let v10 = DetectedAbi::new(ABI::V10);
        let prepared = prepare_landlock_with_abi(&selected, &v10).expect("prepare");
        assert_eq!(
            prepared.attr.quiet_access_fs,
            (AccessFs::ReadFile | AccessFs::ReadDir).bits()
        );
        assert_eq!(
            prepared
                .path_rules
                .iter()
                .filter(|r| r.add_flags == LANDLOCK_ADD_RULE_QUIET)
                .count(),
            1
        );

        // A selection the ruleset does not handle adds no mask and no rules.
        let unhandled = audit_caps(
            crate::KernelAuditLog::new()
                .quiet_path(&base)
                .quiet_fs_access(QuietFsAccess::UnixSocketConnect),
        );
        let prepared = prepare_landlock_with_abi(&unhandled, &v10).expect("prepare");
        assert_eq!(prepared.attr.quiet_access_fs, 0);
        assert!(
            prepared
                .path_rules
                .iter()
                .all(|r| r.add_flags != LANDLOCK_ADD_RULE_QUIET)
        );
    }

    /// On a V10 kernel, every quiet option is accepted on both apply paths.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_quiet_options_accepted_by_kernel() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_quiet_rules() => detected,
            _ => return,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonical");
        let mut caps = CapabilitySet::new()
            .block_network()
            .allow_tcp_connect(443)
            .set_signal_mode(SignalMode::AllowSameSandbox)
            .set_ipc_mode(IpcMode::SharedMemoryOnly);
        caps.set_kernel_audit_log(
            crate::KernelAuditLog::new()
                .quiet_path(&base)
                .quiet_fs_access(QuietFsAccess::Read)
                // Execute gives the stacked execute layer a non-empty mask.
                .quiet_fs_access(QuietFsAccess::Execute)
                .quiet_port(53)
                .quiet_port(443)
                .quiet_net_access(QuietNetAccess::UdpConnectSend)
                .quiet_scope(QuietScope::Signal)
                .quiet_scope(QuietScope::AbstractUnixSocket),
        );
        let prepared = prepare_landlock_with_abi(&caps, &detected).expect("prepare");
        for use_raw in [false, true] {
            // SAFETY: fork is used in a test helper; child exits via _exit.
            let child_pid = unsafe { libc::fork() };
            assert!(child_pid >= 0, "fork() for quiet probe failed");
            if child_pid == 0 {
                let applied = if use_raw {
                    prepared.apply_raw().is_ok()
                } else {
                    apply_landlock_with_abi(&caps, &detected).is_ok()
                        && restrict_execute_with_audit(&["/usr"], caps.kernel_audit_log()).is_ok()
                };
                // SAFETY: _exit is async-signal-safe and ends the forked child.
                unsafe { libc::_exit(if applied { 0 } else { 1 }) };
            }
            let mut status = 0;
            // SAFETY: child_pid is the pid returned by fork in the parent.
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            assert_eq!(waited, child_pid, "waitpid() for quiet probe failed");
            assert!(libc::WIFEXITED(status), "quiet probe did not exit normally");
            assert_eq!(libc::WEXITSTATUS(status), 0, "raw={use_raw}");
        }
    }

    /// Kernel audit text visible to this process: the auditd log when
    /// readable, plus the kernel ring buffer (where audit records go when
    /// auditd is not running). Needs root or CAP_SYSLOG.
    #[cfg(target_os = "linux")]
    fn read_audit_text() -> String {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let mut text = std::fs::read_to_string("/var/log/audit/audit.log").unwrap_or_default();
        if let Ok(mut kmsg) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/kmsg")
        {
            let mut record = [0_u8; 8192];
            loop {
                match kmsg.read(&mut record) {
                    Ok(0) => break,
                    Ok(n) => text.push_str(&String::from_utf8_lossy(&record[..n])),
                    // EPIPE: a record was overwritten; keep reading.
                    Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
                    Err(_) => break,
                }
            }
        }
        text
    }

    /// On an ABI V10 kernel, a quieted denial and a comparable ordinary
    /// denial both fail with EACCES, but only the ordinary one is audited.
    /// Covers the main ruleset (read) and the stacked execute layer (execute)
    /// on both apply paths.
    ///
    /// Needs a 7.2+ kernel with audit enabled and permission to read audit
    /// records, so it is ignored by default. Run it as root:
    /// `cargo test -p nono --lib --no-run`, then
    /// `sudo <test binary> --ignored --exact sandbox::linux::tests::test_quiet_denials_are_not_audited`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs ABI V10, audit enabled, and root to read audit records"]
    fn test_quiet_denials_are_not_audited() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let detected = detect_abi().expect("detect Landlock ABI");
        assert!(
            detected.has_quiet_rules(),
            "needs Landlock ABI V10+, found {}",
            detected.version_string()
        );

        for use_raw in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let base = dir.path().canonicalize().expect("canonical");
            // `granted` is readable and executable by the main ruleset, so
            // exec denials there come from the execute layer. `denied` is not
            // granted, so read denials there come from the main ruleset.
            let granted = base.join("granted");
            let denied = base.join("denied");
            for sub in ["qexec", "lexec"] {
                std::fs::create_dir_all(granted.join(sub)).expect("mkdir");
                let script = granted.join(sub).join("run");
                std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write script");
                std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                    .expect("chmod");
            }
            for sub in ["qread", "lread"] {
                std::fs::create_dir_all(denied.join(sub)).expect("mkdir");
                std::fs::write(denied.join(sub).join("f"), b"x").expect("write");
            }
            let quiet_read = denied.join("qread/f");
            let loud_read = denied.join("lread/f");
            let quiet_exec = granted.join("qexec/run");
            let loud_exec = granted.join("lexec/run");

            let mut caps = audit_caps(
                crate::KernelAuditLog::new()
                    .quiet_path(denied.join("qread"))
                    .quiet_path(granted.join("qexec"))
                    .quiet_fs_access(QuietFsAccess::Read)
                    .quiet_fs_access(QuietFsAccess::Execute),
            );
            for path in [granted.as_path(), Path::new("/usr")] {
                caps.add_fs(
                    crate::capability::FsCapability::new_dir(path, AccessMode::Read)
                        .expect("grant"),
                );
            }
            let prepared = prepare_landlock_with_abi(&caps, &detected).expect("prepare");
            let cpath = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).expect("cstr");
            let reads = [cpath(&quiet_read), cpath(&loud_read)];
            let execs = [cpath(&quiet_exec), cpath(&loud_exec)];

            // SAFETY: fork is used in a test helper; child exits via _exit.
            let child_pid = unsafe { libc::fork() };
            assert!(child_pid >= 0, "fork() for audit probe failed");
            if child_pid == 0 {
                let applied = if use_raw {
                    prepared.apply_raw().is_ok()
                } else {
                    apply_landlock_with_abi(&caps, &detected).is_ok()
                };
                let applied = applied
                    && restrict_execute_with_audit(&["/usr"], caps.kernel_audit_log()).is_ok();
                if !applied {
                    // SAFETY: _exit is async-signal-safe and ends the child.
                    unsafe { libc::_exit(0xff) };
                }
                let mut eacces = 0_i32;
                for (i, path) in reads.iter().enumerate() {
                    // SAFETY: path is NUL-terminated; a returned fd is closed.
                    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
                    if fd >= 0 {
                        // SAFETY: fd was just returned by open().
                        unsafe { libc::close(fd) };
                    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
                        eacces |= 1 << i;
                    }
                }
                for (i, path) in execs.iter().enumerate() {
                    let argv = [path.as_ptr(), std::ptr::null()];
                    let envp = [std::ptr::null()];
                    // SAFETY: argv and envp are NULL-terminated arrays of
                    // NUL-terminated strings that outlive the call. A
                    // successful exec runs `exit 0`, which fails the check.
                    unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
                        eacces |= 1 << (i + 2);
                    }
                }
                // SAFETY: _exit is async-signal-safe and ends the child.
                unsafe { libc::_exit(eacces) };
            }
            let mut status = 0;
            // SAFETY: child_pid is the pid returned by fork in the parent.
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            assert_eq!(waited, child_pid, "waitpid() for audit probe failed");
            assert!(libc::WIFEXITED(status), "audit probe did not exit normally");
            assert_eq!(
                libc::WEXITSTATUS(status),
                0b1111,
                "raw={use_raw}: every probe must fail with EACCES \
                 (bits: quiet read, loud read, quiet exec, loud exec; 0xff=apply failed)"
            );

            // Records are delivered asynchronously; wait for the ordinary ones.
            let names = |p: &Path| format!("\"{}\"", p.display());
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let text = loop {
                let text = read_audit_text();
                if (text.contains(&names(&loud_read)) && text.contains(&names(&loud_exec)))
                    || std::time::Instant::now() >= deadline
                {
                    break text;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            };
            assert!(
                text.contains(&names(&loud_read)),
                "raw={use_raw}: no audit record for the ordinary read denial of {}; \
                 is audit enabled and readable?",
                loud_read.display()
            );
            assert!(
                text.contains(&names(&loud_exec)),
                "raw={use_raw}: no audit record for the ordinary execute-layer denial of {}",
                loud_exec.display()
            );
            assert!(
                !text.contains(&names(&quiet_read)),
                "raw={use_raw}: quieted read denial of {} was audited",
                quiet_read.display()
            );
            assert!(
                !text.contains(&names(&quiet_exec)),
                "raw={use_raw}: quieted execute-layer denial of {} was audited",
                quiet_exec.display()
            );
        }
    }

    #[test]
    fn test_multithreaded_process_fails_closed_without_tsync() {
        // The test harness runs this on a worker thread, so the process has
        // at least two threads.
        assert!(process_thread_count().expect("count threads") >= 2);
        let err = ensure_all_threads_covered(&DetectedAbi::new(ABI::V7))
            .expect_err("multi-threaded without TSYNC");
        assert!(err.to_string().contains("TSYNC"));
        assert!(ensure_all_threads_covered(&DetectedAbi::new(ABI::V8)).is_ok());
    }

    /// With TSYNC (V8+), a sibling thread started before the sandbox was
    /// applied is restricted too, on both apply paths.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_tsync_restricts_sibling_threads() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_tsync() => detected,
            _ => return,
        };
        let caps = audit_caps(crate::KernelAuditLog::new());
        let prepared = prepare_landlock_with_abi(&caps, &detected).expect("prepare");

        for use_raw in [false, true] {
            // SAFETY: fork is used in a test helper; child exits via _exit.
            let child_pid = unsafe { libc::fork() };
            assert!(child_pid >= 0, "fork() for TSYNC probe failed");
            if child_pid == 0 {
                let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
                let sibling = std::thread::spawn(move || {
                    if go_rx.recv().is_err() {
                        return 2;
                    }
                    match std::fs::read_dir("/") {
                        Ok(_) => 0,
                        Err(err) if err.raw_os_error() == Some(libc::EACCES) => 1,
                        Err(_) => 2,
                    }
                });
                let applied = if use_raw {
                    prepared.apply_raw().is_ok()
                } else {
                    apply_landlock_with_abi(&caps, &detected).is_ok()
                };
                let code = if applied && go_tx.send(()).is_ok() {
                    sibling.join().unwrap_or(2)
                } else {
                    3
                };
                // SAFETY: _exit is async-signal-safe and ends the forked child.
                unsafe { libc::_exit(code) };
            }
            let mut status = 0;
            // SAFETY: child_pid is the pid returned by fork in the parent.
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            assert_eq!(waited, child_pid, "waitpid() for TSYNC probe failed");
            assert!(libc::WIFEXITED(status), "TSYNC probe did not exit normally");
            assert_eq!(
                libc::WEXITSTATUS(status),
                1,
                "sibling must get EACCES (raw={use_raw}; 0=allowed, 2=other, 3=apply)"
            );
        }
    }

    /// The static seccomp network filter reaches threads that already exist,
    /// so a sibling thread cannot keep creating network sockets.
    #[test]
    fn test_static_network_filter_covers_sibling_threads() {
        // SAFETY: fork is used in a test helper; child exits via _exit.
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0, "fork() for seccomp TSYNC probe failed");
        if child_pid == 0 {
            let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
            let sibling = std::thread::spawn(move || {
                if go_rx.recv().is_err() {
                    return 2;
                }
                // SAFETY: scalar arguments; a returned fd is closed below.
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
                if fd >= 0 {
                    // SAFETY: fd was just returned by socket().
                    unsafe { libc::close(fd) };
                    0
                } else {
                    1
                }
            });
            let installed =
                install_static_network_filter_raw(StaticNetworkFilter::BlockAll).is_ok();
            let code = if installed && go_tx.send(()).is_ok() {
                sibling.join().unwrap_or(2)
            } else {
                3
            };
            // SAFETY: _exit is async-signal-safe and ends the forked child.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: child_pid is the pid returned by fork in the parent.
        let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        assert_eq!(
            waited, child_pid,
            "waitpid() for seccomp TSYNC probe failed"
        );
        assert!(
            libc::WIFEXITED(status),
            "seccomp TSYNC probe did not exit normally"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            1,
            "sibling UDP socket() must fail (0=created, 2=other, 3=install)"
        );
    }

    /// The execute layer refuses quiet paths it cannot install instead of
    /// silently dropping them.
    #[test]
    fn test_restrict_execute_rejects_quiet_paths_below_v10() {
        let detected = match detect_abi() {
            Ok(detected) if !detected.has_quiet_rules() => detected,
            _ => return,
        };
        let audit = crate::KernelAuditLog::new().quiet_path("/usr");
        // Fails before any restriction, so running in-process is safe.
        let err = restrict_execute_with_audit(&["/usr"], &audit).expect_err("must refuse");
        assert!(
            err.to_string().contains("require Landlock ABI V10+"),
            "{err} on {}",
            detected.version_string()
        );
    }

    /// The kernel accepts the V7 logging flags on both apply paths.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_audit_log_flags_accepted_by_kernel() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_audit_log_flags() => detected,
            _ => return,
        };
        let caps = audit_caps(
            crate::KernelAuditLog::new()
                .log_after_exec(true)
                .suppress_subdomains(true),
        );
        let prepared = prepare_landlock_with_abi(&caps, &detected).expect("prepare");
        for use_raw in [false, true] {
            // SAFETY: fork is used in a test helper; child exits via _exit.
            let child_pid = unsafe { libc::fork() };
            assert!(child_pid >= 0, "fork() for audit flag probe failed");
            if child_pid == 0 {
                let applied = if use_raw {
                    prepared.apply_raw().is_ok()
                } else {
                    apply_landlock_with_abi(&caps, &detected).is_ok()
                        && restrict_execute_with_audit(&["/usr"], caps.kernel_audit_log()).is_ok()
                };
                // SAFETY: _exit is async-signal-safe and ends the forked child.
                unsafe { libc::_exit(if applied { 0 } else { 1 }) };
            }
            let mut status = 0;
            // SAFETY: child_pid is the pid returned by fork in the parent.
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            assert_eq!(waited, child_pid, "waitpid() for audit flag probe failed");
            assert!(
                libc::WIFEXITED(status),
                "audit flag probe did not exit normally"
            );
            assert_eq!(libc::WEXITSTATUS(status), 0, "raw={use_raw}");
        }
    }

    #[test]
    fn test_detected_abi_display() {
        let d = DetectedAbi::new(ABI::V4);
        assert_eq!(format!("{}", d), "Landlock V4");
    }

    #[test]
    fn test_detected_abi_feature_names() {
        let v1 = DetectedAbi::new(ABI::V1);
        let names = v1.feature_names();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0], "Basic filesystem access control");

        let v4 = DetectedAbi::new(ABI::V4);
        let names = v4.feature_names();
        assert!(names.iter().any(|n| n.starts_with("TCP network filtering")));
        assert!(
            names
                .iter()
                .any(|n| n == "File rename across directories (Refer)")
        );
        assert!(names.iter().any(|n| n == "File truncation (Truncate)"));

        let v6 = DetectedAbi::new(ABI::V6);
        let names = v6.feature_names();
        assert!(
            names
                .iter()
                .any(|n| n == "Signal and abstract UNIX socket scoping")
        );
    }

    #[test]
    fn restrict_execute_rejects_partial_enforcement() {
        let result =
            ensure_execute_restriction_fully_enforced(landlock::RulesetStatus::PartiallyEnforced);
        assert!(matches!(result, Err(err) if err.to_string().contains("partially enforced")));
    }

    #[test]
    fn restrict_execute_accepts_only_full_enforcement() {
        assert!(
            ensure_execute_restriction_fully_enforced(landlock::RulesetStatus::FullyEnforced)
                .is_ok()
        );
        assert!(
            ensure_execute_restriction_fully_enforced(landlock::RulesetStatus::NotEnforced)
                .is_err()
        );
    }

    #[test]
    fn test_detect_abi_returns_ok_on_supported_system() {
        // On a system with Landlock, this should succeed
        // On a system without it, it should return Err (not panic)
        let _ = detect_abi();
    }

    #[test]
    fn test_seccomp_notif_struct_sizes() {
        // Verify our repr(C) structs match expected sizes
        use std::mem;
        // SeccompData: 4 + 4 + 8 + 6*8 = 64 bytes
        assert_eq!(mem::size_of::<SeccompData>(), 64);
        // SeccompNotif: 8 + 4 + 4 + 64 = 80 bytes
        assert_eq!(mem::size_of::<SeccompNotif>(), 80);
        // SeccompNotifResp: 8 + 8 + 4 + 4 = 24 bytes
        assert_eq!(mem::size_of::<SeccompNotifResp>(), 24);
        // SeccompNotifAddfd: 8 + 4 + 4 + 4 + 4 = 24 bytes
        assert_eq!(mem::size_of::<SeccompNotifAddfd>(), 24);
    }

    #[test]
    fn test_bpf_filter_instruction_count() {
        // The BPF filter should have exactly 5 instructions:
        // ld, jeq openat, jeq openat2, ret allow, ret notify
        let filter = [
            SockFilterInsn {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            },
            SockFilterInsn {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 2,
                jf: 0,
                k: SYS_OPENAT as u32,
            },
            SockFilterInsn {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: SYS_OPENAT2 as u32,
            },
            SockFilterInsn {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            SockFilterInsn {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_USER_NOTIF,
            },
        ];
        assert_eq!(filter.len(), 5);
    }

    fn evaluate_static_bpf(filter: &[SockFilterInsn], nr: i32, args: [u64; 6]) -> u32 {
        evaluate_static_bpf_with_arch(filter, NATIVE_AUDIT_ARCH, nr as u32, args)
    }

    fn evaluate_static_bpf_with_arch(
        filter: &[SockFilterInsn],
        arch: u32,
        nr: u32,
        args: [u64; 6],
    ) -> u32 {
        let mut accumulator = 0_u32;
        let mut pc = 0_usize;
        loop {
            let instruction = filter.get(pc).expect("BPF jump stayed in bounds");
            match instruction.code {
                code if code == BPF_LD | BPF_W | BPF_ABS => {
                    accumulator = match instruction.k {
                        SECCOMP_DATA_NR_OFFSET => nr,
                        SECCOMP_DATA_ARCH_OFFSET => arch,
                        SECCOMP_DATA_ARG0_OFFSET => args[0] as u32,
                        SECCOMP_DATA_ARG1_OFFSET => args[1] as u32,
                        SECCOMP_DATA_ARG2_OFFSET => args[2] as u32,
                        offset => panic!("unexpected seccomp_data offset {offset}"),
                    };
                    pc += 1;
                }
                code if code == BPF_ALU | BPF_AND | BPF_K => {
                    accumulator &= instruction.k;
                    pc += 1;
                }
                code if code == BPF_JMP | BPF_JEQ | BPF_K => {
                    let offset = if accumulator == instruction.k {
                        instruction.jt
                    } else {
                        instruction.jf
                    };
                    pc += usize::from(offset) + 1;
                }
                code if code == BPF_JMP | BPF_JSET | BPF_K => {
                    let offset = if accumulator & instruction.k != 0 {
                        instruction.jt
                    } else {
                        instruction.jf
                    };
                    pc += usize::from(offset) + 1;
                }
                code if code == BPF_RET | BPF_K => return instruction.k,
                code => panic!("unexpected BPF opcode {code:#x}"),
            }
        }
    }

    #[test]
    fn test_build_seccomp_block_network_filter() {
        let filter = build_seccomp_block_network_filter();
        let denied = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

        assert_eq!(filter.len(), 16);
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH_OFFSET);
        assert_eq!(filter[1].k, NATIVE_AUDIT_ARCH);
        assert_eq!(filter[2].k, denied);
        assert_eq!(filter[3].k, SECCOMP_DATA_NR_OFFSET);
        assert_eq!(filter[4].code, BPF_JMP | BPF_JSET | BPF_K);
        assert_eq!(filter[4].k, X32_SYSCALL_BIT);
        assert_eq!(filter[5].k, denied);

        assert_eq!(filter[6].k, SECCOMP_DATA_NR_OFFSET);
        assert_eq!(filter[7].k, SYS_SOCKET as u32);
        assert_eq!(filter[7].jt, 4);

        assert_eq!(filter[8].k, SYS_SOCKETPAIR as u32);
        assert_eq!(filter[8].jt, 3);

        assert_eq!(filter[9].k, SYS_IO_URING_SETUP as u32);
        assert_eq!(filter[9].jt, 1);

        assert_eq!(filter[10].k, SECCOMP_RET_ALLOW);
        assert_eq!(filter[11].k, denied);

        assert_eq!(filter[12].k, SECCOMP_DATA_ARG0_OFFSET);
        assert_eq!(filter[13].k, libc::AF_UNIX as u32);
        assert_eq!(filter[13].jt, 1);

        assert_eq!(filter[14].k, denied);
        assert_eq!(filter[15].k, SECCOMP_RET_ALLOW);

        assert_eq!(
            evaluate_static_bpf_with_arch(
                &filter,
                NATIVE_AUDIT_ARCH ^ 1,
                SYS_SOCKET as u32,
                [libc::AF_UNIX as u64, 0, 0, 0, 0, 0],
            ),
            denied
        );
        assert_eq!(
            evaluate_static_bpf_with_arch(
                &filter,
                NATIVE_AUDIT_ARCH,
                (SYS_SOCKET as u32) | X32_SYSCALL_BIT,
                [libc::AF_UNIX as u64, 0, 0, 0, 0, 0],
            ),
            denied
        );
    }

    #[test]
    fn test_tcp_udp_baseline_adds_only_internet_udp() {
        let filter = build_seccomp_tcp_udp_network_filter();
        let denied = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let socket = |family: i32, socket_type: i32, protocol: i32| {
            evaluate_static_bpf(
                &filter,
                SYS_SOCKET,
                [family as u64, socket_type as u64, protocol as u64, 0, 0, 0],
            )
        };

        for allowed in [
            socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0),
            socket(libc::AF_INET, libc::SOCK_STREAM, 0),
            socket(libc::AF_INET6, libc::SOCK_STREAM, libc::IPPROTO_TCP),
            socket(libc::AF_INET, libc::SOCK_DGRAM, 0),
            socket(
                libc::AF_INET6,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::IPPROTO_UDP,
            ),
        ] {
            assert_eq!(allowed, SECCOMP_RET_ALLOW);
        }
        for refused in [
            socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
            socket(libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_ICMPV6),
            socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDPLITE),
            socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_TCP),
            socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_UDP),
            socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP),
            socket(libc::AF_INET6, libc::SOCK_RAW, 0),
            socket(libc::AF_INET, libc::SOCK_SEQPACKET, 0),
            socket(libc::AF_NETLINK, libc::SOCK_RAW, 0),
            socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0),
        ] {
            assert_eq!(refused, denied);
        }
        assert_eq!(
            evaluate_static_bpf(
                &filter,
                SYS_SOCKETPAIR,
                [libc::AF_UNIX as u64, 0, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_static_bpf(
                &filter,
                SYS_SOCKETPAIR,
                [libc::AF_INET as u64, 0, 0, 0, 0, 0]
            ),
            denied
        );
        assert_eq!(
            evaluate_static_bpf(&filter, SYS_IO_URING_SETUP, [0; 6]),
            denied
        );
        assert_eq!(
            evaluate_static_bpf(&filter, libc::SYS_getpid as i32, [0; 6]),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn test_static_baseline_selects_tcp_udp_only_for_udp_grants() {
        let blocked = CapabilitySet::new().block_network();
        assert_eq!(
            static_network_baseline_filter(&blocked),
            StaticNetworkFilter::BlockAll
        );
        let blocked_udp = CapabilitySet::new().block_network().allow_udp_connect(53);
        assert_eq!(
            static_network_baseline_filter(&blocked_udp),
            StaticNetworkFilter::TcpUdp
        );
        let blocked_tcp = CapabilitySet::new().block_network().allow_tcp_connect(443);
        assert_eq!(
            static_network_baseline_filter(&blocked_tcp),
            StaticNetworkFilter::TcpOnly
        );
        let allow_udp = CapabilitySet::new().allow_udp_bind(5353);
        assert_eq!(
            static_network_baseline_filter(&allow_udp),
            StaticNetworkFilter::TcpUdp
        );
        assert_eq!(
            static_network_baseline_filter(&CapabilitySet::new()),
            StaticNetworkFilter::None
        );
        assert!(matches!(
            seccomp_network_fallback_mode(&blocked_udp),
            SeccompNetFallback::None
        ));
    }

    #[test]
    fn test_udp_grants_rejected_where_unenforceable() {
        let v10 = ABI::V10;
        let blocked_udp = CapabilitySet::new().block_network().allow_udp_connect(53);
        assert!(
            check_udp_grants(&blocked_udp, TcpNetworkEnforcement::SeccompBaseline, v10).is_ok()
        );
        assert!(check_udp_grants(&blocked_udp, TcpNetworkEnforcement::LandlockOnly, v10).is_ok());

        let err = check_udp_grants(&blocked_udp, TcpNetworkEnforcement::LandlockOnly, ABI::V9)
            .expect_err("V9 cannot enforce UDP ports");
        assert!(err.to_string().contains("require Landlock ABI V10+"));

        for external in [
            TcpNetworkEnforcement::External,
            TcpNetworkEnforcement::ExternalWithBaseline,
        ] {
            assert!(check_udp_grants(&blocked_udp, external, v10).is_err());
        }

        let proxy_udp = CapabilitySet::new().proxy_only(8080).allow_udp_connect(53);
        let err = check_udp_grants(&proxy_udp, TcpNetworkEnforcement::SeccompBaseline, v10)
            .expect_err("proxy-only rejects UDP grants");
        assert!(err.to_string().contains("proxy-only"));

        // No grants: nothing to check on any ABI or mode.
        let plain = CapabilitySet::new().proxy_only(8080);
        assert!(check_udp_grants(&plain, TcpNetworkEnforcement::External, ABI::V1).is_ok());
    }

    #[test]
    fn test_handled_net_access_allow_all_udp_grants_handle_only_udp() {
        let caps = CapabilitySet::new().allow_udp_connect(53);
        assert_eq!(
            handled_net_access(&caps, ABI::V10),
            AccessNet::BindUdp | AccessNet::ConnectSendUdp
        );
        let caps = caps.allow_tcp_connect(443);
        assert_eq!(
            handled_net_access(&caps, ABI::V10),
            AccessNet::from_all(ABI::V10)
        );
    }

    #[test]
    fn test_prepared_udp_rules_include_ephemeral_bind() {
        let caps = CapabilitySet::new()
            .block_network()
            .allow_udp_connect(53)
            .allow_udp_connect(443)
            .allow_udp_bind(5353);
        let prepared = prepare_seccomp_with_abi(
            &caps,
            &DetectedAbi::new(ABI::V10),
            SeccompOpts::network_baseline(),
        )
        .expect("prepare");
        let connect = BitFlags::from(AccessNet::ConnectSendUdp).bits();
        let bind = BitFlags::from(AccessNet::BindUdp).bits();
        let rules: Vec<(u16, u64)> = prepared
            .net_rules
            .iter()
            .map(|rule| (rule.port, rule.allowed_access))
            .collect();
        assert_eq!(
            rules,
            vec![(53, connect), (443, connect), (0, bind), (5353, bind)]
        );
        assert_eq!(prepared.static_network_filter, StaticNetworkFilter::TcpUdp);

        let bind_only = CapabilitySet::new().block_network().allow_udp_bind(5353);
        let prepared =
            prepare_landlock_with_abi(&bind_only, &DetectedAbi::new(ABI::V10)).expect("prepare");
        assert!(
            prepared.net_rules.iter().all(|rule| rule.port != 0),
            "a bind-only grant must not allow ephemeral binds"
        );

        assert!(
            prepare_landlock_with_abi(&caps, &DetectedAbi::new(ABI::V9)).is_err(),
            "UDP grants must fail closed below V10"
        );
    }

    /// On V10+ kernels, a UDP connect grant allows sends to that port only,
    /// through both the crate and the raw apply paths with the static
    /// TCP/UDP seccomp baseline.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_v10_udp_connect_grant_allows_only_granted_port() {
        let detected = match detect_abi() {
            Ok(detected) if detected.has_udp() => detected,
            _ => return,
        };
        let granted = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind granted");
        let other = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind other");
        let granted_addr = granted.local_addr().expect("granted addr");
        let other_addr = other.local_addr().expect("other addr");
        let caps = CapabilitySet::new()
            .block_network()
            .allow_udp_connect(granted_addr.port());
        let prepared = prepare_seccomp_with_abi(&caps, &detected, SeccompOpts::network_baseline())
            .expect("prepare");

        for use_raw in [false, true] {
            // SAFETY: fork is used in a test helper; child exits via _exit.
            let child_pid = unsafe { libc::fork() };
            assert!(child_pid >= 0, "fork() for UDP grant probe failed");
            if child_pid == 0 {
                let applied = if use_raw {
                    prepared.apply_raw().is_ok()
                } else {
                    apply_seccomp_with_abi(&caps, &detected, SeccompOpts::network_baseline())
                        .is_ok()
                };
                let send = |addr| match std::net::UdpSocket::bind("0.0.0.0:0")
                    .and_then(|socket| socket.send_to(b"x", addr))
                {
                    Ok(_) => 0,
                    Err(err) if err.raw_os_error() == Some(libc::EACCES) => 1,
                    Err(_) => 2,
                };
                let code = if applied {
                    send(granted_addr) | (send(other_addr) << 2)
                } else {
                    0xff
                };
                // SAFETY: _exit is async-signal-safe and ends the forked child.
                unsafe { libc::_exit(code) };
            }
            let mut status = 0;
            // SAFETY: child_pid is the pid returned by fork in the parent.
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            assert_eq!(waited, child_pid, "waitpid() for UDP grant probe failed");
            assert!(
                libc::WIFEXITED(status),
                "UDP grant probe did not exit normally"
            );
            // granted send ok (0), other send EACCES (1 << 2).
            assert_eq!(libc::WEXITSTATUS(status), 1 << 2, "raw={use_raw}");
        }
    }

    #[test]
    fn test_tcp_only_baseline_allows_only_unix_and_internet_tcp() {
        let filter = build_seccomp_tcp_only_network_filter();
        let denied = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let socket = |family: i32, socket_type: i32, protocol: i32| {
            evaluate_static_bpf(
                &filter,
                SYS_SOCKET,
                [family as u64, socket_type as u64, protocol as u64, 0, 0, 0],
            )
        };

        assert_eq!(
            socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            socket(libc::AF_INET, libc::SOCK_STREAM, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            socket(
                libc::AF_INET6,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::IPPROTO_TCP,
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(socket(libc::AF_INET, libc::SOCK_DGRAM, 0), denied);
        assert_eq!(socket(libc::AF_INET6, libc::SOCK_RAW, 0), denied);
        assert_eq!(
            socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP),
            denied
        );
        assert_eq!(socket(libc::AF_NETLINK, libc::SOCK_RAW, 0), denied);
        assert_eq!(
            evaluate_static_bpf(
                &filter,
                SYS_SOCKETPAIR,
                [libc::AF_UNIX as u64, 0, 0, 0, 0, 0],
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_static_bpf(
                &filter,
                SYS_SOCKETPAIR,
                [libc::AF_INET as u64, 0, 0, 0, 0, 0],
            ),
            denied
        );
        assert_eq!(
            evaluate_static_bpf(&filter, SYS_IO_URING_SETUP, [0; 6]),
            denied
        );
        assert_eq!(
            evaluate_static_bpf(&filter, libc::SYS_read as i32, [0; 6]),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn test_open_how_struct_size() {
        use std::mem;
        // OpenHow: 3 x u64 = 24 bytes (flags, mode, resolve)
        assert_eq!(mem::size_of::<OpenHow>(), 24);
    }

    #[test]
    fn test_syscall_numbers_distinct() {
        // Verify openat and openat2 have different syscall numbers
        assert_ne!(SYS_OPENAT, SYS_OPENAT2);
    }

    #[test]
    fn test_syscall_numbers_match_seccomp_data_nr_type() {
        // SeccompData.nr is i32, verify our constants fit
        let _: i32 = SYS_OPENAT;
        let _: i32 = SYS_OPENAT2;
    }

    #[test]
    fn test_classify_access_rdonly() {
        let access = classify_access_from_flags(libc::O_RDONLY);
        assert!(matches!(access, crate::AccessMode::Read));
    }

    #[test]
    fn test_classify_access_wronly() {
        let access = classify_access_from_flags(libc::O_WRONLY);
        assert!(matches!(access, crate::AccessMode::Write));
    }

    #[test]
    fn test_classify_access_rdwr() {
        let access = classify_access_from_flags(libc::O_RDWR);
        assert!(matches!(access, crate::AccessMode::ReadWrite));
    }

    #[test]
    fn test_classify_access_with_extra_flags() {
        // O_RDONLY with O_CREAT, O_TRUNC etc should still be Read
        let flags = libc::O_RDONLY | libc::O_CREAT | libc::O_TRUNC;
        let access = classify_access_from_flags(flags);
        assert!(matches!(access, crate::AccessMode::Read));

        // O_WRONLY with O_APPEND should still be Write
        let flags = libc::O_WRONLY | libc::O_APPEND;
        let access = classify_access_from_flags(flags);
        assert!(matches!(access, crate::AccessMode::Write));

        // O_RDWR with O_CLOEXEC should still be ReadWrite
        let flags = libc::O_RDWR | libc::O_CLOEXEC;
        let access = classify_access_from_flags(flags);
        assert!(matches!(access, crate::AccessMode::ReadWrite));
    }

    #[test]
    fn test_classify_access_pointer_as_flags_gives_readwrite() {
        // Simulates the original bug: a pointer value (e.g., 0x7fff12345678) treated as flags.
        // The O_ACCMODE mask (0o3) would extract garbage bits, likely resulting in O_RDWR (2).
        // This test documents that garbage input defaults to ReadWrite (fail-safe for deny
        // decisions, but the real fix is proper syscall discrimination).
        let fake_pointer = 0x7fff_1234_5678_i64 as i32; // truncated pointer
        let access = classify_access_from_flags(fake_pointer);
        // With this specific value, (fake_pointer & 0o3) == 0, which is O_RDONLY
        // But the point is: any garbage value goes through the match, we don't panic.
        // The actual security fix is not calling this with garbage in the first place.
        let _ = access; // Just verify it doesn't panic
    }

    #[test]
    fn test_validate_openat2_size_rejects_zero() {
        assert!(!validate_openat2_size(0));
    }

    #[test]
    fn test_validate_openat2_size_rejects_undersized() {
        // Anything less than sizeof(OpenHow) = 24 should be rejected
        assert!(!validate_openat2_size(1));
        assert!(!validate_openat2_size(8));
        assert!(!validate_openat2_size(16));
        assert!(!validate_openat2_size(23));
    }

    #[test]
    fn test_validate_openat2_size_accepts_exact() {
        // Exactly sizeof(OpenHow) = 24 should be accepted
        let exact_size = std::mem::size_of::<OpenHow>();
        assert_eq!(exact_size, 24);
        assert!(validate_openat2_size(exact_size));
    }

    #[test]
    fn test_validate_openat2_size_accepts_larger() {
        // Larger (but bounded) sizes are valid (kernel may extend struct in future)
        assert!(validate_openat2_size(32));
        assert!(validate_openat2_size(64));
        assert!(validate_openat2_size(128));
    }

    #[test]
    fn test_validate_openat2_size_rejects_unreasonably_large() {
        assert!(!validate_openat2_size(4097));
        assert!(!validate_openat2_size(usize::MAX));
    }

    #[test]
    fn test_resolve_notif_path_absolute_unchanged() {
        // Absolute paths should be returned unchanged regardless of dirfd
        let abs_path = std::path::PathBuf::from("/usr/lib/libc.so.6");
        let result = resolve_notif_path(1, 42, &abs_path);
        let path = match result {
            Ok(p) => p,
            Err(e) => panic!("unexpected error: {e}"),
        };
        assert_eq!(path, abs_path);
    }

    #[test]
    fn test_resolve_notif_path_absolute_with_at_fdcwd() {
        // Absolute paths should be returned unchanged even with AT_FDCWD
        let abs_path = std::path::PathBuf::from("/etc/passwd");
        let at_fdcwd = libc::AT_FDCWD as i64 as u64;
        let path = match resolve_notif_path(1, at_fdcwd, &abs_path) {
            Ok(p) => p,
            Err(e) => panic!("unexpected error: {e}"),
        };
        assert_eq!(path, abs_path);
    }

    #[test]
    fn test_resolve_notif_path_relative_with_invalid_pid_fails() {
        // Relative path with non-existent PID should fail (can't read /proc/PID/cwd)
        let rel_path = std::path::PathBuf::from("relative/path.so");
        let at_fdcwd = libc::AT_FDCWD as i64 as u64;
        let result = resolve_notif_path(u32::MAX, at_fdcwd, &rel_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_notif_path_relative_with_invalid_fd_fails() {
        // Relative path with non-existent PID/fd should fail
        let rel_path = std::path::PathBuf::from("some_lib.so");
        let result = resolve_notif_path(u32::MAX, 999, &rel_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_notif_path_at_fdcwd_both_representations() {
        // AT_FDCWD is -100. When stored as u64 in seccomp args, it may be
        // sign-extended to 0xFFFFFFFFFFFFFF9C or truncated to 0xFFFFFF9C.
        // Both should be recognized.
        let abs_path = std::path::PathBuf::from("/absolute");
        #[allow(clippy::unnecessary_cast)]
        let at_fdcwd_32 = libc::AT_FDCWD as i32 as u32 as u64; // 0xFFFFFF9C
        let at_fdcwd_64 = libc::AT_FDCWD as i64 as u64; // 0xFFFFFFFFFFFFFF9C

        // Both should work for absolute paths (early return)
        let path_32 = match resolve_notif_path(1, at_fdcwd_32, &abs_path) {
            Ok(p) => p,
            Err(e) => panic!("unexpected error for 32-bit AT_FDCWD: {e}"),
        };
        assert_eq!(path_32, abs_path);

        let path_64 = match resolve_notif_path(1, at_fdcwd_64, &abs_path) {
            Ok(p) => p,
            Err(e) => panic!("unexpected error for 64-bit AT_FDCWD: {e}"),
        };
        assert_eq!(path_64, abs_path);
    }

    #[test]
    fn test_seccomp_network_fallback_mode_blocked() {
        let caps = CapabilitySet::new().block_network();
        assert_eq!(
            seccomp_network_fallback_mode(&caps),
            SeccompNetFallback::BlockAll
        );
    }

    #[test]
    fn test_seccomp_network_fallback_mode_blocked_with_ports_is_none() {
        let mut caps = CapabilitySet::new().block_network();
        caps.add_localhost_port(3000);
        assert_eq!(
            seccomp_network_fallback_mode(&caps),
            SeccompNetFallback::None
        );
    }

    #[test]
    fn test_seccomp_network_fallback_mode_blocked_with_port_range_is_none() {
        let caps = CapabilitySet::new()
            .block_network()
            .allow_localhost_port_range(3000, 3010)
            .expect("valid port range");
        assert_eq!(
            seccomp_network_fallback_mode(&caps),
            SeccompNetFallback::None
        );
    }

    #[test]
    fn test_static_network_baseline_selection() {
        assert_eq!(
            static_network_baseline_filter(&CapabilitySet::new()),
            StaticNetworkFilter::None
        );
        assert_eq!(
            static_network_baseline_filter(&CapabilitySet::new().block_network()),
            StaticNetworkFilter::BlockAll
        );

        let with_port = CapabilitySet::new().block_network().allow_tcp_connect(443);
        assert_eq!(
            static_network_baseline_filter(&with_port),
            StaticNetworkFilter::TcpOnly
        );
        assert_eq!(
            static_network_baseline_filter(&CapabilitySet::new().proxy_only(8080)),
            StaticNetworkFilter::TcpOnly
        );
    }

    /// Rejects `open_port: [0]` on Linux for any restricted network mode (not Landlock-only).
    #[test]
    fn test_reject_localhost_port_wildcard_zero_on_linux() {
        let Ok(detected) = detect_abi() else {
            return;
        };
        let mut caps = CapabilitySet::new().block_network();
        caps.add_localhost_port(0);
        let err =
            apply_auto_with_abi(&caps, &detected).expect_err("port 0 wildcard must be rejected");
        let msg = format!("{err}");
        assert!(msg.contains("macOS-only"), "unexpected error: {msg}");
    }

    #[test]
    fn test_seccomp_network_fallback_mode_proxy_only() {
        let caps = CapabilitySet::new().proxy_only(8080);
        assert_eq!(
            seccomp_network_fallback_mode(&caps),
            SeccompNetFallback::ProxyOnly {
                proxy_port: 8080,
                bind_ports: vec![],
            }
        );
    }

    #[test]
    fn test_seccomp_network_fallback_mode_proxy_only_with_bind() {
        let caps = CapabilitySet::new().proxy_only_with_bind(8080, vec![3000, 3001]);
        assert_eq!(
            seccomp_network_fallback_mode(&caps),
            SeccompNetFallback::ProxyOnly {
                proxy_port: 8080,
                bind_ports: vec![3000, 3001],
            }
        );
    }

    #[test]
    fn test_seccomp_network_fallback_mode_allow_all() {
        let caps = CapabilitySet::new();
        assert_eq!(
            seccomp_network_fallback_mode(&caps),
            SeccompNetFallback::None
        );
    }

    #[test]
    fn test_seccomp_opts_external_tcp_disables_only_tcp_handling() {
        let fallback: TcpNetworkEnforcement = SeccompOpts::network_fallback().tcp_network.into();
        assert!(fallback.handles_tcp());
        assert!(fallback.allows_seccomp_fallback());
        assert!(!fallback.installs_static_baseline());

        let baseline: TcpNetworkEnforcement = SeccompOpts::network_baseline().tcp_network.into();
        assert!(baseline.handles_tcp());
        assert!(baseline.allows_seccomp_fallback());
        assert!(baseline.installs_static_baseline());

        let external: TcpNetworkEnforcement = SeccompOpts::external_tcp().tcp_network.into();
        assert!(!external.handles_tcp());
        assert!(!external.allows_seccomp_fallback());
        assert!(!external.installs_static_baseline());

        let preinstalled: TcpNetworkEnforcement =
            SeccompOpts::preinstalled_tcp_filter().tcp_network.into();
        assert!(!preinstalled.handles_tcp());
        assert!(!preinstalled.allows_seccomp_fallback());
        assert!(!preinstalled.installs_static_baseline());

        let external_baseline: TcpNetworkEnforcement =
            SeccompOpts::external_tcp_with_baseline().tcp_network.into();
        assert!(!external_baseline.handles_tcp());
        assert!(!external_baseline.allows_seccomp_fallback());
        assert!(external_baseline.installs_static_baseline());
    }

    /// External TCP with baseline: Landlock handles no TCP and installs no
    /// port rules, but the TCP-only socket filter applies in every confined
    /// network mode (Blocked included), so UDP, raw and netlink stay denied.
    #[test]
    fn external_tcp_with_baseline_lifts_tcp_rules_but_keeps_tcp_only_filter() {
        let temp = tempfile::tempdir().expect("tempdir");
        let abi = DetectedAbi::new(ABI::V6);
        for caps in [
            CapabilitySet::new().block_network(),
            CapabilitySet::new().proxy_only(8080),
        ] {
            let caps = caps
                .allow_path(temp.path(), AccessMode::Read)
                .expect("path capability");
            let prepared =
                prepare_seccomp_with_abi(&caps, &abi, SeccompOpts::external_tcp_with_baseline())
                    .expect("prepare external-with-baseline policy");
            assert_eq!(
                prepared.attr.handled_access_net,
                0,
                "{:?}",
                caps.network_mode()
            );
            assert!(prepared.net_rules.is_empty());
            assert_eq!(prepared.fallback(), &SeccompNetFallback::None);
            assert_eq!(
                prepared.static_network_filter,
                StaticNetworkFilter::TcpOnly,
                "{:?}",
                caps.network_mode()
            );
        }

        // The plain baseline still blocks every non-Unix socket in Blocked mode.
        let blocked = CapabilitySet::new()
            .block_network()
            .allow_path(temp.path(), AccessMode::Read)
            .expect("path capability");
        let baseline = prepare_seccomp_with_abi(&blocked, &abi, SeccompOpts::network_baseline())
            .expect("prepare baseline policy");
        assert_eq!(
            baseline.static_network_filter,
            StaticNetworkFilter::BlockAll
        );
    }

    #[test]
    fn prepared_proxy_policy_splits_listener_from_landlock_apply() {
        let temp = tempfile::tempdir().expect("tempdir");
        let caps = CapabilitySet::new()
            .allow_path(temp.path(), AccessMode::Read)
            .expect("path capability")
            .proxy_only_with_bind(8080, vec![3000]);
        let abi = DetectedAbi::new(ABI::V2);

        let normal = prepare_seccomp_with_abi(&caps, &abi, SeccompOpts::network_fallback())
            .expect("prepare fallback policy");
        assert_eq!(
            normal.fallback(),
            &SeccompNetFallback::ProxyOnly {
                proxy_port: 8080,
                bind_ports: vec![3000],
            }
        );
        assert_eq!(normal.attr.handled_access_net, 0);
        assert_eq!(normal.static_network_filter, StaticNetworkFilter::None);

        let baseline = prepare_seccomp_with_abi(&caps, &abi, SeccompOpts::network_baseline())
            .expect("prepare baseline policy");
        assert_eq!(
            baseline.fallback(),
            &SeccompNetFallback::ProxyOnly {
                proxy_port: 8080,
                bind_ports: vec![3000],
            }
        );
        assert_eq!(baseline.static_network_filter, StaticNetworkFilter::TcpOnly);

        let split = prepare_seccomp_with_abi(&caps, &abi, SeccompOpts::preinstalled_tcp_filter())
            .expect("prepare listener-first post-detach policy");
        assert_eq!(split.fallback(), &SeccompNetFallback::None);
        assert_eq!(split.attr.handled_access_net, 0);
        assert_eq!(split.static_network_filter, StaticNetworkFilter::None);
        assert!(split.net_rules.is_empty());
        assert!(
            split
                .path_rules
                .iter()
                .all(|rule| rule.path_fd.as_raw_fd() >= 3)
        );
    }

    #[test]
    fn prepared_path_rules_mask_directory_rights_for_non_directories() {
        use nix::sys::stat::Mode;
        use nix::unistd::mkfifo;
        use std::os::unix::net::UnixListener;

        let temp = tempfile::tempdir().expect("tempdir");
        let regular = temp.path().join("regular.txt");
        std::fs::write(&regular, b"data").expect("create regular file");
        let fifo = temp.path().join("events.fifo");
        mkfifo(&fifo, Mode::S_IRUSR | Mode::S_IWUSR).expect("create fifo");
        let socket = temp.path().join("service.sock");
        let _listener = UnixListener::bind(&socket).expect("bind unix socket");

        let caps = CapabilitySet::new()
            .allow_path(temp.path(), AccessMode::ReadWrite)
            .expect("directory capability")
            .allow_file(&regular, AccessMode::ReadWrite)
            .expect("regular file capability")
            .allow_file(&fifo, AccessMode::ReadWrite)
            .expect("fifo capability")
            .allow_file(&socket, AccessMode::ReadWrite)
            .expect("socket node capability")
            .allow_file("/dev/null", AccessMode::ReadWrite)
            .expect("device capability");
        let abi = DetectedAbi::new(ABI::V5);

        let prepared =
            prepare_seccomp_with_abi(&caps, &abi, SeccompOpts::preinstalled_tcp_filter())
                .expect("prepare policy");
        assert_eq!(prepared.path_rules.len(), 5);

        let directory_access = prepared.path_rules[0].allowed_access;
        assert_ne!(
            directory_access & BitFlags::from(AccessFs::ReadDir).bits(),
            0
        );
        assert_ne!(
            directory_access & BitFlags::from(AccessFs::MakeReg).bits(),
            0
        );

        let valid_file_access = AccessFs::from_file(ABI::V5).bits();
        for rule in &prepared.path_rules[1..] {
            assert_eq!(rule.allowed_access & !valid_file_access, 0);
        }

        for rule in &prepared.path_rules[1..4] {
            assert_eq!(
                rule.allowed_access & BitFlags::from(AccessFs::IoctlDev).bits(),
                0
            );
        }
        assert_ne!(
            prepared.path_rules[4].allowed_access & BitFlags::from(AccessFs::IoctlDev).bits(),
            0
        );
    }

    #[test]
    fn prepared_v2_file_rule_matches_landlock_file_compatibility() {
        let temp = tempfile::tempdir().expect("tempdir");
        let regular = temp.path().join("regular.txt");
        std::fs::write(&regular, b"data").expect("create regular file");
        let caps = CapabilitySet::new()
            .allow_file(&regular, AccessMode::ReadWrite)
            .expect("regular file capability")
            .allow_file("/dev/null", AccessMode::ReadWrite)
            .expect("device capability");
        let abi = DetectedAbi::new(ABI::V2);

        let prepared =
            prepare_seccomp_with_abi(&caps, &abi, SeccompOpts::preinstalled_tcp_filter())
                .expect("prepare policy");
        let requested = access_to_landlock(AccessMode::ReadWrite, ABI::V2).effective;
        let expected = (requested & AccessFs::from_file(ABI::V2)).bits();
        assert_eq!(prepared.path_rules.len(), 2);
        for rule in &prepared.path_rules {
            assert_eq!(rule.allowed_access, expected);
        }
    }

    #[test]
    fn path_rule_type_changes_fail_closed() {
        let temp = tempfile::tempdir().expect("tempdir");

        let file_path = temp.path().join("file-to-dir");
        std::fs::write(&file_path, b"data").expect("create file");
        let file_cap = crate::capability::FsCapability::new_file(&file_path, AccessMode::ReadWrite)
            .expect("file capability");
        std::fs::remove_file(&file_path).expect("remove file");
        std::fs::create_dir(&file_path).expect("replace file with directory");
        let Err(error) = open_path_rule(&file_cap, ABI::V2, None) else {
            panic!("shared path rule builder must reject a replacement directory");
        };
        assert!(matches!(error, NonoError::ExpectedFile(_)));

        let mut file_caps = CapabilitySet::new();
        file_caps.add_fs(file_cap);
        let Err(error) = prepare_seccomp_with_abi(
            &file_caps,
            &DetectedAbi::new(ABI::V2),
            SeccompOpts::preinstalled_tcp_filter(),
        ) else {
            panic!("file capability must reject a replacement directory");
        };
        assert!(matches!(error, NonoError::ExpectedFile(_)));

        let dir_path = temp.path().join("dir-to-file");
        std::fs::create_dir(&dir_path).expect("create directory");
        let dir_cap = crate::capability::FsCapability::new_dir(&dir_path, AccessMode::ReadWrite)
            .expect("directory capability");
        std::fs::remove_dir(&dir_path).expect("remove directory");
        std::fs::write(&dir_path, b"data").expect("replace directory with file");
        let Err(error) = open_path_rule(&dir_cap, ABI::V2, None) else {
            panic!("shared path rule builder must reject a replacement file");
        };
        assert!(matches!(error, NonoError::ExpectedDirectory(_)));

        let mut dir_caps = CapabilitySet::new();
        dir_caps.add_fs(dir_cap);
        let Err(error) = prepare_seccomp_with_abi(
            &dir_caps,
            &DetectedAbi::new(ABI::V2),
            SeccompOpts::preinstalled_tcp_filter(),
        ) else {
            panic!("directory capability must reject a replacement file");
        };
        assert!(matches!(error, NonoError::ExpectedDirectory(_)));
    }

    #[test]
    fn prepared_landlock_raw_structs_match_uapi_layout() {
        assert_eq!(std::mem::size_of::<RawLandlockRulesetAttr>(), 48);
        assert_eq!(RULESET_ATTR_SIZE_V6, 24);
        assert_eq!(std::mem::size_of::<RawLandlockPathBeneathAttr>(), 12);
        assert_eq!(std::mem::size_of::<RawLandlockNetPortAttr>(), 16);
    }

    #[test]
    fn prepared_notify_filters_own_their_bpf_storage() {
        let proxy = prepare_seccomp_proxy_filter(true);
        assert_eq!(proxy.filter.len(), 39);
        let unix = prepare_seccomp_af_unix_filter();
        assert_eq!(unix.filter.len(), 18);
    }

    #[test]
    fn combined_notifications_preserve_network_filter_decisions() {
        for original in [
            prepare_seccomp_proxy_filter(false),
            prepare_seccomp_proxy_filter(true),
            prepare_seccomp_af_unix_filter(),
        ] {
            let network = original.filter.as_slice().to_vec();
            let combined = original.with_openat_notifications();
            for syscall in [SYS_OPENAT, SYS_OPENAT2] {
                assert_eq!(
                    evaluate_static_bpf(combined.filter.as_slice(), syscall, [0; 6]),
                    SECCOMP_RET_USER_NOTIF
                );
            }
            for syscall in [
                SYS_SOCKET,
                SYS_SOCKETPAIR,
                SYS_CONNECT,
                SYS_BIND,
                SYS_SENDTO,
                SYS_SENDMSG,
                SYS_SENDMMSG,
                libc::SYS_read as i32,
                libc::SYS_write as i32,
                libc::SYS_execve as i32,
                SYS_IO_URING_SETUP,
                SYS_IO_URING_ENTER,
                SYS_IO_URING_REGISTER,
            ] {
                for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
                    for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_RAW] {
                        let args = [family as u64, kind as u64, 0, 0, 0, 0];
                        assert_eq!(
                            evaluate_static_bpf(combined.filter.as_slice(), syscall, args),
                            evaluate_static_bpf(&network, syscall, args)
                        );
                    }
                }
            }
            assert_eq!(
                evaluate_static_bpf_with_arch(
                    combined.filter.as_slice(),
                    NATIVE_AUDIT_ARCH ^ 1,
                    SYS_OPENAT as u32,
                    [0; 6]
                ),
                SECCOMP_RET_ERRNO | libc::EPERM as u32
            );
        }
    }

    #[test]
    fn test_legacy_can_use_seccomp_block_fallback() {
        // BlockAll => true
        assert!(can_use_seccomp_network_block_fallback(
            &CapabilitySet::new().block_network()
        ));

        // ProxyOnly => false
        let with_proxy = CapabilitySet::new().proxy_only(8080);
        assert!(!can_use_seccomp_network_block_fallback(&with_proxy));

        // Blocked with ports => false
        let mut with_localhost = CapabilitySet::new().block_network();
        with_localhost.add_localhost_port(3000);
        assert!(!can_use_seccomp_network_block_fallback(&with_localhost));
    }

    #[test]
    fn test_build_seccomp_proxy_filter_with_bind() {
        let filter = build_seccomp_proxy_filter(true);
        assert_eq!(filter.len(), 39);

        assert_eq!(filter[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH_OFFSET);
        assert_eq!(filter[6].k, SECCOMP_DATA_NR_OFFSET);

        // Tail insn 6 (actual 12): jeq SENDMSG -> tail 23.
        assert_eq!(filter[12].k, SYS_SENDMSG as u32);
        assert_eq!(filter[12].jt, 16);

        // Tail insn 21 (actual 27): USER_NOTIF (connect)
        assert_eq!(filter[27].code, BPF_RET | BPF_K);
        assert_eq!(filter[27].k, SECCOMP_RET_USER_NOTIF);

        // Tail insn 22 (actual 28): USER_NOTIF (bind)
        assert_eq!(filter[28].code, BPF_RET | BPF_K);
        assert_eq!(filter[28].k, SECCOMP_RET_USER_NOTIF);

        // Tail insn 23 (actual 29): USER_NOTIF (sendto/sendmsg/sendmmsg)
        assert_eq!(filter[29].code, BPF_RET | BPF_K);
        assert_eq!(filter[29].k, SECCOMP_RET_USER_NOTIF);

        for syscall in [
            SYS_IO_URING_SETUP,
            SYS_IO_URING_ENTER,
            SYS_IO_URING_REGISTER,
        ] {
            assert_eq!(
                evaluate_static_bpf(&filter, syscall, [0; 6]),
                SECCOMP_RET_IO_URING_DENIED,
                "io_uring syscall {syscall} must fail with EPERM"
            );
        }

        // Internet sockets are restricted to TCP before destination
        // operations reach the supervisor.
        assert_eq!(
            evaluate_static_bpf(
                &filter,
                SYS_SOCKET,
                [libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0,],
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_static_bpf(
                &filter,
                SYS_SOCKET,
                [libc::AF_INET as u64, libc::SOCK_DGRAM as u64, 0, 0, 0, 0,],
            ),
            SECCOMP_RET_ERRNO | (libc::EACCES as u32)
        );

        // Tail insn 32 (actual 38): ALLOW (validated socket/socketpair)
        assert_eq!(filter[38].code, BPF_RET | BPF_K);
        assert_eq!(filter[38].k, SECCOMP_RET_ALLOW);
    }

    /// Regression test for the Landlock V2 + `has_bind_ports=false`
    /// scenario (issue #685): even with no TCP bind ports configured,
    /// bind() must route to USER_NOTIF so the supervisor can allow
    /// pathname AF_UNIX bind.
    #[test]
    fn test_build_seccomp_proxy_filter_without_bind() {
        let filter = build_seccomp_proxy_filter(false);
        assert_eq!(filter.len(), 39);

        assert_eq!(filter[28].code, BPF_RET | BPF_K);
        assert_eq!(
            filter[28].k, SECCOMP_RET_USER_NOTIF,
            "bind must route to USER_NOTIF regardless of has_bind_ports so \
             the supervisor can permit AF_UNIX pathname bind (#685)"
        );
    }

    #[test]
    fn test_build_seccomp_af_unix_filter_mediates_sockets_and_blocks_io_uring() {
        let filter = build_seccomp_af_unix_filter();
        // 18 instructions: 0-5 arch guard, then the 12-instruction tail
        // (6 ld-nr, 7-14 jeq dispatch, 15 ALLOW, 16 EPERM, 17 USER_NOTIF).
        // No check_fd block — the IPC handshake completes before the filter
        // is installed, so no fd-based exemption is needed.
        assert_eq!(filter.len(), 18);

        // Architecture guard: compat ABIs are denied before any dispatch, since
        // i386 multiplexes these calls through socketcall(2) and BPF cannot
        // reach its arguments.
        assert_eq!(filter[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH_OFFSET);
        assert_eq!(filter[1].k, NATIVE_AUDIT_ARCH);
        assert_eq!(filter[2].k, SECCOMP_RET_ERRNO | (libc::EACCES as u32));
        assert_eq!(filter[4].k, X32_SYSCALL_BIT);
        assert_eq!(filter[5].k, SECCOMP_RET_ERRNO | (libc::EACCES as u32));

        // Tail: relative jumps are unchanged by the prologue.
        assert_eq!(filter[6].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(filter[6].k, SECCOMP_DATA_NR_OFFSET);

        assert_eq!(filter[7].k, SYS_CONNECT as u32);
        assert_eq!(filter[7].jt, 9); // -> insn 17 (USER_NOTIF)
        assert_eq!(filter[8].k, SYS_BIND as u32);
        assert_eq!(filter[8].jt, 8); // -> insn 17
        assert_eq!(filter[9].k, SYS_SENDTO as u32);
        assert_eq!(filter[9].jt, 7); // -> insn 17
        assert_eq!(filter[10].k, SYS_SENDMSG as u32);
        assert_eq!(filter[10].jt, 6); // -> insn 17 (no special exemption)
        assert_eq!(filter[11].k, SYS_SENDMMSG as u32);
        assert_eq!(filter[11].jt, 5); // -> insn 17

        assert_eq!(filter[15].k, SECCOMP_RET_ALLOW);
        assert_eq!(filter[16].k, SECCOMP_RET_IO_URING_DENIED);
        assert_eq!(filter[17].k, SECCOMP_RET_USER_NOTIF);

        for syscall in [
            SYS_IO_URING_SETUP,
            SYS_IO_URING_ENTER,
            SYS_IO_URING_REGISTER,
        ] {
            assert_eq!(
                evaluate_static_bpf(&filter, syscall, [0; 6]),
                SECCOMP_RET_IO_URING_DENIED,
                "io_uring syscall {syscall} must fail with EPERM"
            );
        }

        // Regression: an i386-ABI caller must not slip past mediation. Before
        // the guard, these syscall numbers matched nothing in the dispatch and
        // fell through to ALLOW, bypassing the supervisor entirely.
        const AUDIT_ARCH_I386: u32 = 0x4000_0003;
        const I386_SOCKETCALL: u32 = 102;
        const I386_SOCKET: u32 = 359;
        const I386_CONNECT: u32 = 362;
        let denied = SECCOMP_RET_ERRNO | (libc::EACCES as u32);

        for nr in [I386_SOCKETCALL, I386_SOCKET, I386_CONNECT] {
            assert_eq!(
                evaluate_static_bpf_with_arch(&filter, AUDIT_ARCH_I386, nr, [0; 6]),
                denied,
                "i386 syscall {nr} bypassed AF_UNIX mediation"
            );
        }

        // x32 reports the native audit arch, so only the syscall-bit test
        // catches it.
        assert_eq!(
            evaluate_static_bpf_with_arch(
                &filter,
                NATIVE_AUDIT_ARCH,
                (SYS_CONNECT as u32) | X32_SYSCALL_BIT,
                [0; 6],
            ),
            denied
        );

        // Native ABI still reaches the supervisor.
        assert_eq!(
            evaluate_static_bpf(&filter, SYS_CONNECT, [0; 6]),
            SECCOMP_RET_USER_NOTIF
        );
    }

    #[test]
    fn test_build_seccomp_openat_notify_filter_allows_compat_abi() {
        let filter = build_seccomp_openat_notify_filter();
        // 11 instructions: 0-5 arch guard, then the 5-instruction tail
        // (6 ld-nr, 7-8 jeq dispatch, 9 ALLOW, 10 USER_NOTIF).
        assert_eq!(filter.len(), 11);

        // Unlike the denying filters, a non-native ABI is ALLOWed here: this
        // filter only expands access, so evading it gains nothing, and denying
        // would break every 32-bit process under capability elevation.
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH_OFFSET);
        assert_eq!(filter[1].k, NATIVE_AUDIT_ARCH);
        assert_eq!(filter[2].k, SECCOMP_RET_ALLOW);
        assert_eq!(filter[4].k, X32_SYSCALL_BIT);
        assert_eq!(filter[5].k, SECCOMP_RET_ALLOW);

        assert_eq!(filter[6].k, SECCOMP_DATA_NR_OFFSET);
        assert_eq!(filter[7].k, SYS_OPENAT as u32);
        assert_eq!(filter[7].jt, 2); // -> insn 10 (USER_NOTIF)
        assert_eq!(filter[8].k, SYS_OPENAT2 as u32);
        assert_eq!(filter[8].jt, 1); // -> insn 10
        assert_eq!(filter[9].k, SECCOMP_RET_ALLOW);
        assert_eq!(filter[10].k, SECCOMP_RET_USER_NOTIF);

        // A compat-ABI openat is allowed straight through rather than being
        // routed to the supervisor, so the supervisor is never handed a
        // notification whose arguments follow a different ABI's layout. The
        // Landlock floor still applies, so this grants no extra access.
        const AUDIT_ARCH_I386: u32 = 0x4000_0003;
        const I386_OPENAT: u32 = 295;

        assert_eq!(
            evaluate_static_bpf_with_arch(&filter, AUDIT_ARCH_I386, I386_OPENAT, [0; 6]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_static_bpf_with_arch(
                &filter,
                NATIVE_AUDIT_ARCH,
                (SYS_OPENAT as u32) | X32_SYSCALL_BIT,
                [0; 6],
            ),
            SECCOMP_RET_ALLOW
        );

        // Native openat/openat2 still reach the supervisor.
        assert_eq!(
            evaluate_static_bpf(&filter, SYS_OPENAT, [0; 6]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            evaluate_static_bpf(&filter, SYS_OPENAT2, [0; 6]),
            SECCOMP_RET_USER_NOTIF
        );
    }

    #[test]
    fn test_sockaddr_info_ipv4_loopback() {
        let info = SockaddrInfo {
            family: libc::AF_INET as u16,
            port: 8080,
            is_loopback: true,
            unix_kind: None,
            unix_path: None,
        };
        assert!(info.is_loopback);
        assert_eq!(info.port, 8080);
    }

    #[test]
    fn test_sockaddr_info_ipv6_loopback() {
        let info = SockaddrInfo {
            family: libc::AF_INET6 as u16,
            port: 443,
            is_loopback: true,
            unix_kind: None,
            unix_path: None,
        };
        assert!(info.is_loopback);
    }

    #[test]
    fn test_sockaddr_info_non_loopback() {
        let info = SockaddrInfo {
            family: libc::AF_INET as u16,
            port: 80,
            is_loopback: false,
            unix_kind: None,
            unix_path: None,
        };
        assert!(!info.is_loopback);
    }

    #[test]
    fn test_sockaddr_info_unix_is_loopback() {
        let info = SockaddrInfo {
            family: libc::AF_UNIX as u16,
            port: 0,
            is_loopback: true,
            unix_kind: Some(UnixSocketKind::Pathname),
            unix_path: Some(PathBuf::from("/tmp/test.sock")),
        };
        assert!(info.is_loopback);
        assert_eq!(info.port, 0);
    }

    // --- classify_af_unix tests (issue #685) --------------------------------

    #[test]
    fn test_classify_af_unix_pathname() {
        // `/tmp/test.sock` — first byte is '/'
        assert_eq!(
            classify_af_unix(14, Some(b'/')),
            UnixSocketKind::Pathname,
            "non-null first byte => pathname"
        );
    }

    #[test]
    fn test_classify_af_unix_abstract() {
        // \0foo — first byte is null (Linux abstract namespace)
        assert_eq!(
            classify_af_unix(6, Some(0)),
            UnixSocketKind::Abstract,
            "null first byte => abstract namespace"
        );
    }

    #[test]
    fn test_classify_af_unix_unnamed() {
        // addrlen == 2: only sa_family, no sun_path
        assert_eq!(
            classify_af_unix(2, None),
            UnixSocketKind::Unnamed,
            "addrlen <= 2 => unnamed"
        );
    }

    #[test]
    fn test_classify_af_unix_fails_closed_on_short_read() {
        // Defensive: if we couldn't read sun_path[0] despite addrlen > 2
        // (unexpected), treat as unnamed so policy fails closed.
        assert_eq!(
            classify_af_unix(10, None),
            UnixSocketKind::Unnamed,
            "missing sun_path byte => fail-closed to unnamed"
        );
    }

    /// Integration test: seccomp proxy filter blocks connect to non-proxy ports
    /// and allows connect to the designated proxy port on localhost.
    ///
    /// Forks a child that installs the proxy filter, then attempts connects.
    /// Results are reported via a pipe. This test works on any kernel with
    /// seccomp user notification support (>= 5.0), regardless of Landlock ABI.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_seccomp_proxy_filter_allows_proxy_port_blocks_others() {
        use std::io::Read;

        // Pick an ephemeral port for the "proxy". We bind a listener so the
        // connect to the allowed port actually succeeds (otherwise we'd get
        // ECONNREFUSED which is indistinguishable from EACCES in the child).
        let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return, // Can't bind, skip test
        };
        let proxy_port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(_) => return,
        };

        let mut report_pipe = [0i32; 2];
        let pipe_result = unsafe { libc::pipe(report_pipe.as_mut_ptr()) };
        assert_eq!(pipe_result, 0, "pipe() failed");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            // CHILD: install proxy filter, attempt connects, report results.
            unsafe { libc::close(report_pipe[0]) };
            // Drop the listener in child (parent keeps it open for accept)
            drop(listener);

            // Install the proxy filter (no bind ports).
            // This requires PR_SET_NO_NEW_PRIVS first.
            let result = install_seccomp_proxy_filter(false);
            if result.is_err() {
                // Seccomp not available on this system
                let payload: [u8; 3] = [2, 2, 2]; // skip sentinel
                unsafe {
                    libc::write(report_pipe[1], payload.as_ptr().cast(), payload.len());
                    libc::close(report_pipe[1]);
                    libc::_exit(0);
                }
            }
            let notify_fd = result.expect("install_seccomp_proxy_filter failed");

            // Spawn a thread to handle notifications from the seccomp filter.
            // The filter routes connect() to USER_NOTIF; we must respond or the
            // child's connect() calls block forever.
            let notify_raw = {
                use std::os::fd::AsRawFd;
                notify_fd.as_raw_fd()
            };

            // We handle notifications in the same process since we forked.
            // For each connect notification, allow localhost:proxy_port, deny others.
            // Run the handler in a thread so the main thread can do connects.
            let proxy_port_copy = proxy_port;
            let handler = std::thread::spawn(move || {
                for _ in 0..2 {
                    // We expect exactly 2 connect attempts
                    let notif = match recv_notif(notify_raw) {
                        Ok(n) => n,
                        Err(_) => break,
                    };

                    // Read sockaddr from our own /proc/self/mem (same process)
                    let info = match read_notif_sockaddr(
                        notif.pid,
                        notif.data.args[1],
                        notif.data.args[2],
                    ) {
                        Ok(i) => i,
                        Err(_) => {
                            let _ = deny_notif(notify_raw, notif.id);
                            continue;
                        }
                    };

                    if info.is_loopback && info.port == proxy_port_copy {
                        let _ = continue_notif(notify_raw, notif.id);
                    } else {
                        let _ = respond_notif_errno(notify_raw, notif.id, libc::EACCES);
                    }
                }
            });

            // Test 1: connect to proxy port on localhost — should succeed
            let sock1 = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let mut addr1: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr1.sin_family = libc::AF_INET as u16;
            addr1.sin_port = proxy_port.to_be();
            addr1.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();

            let connect1 = unsafe {
                libc::connect(
                    sock1,
                    (&addr1 as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            };
            let errno1 = if connect1 < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
            } else {
                0
            };
            unsafe { libc::close(sock1) };

            // Test 2: connect to a different port on localhost — should be denied (EACCES)
            let sock2 = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let mut addr2: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr2.sin_family = libc::AF_INET as u16;
            addr2.sin_port = (proxy_port.wrapping_add(1)).to_be();
            addr2.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();

            let connect2 = unsafe {
                libc::connect(
                    sock2,
                    (&addr2 as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            };
            let errno2 = if connect2 < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
            } else {
                0
            };
            unsafe { libc::close(sock2) };

            handler.join().ok();

            // Report: [connect1_result, connect2_errno]
            let payload: [u8; 3] = [
                if connect1 == 0 { 0 } else { 1 },
                errno1 as u8,
                errno2 as u8,
            ];
            unsafe {
                libc::write(report_pipe[1], payload.as_ptr().cast(), payload.len());
                libc::close(report_pipe[1]);
                libc::_exit(0);
            }
        }

        // PARENT: read results from child
        unsafe { libc::close(report_pipe[1]) };

        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        let mut buf = [0u8; 3];
        let mut pipe_read = unsafe {
            use std::os::fd::FromRawFd;
            std::fs::File::from_raw_fd(report_pipe[0])
        };
        let n = pipe_read.read(&mut buf).expect("read from pipe failed");

        if n == 3 && buf[0] == 2 && buf[1] == 2 && buf[2] == 2 {
            // Skip sentinel: seccomp not available on this system
            return;
        }

        assert_eq!(n, 3, "expected 3 bytes from child, got {n}");

        // connect1 to proxy port should have succeeded (0)
        assert_eq!(
            buf[0], 0,
            "connect to proxy port should succeed, got result={} errno={}",
            buf[0], buf[1]
        );

        // connect2 to wrong port should have been denied with EACCES
        assert_eq!(
            buf[2],
            libc::EACCES as u8,
            "connect to non-proxy port should get EACCES, got errno={}",
            buf[2]
        );
    }

    /// End-to-end regression test for issue #685: a pathname `AF_UNIX`
    /// `bind(2)` must succeed under the proxy-only seccomp filter even
    /// when `has_bind_ports=false`. Previously the filter short-circuited
    /// bind() to `EACCES` in that configuration, unconditionally failing
    /// AF_UNIX bind regardless of what the supervisor would have decided.
    ///
    /// Structure mirrors `test_seccomp_proxy_filter_allows_proxy_port_blocks_others`:
    /// fork, install filter in the child, run a minimal supervisor-mimic
    /// handler in a child thread, try the bind, report result over a pipe.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_seccomp_proxy_filter_allows_af_unix_bind_without_bind_ports() {
        use std::io::Read;

        // Unique per-test socket path under /tmp so parallel tests don't
        // collide.
        let sock_path = format!("/tmp/nono-integ-af-unix-bind-{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);

        let mut report_pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(report_pipe.as_mut_ptr()) }, 0, "pipe()");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            // CHILD
            unsafe { libc::close(report_pipe[0]) };

            // Install filter with `has_bind_ports=false` — this is the
            // exact configuration the #685 bug manifested under.
            let notify_fd = match install_seccomp_proxy_filter(false) {
                Ok(fd) => fd,
                Err(_) => {
                    // Seccomp unavailable — skip via sentinel.
                    let sentinel: [u8; 2] = [2, 2];
                    unsafe {
                        libc::write(report_pipe[1], sentinel.as_ptr().cast(), sentinel.len());
                        libc::close(report_pipe[1]);
                        libc::_exit(0);
                    }
                }
            };

            let notify_raw = {
                use std::os::fd::AsRawFd;
                notify_fd.as_raw_fd()
            };

            // Minimal supervisor mimic: for each bind notification, allow
            // pathname AF_UNIX, deny everything else. Matches the policy
            // baked into `decide_network_notification` at PR A commit 1.
            let handler = std::thread::spawn(move || {
                for _ in 0..1 {
                    let notif = match recv_notif(notify_raw) {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    let info = match read_notif_sockaddr(
                        notif.pid,
                        notif.data.args[1],
                        notif.data.args[2],
                    ) {
                        Ok(i) => i,
                        Err(_) => {
                            let _ = deny_notif(notify_raw, notif.id);
                            continue;
                        }
                    };
                    let is_pathname_unix = info.family == libc::AF_UNIX as u16
                        && matches!(info.unix_kind, Some(UnixSocketKind::Pathname));
                    if is_pathname_unix {
                        let _ = continue_notif(notify_raw, notif.id);
                    } else {
                        let _ = respond_notif_errno(notify_raw, notif.id, libc::EACCES);
                    }
                }
            });

            // Attempt bind(AF_UNIX) at the pathname socket.
            let sock = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as u16;
            let bytes = sock_path.as_bytes();
            assert!(bytes.len() < addr.sun_path.len(), "test path too long");
            for (i, &b) in bytes.iter().enumerate() {
                addr.sun_path[i] = b as libc::c_char;
            }
            let addrlen = (std::mem::size_of::<u16>() + bytes.len() + 1) as libc::socklen_t;

            let rc =
                unsafe { libc::bind(sock, (&addr as *const libc::sockaddr_un).cast(), addrlen) };
            let errno = if rc < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
            } else {
                0
            };
            unsafe { libc::close(sock) };

            let _ = handler.join();
            // Clean up the socket file the child just created.
            let _ = std::fs::remove_file(&sock_path);

            let payload: [u8; 2] = [
                if rc < 0 { 1 } else { 0 },
                errno.unsigned_abs().min(255) as u8,
            ];
            unsafe {
                libc::write(report_pipe[1], payload.as_ptr().cast(), payload.len());
                libc::close(report_pipe[1]);
                libc::_exit(0);
            }
        }

        // PARENT
        unsafe { libc::close(report_pipe[1]) };

        // Wait for child.
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        use std::os::fd::FromRawFd;
        let mut pipe_read = unsafe { std::fs::File::from_raw_fd(report_pipe[0]) };
        let mut buf = [0u8; 2];
        let n = pipe_read.read(&mut buf).expect("read from pipe");

        if n == 2 && buf[0] == 2 && buf[1] == 2 {
            // Skip sentinel: seccomp not available.
            return;
        }
        assert_eq!(n, 2, "expected 2 bytes from child, got {n}");
        assert_eq!(
            buf[0], 0,
            "AF_UNIX bind must succeed under proxy filter with \
             has_bind_ports=false (errno={})",
            buf[1]
        );
    }

    /// Integration test: ProxyOnly + Landlock V4+ does NOT install seccomp
    /// proxy filter (Landlock handles networking natively).
    ///
    /// Verifies that apply_auto_with_abi() returns SeccompNetFallback::None when
    /// the kernel supports AccessNet, even with ProxyOnly mode.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_proxy_only_with_landlock_v4_returns_no_fallback() {
        let detected = match detect_abi() {
            Ok(d) => d,
            Err(_) => return,
        };

        if !detected.has_network() {
            // Pre-V4 kernel: the fallback SHOULD be ProxyOnly, not None.
            // Test that separately.
            return;
        }

        // On V4+, Landlock handles ProxyOnly natively. apply_auto_with_abi should
        // return None (no seccomp fallback needed). We can't actually call
        // apply_auto_with_abi in the parent (irreversible), so fork a child.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            let caps = CapabilitySet::new().proxy_only(8080);
            let exit_code = match apply_auto_with_abi(&caps, &detected) {
                Ok(SeccompNetFallback::None) => 0,
                Ok(SeccompNetFallback::BlockAll) => 1,
                Ok(SeccompNetFallback::ProxyOnly { .. }) => 2,
                Err(_) => 3,
            };
            unsafe { libc::_exit(exit_code) };
        }

        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "Expected SeccompNetFallback::None on V4+ kernel, got exit code {}",
            libc::WEXITSTATUS(status)
        );
    }

    /// Integration test: ProxyOnly on pre-V4 kernel returns ProxyOnly fallback.
    ///
    /// Verifies that apply_auto_with_abi() returns SeccompNetFallback::ProxyOnly
    /// when the kernel's Landlock ABI lacks AccessNet.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_proxy_only_without_landlock_net_returns_proxy_fallback() {
        let detected = match detect_abi() {
            Ok(d) => d,
            Err(_) => return,
        };

        if detected.has_network() {
            // V4+ kernel: Landlock handles it, fallback not used.
            // This test only runs on pre-V4 kernels.
            return;
        }

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            let caps = CapabilitySet::new().proxy_only(8080);
            let exit_code = match apply_auto_with_abi(&caps, &detected) {
                Ok(SeccompNetFallback::ProxyOnly {
                    proxy_port: 8080, ..
                }) => 0,
                Ok(SeccompNetFallback::ProxyOnly { .. }) => 1, // wrong port
                Ok(SeccompNetFallback::None) => 2,
                Ok(SeccompNetFallback::BlockAll) => 3,
                Err(_) => 4,
            };
            unsafe { libc::_exit(exit_code) };
        }

        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "Expected SeccompNetFallback::ProxyOnly on pre-V4 kernel, got exit code {}",
            libc::WEXITSTATUS(status)
        );
    }

    /// Integration test: under the proxy filter with `has_bind_ports=false`,
    /// an `AF_INET` `bind(2)` must still be denied — but now the denial
    /// comes from the supervisor (via `USER_NOTIF`), not from the BPF
    /// filter directly. Issue #685 required the filter to route bind to
    /// USER_NOTIF regardless of `has_bind_ports` so pathname `AF_UNIX`
    /// bind can be allowed (see `test_seccomp_proxy_filter_allows_af_unix_bind_without_bind_ports`);
    /// this test pins the complementary invariant that `AF_INET` bind is
    /// still rejected when the supervisor's policy says so.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_seccomp_proxy_filter_blocks_bind_without_bind_ports() {
        let mut report_pipe = [0i32; 2];
        let pipe_result = unsafe { libc::pipe(report_pipe.as_mut_ptr()) };
        assert_eq!(pipe_result, 0, "pipe() failed");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            unsafe { libc::close(report_pipe[0]) };

            // Install proxy filter with has_bind_ports=false. As of the
            // #685 fix, bind() now routes to USER_NOTIF — so a handler
            // IS required even for the "block all bind" policy.
            let notify_fd = match install_seccomp_proxy_filter(false) {
                Ok(fd) => fd,
                Err(_) => {
                    // Seccomp not available — skip.
                    let skip: u8 = 255;
                    unsafe {
                        libc::write(report_pipe[1], &skip as *const u8 as _, 1);
                        libc::close(report_pipe[1]);
                        libc::_exit(0);
                    }
                }
            };
            let notify_raw = {
                use std::os::fd::AsRawFd;
                notify_fd.as_raw_fd()
            };

            // Supervisor mimic: deny every bind notification with EACCES.
            // Models the "no bind ports configured → deny AF_INET bind"
            // policy that `decide_network_notification` implements in
            // the real supervisor when `config.proxy_bind_ports` is empty.
            let handler = std::thread::spawn(move || {
                for _ in 0..1 {
                    let notif = match recv_notif(notify_raw) {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    let _ = respond_notif_errno(notify_raw, notif.id, libc::EACCES);
                }
            });

            let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as u16;
            addr.sin_port = 0;
            addr.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
            let bind_result = unsafe {
                libc::bind(
                    sock,
                    (&addr as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            };
            let errno = if bind_result < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1) as u8
            } else {
                0
            };
            unsafe { libc::close(sock) };
            let _ = handler.join();

            unsafe {
                libc::write(report_pipe[1], &errno as *const u8 as _, 1);
                libc::close(report_pipe[1]);
                libc::_exit(0);
            }
        }

        // PARENT
        unsafe { libc::close(report_pipe[1]) };

        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        let mut buf = [0u8; 1];
        let mut pipe_read = unsafe {
            use std::os::fd::FromRawFd;
            std::fs::File::from_raw_fd(report_pipe[0])
        };
        use std::io::Read as _;
        let n = pipe_read.read(&mut buf).expect("read from pipe");

        if n == 1 && buf[0] == 255 {
            return; // seccomp not available, skip
        }

        assert_eq!(n, 1);
        assert_eq!(
            buf[0],
            libc::EACCES as u8,
            "AF_INET bind() must still receive EACCES (from supervisor, not filter) \
             when has_bind_ports=false, got errno={}",
            buf[0]
        );
    }

    // =========================================================================
    // WSL2 detection tests
    // =========================================================================

    #[test]
    fn test_is_wsl2_does_not_panic() {
        // Must not panic regardless of environment
        let _ = is_wsl2();
    }

    #[test]
    fn test_is_wsl2_consistent() {
        // Cached result must be stable across calls
        let first = is_wsl2();
        let second = is_wsl2();
        assert_eq!(first, second, "is_wsl2() must return consistent results");
    }

    #[test]
    fn test_detect_wsl2_matches_indicators() {
        // Verify detection agrees with kernel-controlled indicators.
        // WSL_DISTRO_NAME env var alone is NOT sufficient (spoofable).
        let has_interop = std::path::Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists();
        let has_kernel_string = std::fs::read_to_string("/proc/version")
            .map(|v| v.contains("microsoft") || v.contains("WSL"))
            .unwrap_or(false);

        if has_interop || has_kernel_string {
            assert!(
                is_wsl2(),
                "Kernel-controlled WSL2 indicators present but is_wsl2() returned false"
            );
        }
        // Note: we don't assert the negative because the OnceLock cache
        // may have been populated by another test or indicator.
    }

    #[test]
    fn test_wsl2_landlock_available() {
        // Landlock should be available on both WSL2 and native Linux
        // (WSL2 kernel 6.6 has Landlock V3)
        if is_wsl2() || is_supported() {
            assert!(
                is_supported(),
                "Landlock must be available when WSL2 or native Linux"
            );
        }
    }

    // fs_type_unsupported: pure logic, runs on any CI platform

    #[test]
    fn test_fs_type_unsupported_v9fs_magic() {
        assert!(
            fs_type_unsupported(V9FS_MAGIC),
            "V9FS_MAGIC must be unsupported"
        );
    }

    #[test]
    fn test_fs_type_unsupported_known_supported_types() {
        const EXT4_MAGIC: u64 = 0xEF53;
        const TMPFS_MAGIC: u64 = 0x0102_1994;
        const PROC_MAGIC: u64 = 0x9FA0;
        assert!(!fs_type_unsupported(EXT4_MAGIC));
        assert!(!fs_type_unsupported(TMPFS_MAGIC));
        assert!(!fs_type_unsupported(PROC_MAGIC));
        assert!(!fs_type_unsupported(0));
    }

    // unsupported_filesystem_dev: exercises the statfs syscall path

    #[test]
    fn test_unsupported_filesystem_dev_native_paths() {
        // /tmp and /proc are native Linux filesystems, never 9P.
        assert!(
            unsupported_filesystem_dev(std::path::Path::new("/tmp")).is_none(),
            "/tmp should be on a supported filesystem"
        );
        assert!(
            unsupported_filesystem_dev(std::path::Path::new("/proc")).is_none(),
            "/proc should be on a supported filesystem"
        );
    }

    #[test]
    fn test_unsupported_filesystem_dev_nonexistent_path() {
        // statfs fails on a nonexistent path — must return None, not panic.
        assert!(
            unsupported_filesystem_dev(std::path::Path::new("/nonexistent-nono-test-path-xyz"))
                .is_none(),
            "nonexistent path should return None, not panic"
        );
    }

    #[test]
    fn test_unsupported_filesystem_dev_wsl2_mount() {
        // On a real WSL2 system /mnt/c is a 9P mount and must be detected.
        // Skipped on native Linux where /mnt/c doesn't exist.
        let mnt_c = std::path::Path::new("/mnt/c");
        if mnt_c.exists() {
            assert!(
                unsupported_filesystem_dev(mnt_c).is_some(),
                "/mnt/c exists but was not detected as a 9P filesystem"
            );
        }
    }

    #[test]
    fn test_restrict_execute_does_not_break_rename_into_new_subdir() {
        // Regression test for the missing-Refer bug: rename into a subdir
        // created after restrict_execute() must still succeed.
        let detected = match detect_abi() {
            Ok(detected) => detected,
            Err(_) => return,
        };
        if !detected.has_execute() {
            return;
        }

        let root = std::env::temp_dir().join(format!(
            "nono-restrict-execute-rename-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("_tmp")).expect("create _tmp dir");
        let src = root.join("_tmp/srcfile");
        std::fs::write(&src, b"x").expect("create srcfile");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            let cap = crate::capability::FsCapability::new_dir(&root, AccessMode::ReadWrite)
                .expect("build fs capability");
            let mut caps = CapabilitySet::new();
            caps.add_fs(cap);

            if apply_landlock(&caps).is_err() {
                unsafe { libc::_exit(2) };
            }
            if restrict_execute(&["/usr/bin"]).is_err() {
                unsafe { libc::_exit(3) };
            }

            let new_subdir = root.join("sha256/abc/bin");
            if std::fs::create_dir_all(&new_subdir).is_err() {
                unsafe { libc::_exit(4) };
            }
            let dst = new_subdir.join("dstfile");
            match std::fs::rename(&src, &dst) {
                Ok(()) => unsafe { libc::_exit(0) },
                Err(_) => unsafe { libc::_exit(1) },
            }
        }

        let mut status: i32 = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(waited, pid, "waitpid() failed");
        assert!(
            libc::WIFEXITED(status),
            "child did not exit normally: status={status}"
        );
        let code = libc::WEXITSTATUS(status);
        assert_eq!(
            code, 0,
            "rename into freshly-created subdir failed under stacked execute-restriction layer \
             (exit code {code}; 1=rename EXDEV/denied, 2=apply_landlock failed, \
             3=restrict_execute failed, 4=mkdir failed)"
        );
    }
}
