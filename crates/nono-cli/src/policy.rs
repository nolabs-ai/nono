//! Group-based policy resolver
//!
//! Parses `policy.json` and resolves named groups into `CapabilitySet` entries
//! and platform-specific rules using composable, platform-aware groups.

use crate::package;
use crate::profile;
use nono::{AccessMode, CapabilitySet, CapabilitySource, FsCapability, NonoError, Result};
#[cfg(target_os = "macos")]
use nono::{SocketScope, UnixSocketCapability};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

// ============================================================================
// JSON schema types
// ============================================================================

/// Root policy file structure
#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    #[allow(dead_code)]
    pub meta: PolicyMeta,
    pub groups: HashMap<String, Group>,
    /// Built-in profile definitions
    #[serde(default)]
    pub profiles: HashMap<String, ProfileDef>,
}

/// Policy metadata
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyMeta {
    #[allow(dead_code)]
    pub version: u64,
    #[allow(dead_code)]
    pub schema_version: String,
}

/// A named group of rules
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Group {
    #[allow(dead_code)]
    pub description: String,
    /// If set, this group only applies on the specified platform
    #[serde(default)]
    pub platform: Option<String>,
    /// If true, this group cannot be removed via group exclusions
    #[serde(default)]
    pub required: bool,
    /// Allow operations
    #[serde(default)]
    pub allow: Option<AllowOps>,
    /// Deny operations
    #[serde(default)]
    pub deny: Option<DenyOps>,
    /// macOS symlink path pairs (symlink -> real target)
    #[serde(default)]
    pub symlink_pairs: Option<HashMap<String, String>>,
}

/// Allow operations nested under `allow`
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct AllowOps {
    /// Paths granted read access
    #[serde(
        default,
        deserialize_with = "profile::deserialize_conditional_path_vec"
    )]
    pub read: Vec<String>,
    /// Paths granted write-only access
    #[serde(
        default,
        deserialize_with = "profile::deserialize_conditional_path_vec"
    )]
    pub write: Vec<String>,
    /// Paths granted read+write access
    #[serde(
        default,
        deserialize_with = "profile::deserialize_conditional_path_vec"
    )]
    pub readwrite: Vec<String>,
}

/// Deny operations nested under `deny`
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct DenyOps {
    /// Paths denied all content access (read+write; metadata still allowed)
    #[serde(
        default,
        deserialize_with = "profile::deserialize_conditional_path_vec"
    )]
    pub access: Vec<String>,
    /// Block file deletion globally
    #[serde(default)]
    pub unlink: bool,
    /// Override unlink denial for user-writable paths
    #[serde(default)]
    pub unlink_override_for_user_writable: bool,
    /// Commands to block
    #[serde(default)]
    pub commands: Vec<String>,
}

/// Profile definition as stored in `policy.json`.
///
/// Mirrors the canonical `profile::Profile` schema introduced by #594. All
/// embedded profiles in `policy.json` use canonical sections
/// (`groups.include`, `commands.allow/deny`, `filesystem.*`, narrow
/// `security`); legacy keys have been migrated out of the data file, so this
/// struct no longer carries the draining shim that earlier revisions used.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProfileDef {
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub meta: profile::ProfileMeta,
    #[serde(default)]
    pub security: profile::SecurityConfig,
    #[serde(default)]
    pub groups: profile::GroupsConfig,
    #[serde(default)]
    pub commands: profile::CommandsConfig,
    #[serde(default)]
    pub filesystem: profile::FilesystemConfig,
    #[serde(default)]
    pub network: profile::NetworkConfig,
    #[serde(default)]
    pub env_credentials: profile::SecretsConfig,
    #[serde(default)]
    pub command_policies: Option<crate::command_policy::CommandPoliciesConfig>,
    #[serde(default)]
    pub workdir: profile::WorkdirConfig,
    #[serde(default)]
    pub hooks: profile::HooksConfig,
    #[serde(default)]
    pub rollback: profile::RollbackConfig,
    #[serde(default)]
    pub show_approval_view: Option<bool>,
    #[serde(default)]
    pub open_urls: Option<profile::OpenUrlConfig>,
    #[serde(default)]
    pub allow_launch_services: Option<bool>,
    #[serde(default)]
    pub allow_gpu: Option<bool>,
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub command_args: Vec<String>,
    #[serde(default)]
    pub unsafe_macos_seatbelt_rules: Vec<String>,
    #[serde(default)]
    pub platform_overrides: Option<profile::PlatformOverrides>,
}

impl ProfileDef {
    /// Convert to a raw Profile without merging implicit default groups.
    ///
    /// Straight field-for-field copy; no legacy draining happens here because
    /// the embedded `policy.json` is already on the canonical #594 schema.
    pub fn to_raw_profile(&self) -> profile::Profile {
        profile::Profile {
            extends: self.extends.as_ref().map(|s| vec![s.clone()]),
            meta: self.meta.clone(),
            security: self.security.clone(),
            groups: self.groups.clone(),
            commands: self.commands.clone(),
            filesystem: self.filesystem.clone(),
            network: self.network.clone(),
            diagnostics: profile::DiagnosticsConfig::default(),
            linux: profile::LinuxConfig::default(),
            env_credentials: self.env_credentials.clone(),
            environment: None,
            command_policies: self.command_policies.clone(),
            credential_capture: HashMap::new(),
            credential_providers: HashMap::new(),
            credential_routes: Vec::new(),
            workdir: self.workdir.clone(),
            hooks: self.hooks.clone(),
            session_hooks: profile::SessionHooks::default(),
            rollback: self.rollback.clone(),
            session_recording: None,
            show_approval_view: self.show_approval_view,
            open_urls: self.open_urls.clone(),
            allow_launch_services: self.allow_launch_services,
            allow_gpu: self.allow_gpu,
            allow_parent_of_protected: None,
            skipdirs: Vec::new(),
            packs: self.packs.clone(),
            binary: None,
            command_args: self.command_args.clone(),
            unsafe_macos_seatbelt_rules: self.unsafe_macos_seatbelt_rules.clone(),
            platform_overrides: self.platform_overrides.clone(),
        }
    }
}

// ============================================================================
// Platform detection
// ============================================================================

/// Current platform identifier
pub(crate) fn current_platform() -> &'static str {
    crate::platform::current_os_name()
}

/// Check if a group applies to the current platform
pub(crate) fn group_matches_platform(group: &Group) -> bool {
    match &group.platform {
        Some(platform) => platform == current_platform(),
        None => true, // No platform restriction = applies everywhere
    }
}

// ============================================================================
// Path expansion
// ============================================================================

/// Scan `s` for bare `$IDENTIFIER` tokens and replace each via `lookup`.
///
/// `var_start` controls which first character after `$` opens a reference;
/// subsequent chars are always `[A-Za-z0-9_]`. `${VAR}` and a lone `$` pass through.
pub(crate) fn substitute_vars<E>(
    s: &str,
    var_start: impl Fn(char) -> bool,
    lookup: impl Fn(&str) -> std::result::Result<Option<String>, E>,
) -> std::result::Result<String, E> {
    if !s.contains('$') {
        return Ok(s.to_owned());
    }
    let mut result = String::with_capacity(s.len() * 2);
    let mut iter = s.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        if c != '$' {
            result.push(c);
            continue;
        }
        match iter.peek() {
            Some(&(_, nc)) if var_start(nc) => {}
            _ => {
                result.push('$');
                continue;
            }
        }
        let name_start = i + 1;
        let mut name_end = name_start;
        while let Some(&(j, nc)) = iter.peek() {
            if nc.is_ascii_alphanumeric() || nc == '_' {
                name_end = j + nc.len_utf8();
                iter.next();
            } else {
                break;
            }
        }
        let var_name = &s[name_start..name_end];
        match lookup(var_name)? {
            Some(val) => result.push_str(&val),
            None => {
                result.push('$');
                result.push_str(var_name);
            }
        }
    }
    Ok(result)
}

/// Expand bare `$VAR` tokens in `s` from the process environment; unset vars are preserved.
pub(crate) fn expand_env_vars(s: &str) -> String {
    substitute_vars(
        s,
        |nc| nc.is_ascii_alphanumeric() || nc == '_',
        |name| -> std::result::Result<Option<String>, std::convert::Infallible> {
            Ok(std::env::var(name).ok())
        },
    )
    .unwrap_or_else(|e| match e {})
}

/// Expand `~` to $HOME and `$VAR` to the environment variable value.
///
/// Handles `~`, `$HOME`, `$TMPDIR`, and any other `$VAR_NAME` prefix.
/// Returns an error if the referenced variable is not set or does not expand
/// to an absolute path.
pub(crate) fn expand_path(path_str: &str) -> Result<PathBuf> {
    use crate::config;

    let expanded = if let Some(rest) = path_str.strip_prefix("~/") {
        let home = config::validated_home()?;
        format!("{}/{}", home, rest)
    } else if path_str == "~" || path_str == "$HOME" {
        config::validated_home()?
    } else if let Some(rest) = path_str.strip_prefix("$HOME/") {
        let home = config::validated_home()?;
        format!("{}/{}", home, rest)
    } else if path_str == "$TMPDIR" {
        config::validated_tmpdir()?
    } else if let Some(rest) = path_str.strip_prefix("$TMPDIR/") {
        let tmpdir = config::validated_tmpdir()?;
        format!("{}/{}", tmpdir, rest)
    } else if path_str.starts_with('$') {
        // General $VAR_NAME/rest expansion. The leading var must resolve to an
        // absolute path; additional $VAR references further in the string are
        // expanded by expand_env_vars but are not individually validated.
        let expanded = expand_env_vars(path_str);
        if expanded.starts_with('$') {
            // Leading var was unset — extract name for a useful error message.
            let rest = expanded.strip_prefix('$').unwrap_or(&expanded);
            let var_name = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map_or(rest, |end| &rest[..end]);
            return Err(NonoError::EnvVarValidation {
                var: var_name.to_string(),
                reason: "not set".to_string(),
            });
        }
        if !Path::new(&expanded).is_absolute() {
            let rest = path_str.strip_prefix('$').unwrap_or(path_str);
            let var_name = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map_or(rest, |end| &rest[..end]);
            return Err(NonoError::EnvVarValidation {
                var: var_name.to_string(),
                reason: format!("must be an absolute path, got: {expanded}"),
            });
        }
        expanded
    } else {
        path_str.to_string()
    };

    Ok(PathBuf::from(expanded))
}

/// Expands a path pattern containing `*` or `**` into matching filesystem paths.
///
/// Literal paths (no `*`) are returned as-is without touching the filesystem.
/// Env vars in the literal prefix are expanded via [`expand_path`]. The walk
/// root is the expanded literal prefix — already computed during that step.
/// Results are sorted and deduplicated. Empty match emits a warning and returns
/// an empty `Vec` — not an error. `?` and `[` are unsupported and return an error.
pub(crate) fn expand_glob_path(pattern: &str) -> Result<Vec<PathBuf>> {
    let (matches, _escaped) = expand_glob_path_impl(pattern)?;
    if matches.is_empty() {
        warn!(
            "Glob pattern {pattern:?} matched no existing paths; allow globs are \
             evaluated once at sandbox start, so files created later will NOT be granted access"
        );
    }
    Ok(matches)
}

/// Like [`expand_glob_path`], but for deny callers: also includes the literal
/// path of any glob match that is a symlink resolving outside the walk root.
///
/// [`expand_glob_path`] drops those matches (with a warning) because for an
/// *allow* glob, following the symlink would grant access at an arbitrary
/// location outside the intended directory. For a *deny* glob the same
/// escape must not have the opposite effect of silently un-denying the
/// match — the symlink itself is still inside the walk root and named like
/// the pattern, so it must still be covered. The escaped target is not
/// added here: denying it too is harmless, but it's `add_deny_access_rules`
/// (called by every user of this function) that already canonicalizes each
/// returned path and denies both forms.
pub(crate) fn expand_glob_deny_paths(pattern: &str) -> Result<Vec<PathBuf>> {
    let (mut matches, escaped) = expand_glob_path_impl(pattern)?;
    // No warning on an empty match here — the caller logs platform-appropriately.
    matches.extend(escaped);
    matches.sort();
    matches.dedup();
    Ok(matches)
}

/// Shared implementation for [`expand_glob_path`] and [`expand_glob_deny_paths`].
/// Returns `(in_root_matches, escaped_symlink_literal_paths)`.
fn expand_glob_path_impl(pattern: &str) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    if !pattern.starts_with('/') {
        return Err(NonoError::ConfigParse(format!(
            "expand_glob_path requires an absolute pattern; got {pattern:?}. \
             Call abs_glob() before expand_glob_path()."
        )));
    }

    if !pattern.contains('*') {
        return Ok((vec![expand_path(pattern)?], Vec::new()));
    }

    // Split at the first glob component so expand_path can validate and expand
    // the literal prefix (env vars, ~, $HOME, etc.).
    let star = pattern
        .char_indices()
        .find(|(_, c)| *c == '*')
        .map(|(i, _)| i)
        .unwrap_or(pattern.len());
    let prefix_end = pattern[..star].rfind('/').map(|i| i + 1).unwrap_or(0);
    let (literal_prefix, glob_suffix) = pattern.split_at(prefix_end);

    // trim_end_matches('/') on "/" yields "" which expand_path rejects; preserve root.
    let prefix_trimmed = literal_prefix.trim_end_matches('/');
    let walk_root = if prefix_trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        expand_path(prefix_trimmed)?
    };
    // `?` and `[...]` are documented as unsupported (only `*`/`**` are wildcards),
    // but without this check globset would silently treat them as its own
    // single-char/character-class syntax — quietly widening or narrowing a
    // pattern the profile author wrote expecting literal characters.
    if let Some(c) = glob_suffix.chars().find(|c| matches!(c, '?' | '[' | ']')) {
        return Err(NonoError::ConfigParse(format!(
            "Unsupported glob metacharacter '{c}' in pattern {pattern:?}: \
             only * and ** are supported"
        )));
    }

    // The literal root is a real filesystem path, not something the profile
    // author wrote as a glob — escape any characters globset would otherwise
    // reinterpret as syntax (e.g. a directory literally named `[locale]`,
    // common in Next.js-style route trees) so matching stays literal there.
    let escaped_root = escape_glob_literal(&walk_root.display().to_string());
    let escaped_suffix = escape_glob_literal(glob_suffix);
    let expanded = format!("{escaped_root}/{escaped_suffix}");

    let glob = globset::GlobBuilder::new(&expanded)
        .literal_separator(true) // * does not cross /
        .build()
        .map_err(|e| NonoError::ConfigParse(format!("Invalid glob pattern {pattern:?}: {e}")))?;
    let matcher = globset::GlobSet::builder()
        .add(glob)
        .build()
        .map_err(|e| NonoError::ConfigParse(format!("Failed to build glob matcher: {e}")))?;

    // Canonicalize the walk root so escaped matches can be detected by comparing
    // resolved paths, not raw strings (a symlink can point anywhere on disk).
    // A missing root just means an empty match set, same as today.
    let canonical_root = match walk_root.canonicalize() {
        Ok(root) => root,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Vec::new(), Vec::new()));
        }
        Err(source) => {
            return Err(NonoError::PathCanonicalization {
                path: walk_root.clone(),
                source,
            });
        }
    };

    let mut matches: Vec<PathBuf> = Vec::new();
    let mut escaped: Vec<PathBuf> = Vec::new();
    walk_and_match(
        &walk_root,
        &canonical_root,
        &matcher,
        &mut matches,
        &mut escaped,
    );
    matches.sort();
    matches.dedup();
    escaped.sort();
    escaped.dedup();

    Ok((matches, escaped))
}

/// Backslash-escapes globset metacharacters (`\`, `?`, `[`, `]`, `{`, `}`) so a
/// string that is supposed to be matched literally — a real filesystem path
/// component, or a suffix segment outside `*`/`**` — isn't reinterpreted as
/// glob syntax. Leaves `*` untouched; callers pass wildcard tokens through
/// unescaped.
fn escape_glob_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '?' | '[' | ']' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn walk_and_match(
    dir: &Path,
    canonical_root: &Path,
    matcher: &globset::GlobSet,
    out: &mut Vec<PathBuf>,
    escaped_out: &mut Vec<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if matcher.is_match(&path) {
            // A symlink resolving outside the walk root would otherwise let the
            // grant it's turned into (by canonicalizing again downstream) point
            // at an arbitrary location, e.g. `$WORKDIR/escape -> ~/.ssh`. Only
            // accept matches whose real, resolved location stays under the root
            // as an *allow* target. The literal symlink path itself is still
            // collected separately (`escaped_out`) — deny callers need it so
            // the escape can't be used to bypass a deny rule (see
            // `expand_glob_deny_paths`); allow callers ignore that list.
            match path.canonicalize() {
                Ok(resolved) if resolved.starts_with(canonical_root) => out.push(path.clone()),
                Ok(resolved) => {
                    warn!(
                        "Skipping glob match {} — resolves outside the walk root ({})",
                        path.display(),
                        resolved.display()
                    );
                    escaped_out.push(path.clone());
                }
                Err(_) => {} // broken symlink or race; skip like a non-existent path
            }
        }
        // Use DirEntry::file_type() to avoid following symlinks — path.is_dir()
        // follows symlinks and would recurse into symlinked directories, allowing
        // scope escape and causing infinite recursion on cycles.
        let is_real_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_real_dir {
            walk_and_match(&path, canonical_root, matcher, out, escaped_out);
        }
    }
}

/// Expand `$VAR` references in a string against the process environment,
/// erroring on an unset variable rather than leaving it literal like
/// [`expand_env_vars`] — collapsing `$X/helper` to `/helper` on a typo'd var
/// name would be a silent path-widening bug.
pub(crate) fn expand_env_vars_strict(input: &str) -> Result<String> {
    substitute_vars(
        input,
        |c| c.is_ascii_alphanumeric() || c == '_',
        |name| {
            std::env::var(name)
                .map(Some)
                .map_err(|_| NonoError::EnvVarValidation {
                    var: name.to_string(),
                    reason: format!("referenced in '{input}' but not set in the environment"),
                })
        },
    )
}

/// Check whether a path resides inside the Nix store (`/nix/store`).
///
/// The Nix store is immutable by design — its contents are content-addressed
/// and read-only. On NixOS with home-manager, shell config files such as
/// `~/.zshrc` are often symlinks into `/nix/store/...`. Because these paths
/// cannot be modified at runtime, deny rules targeting them for secret
/// protection are unnecessary.
fn is_nix_store_path(path: &Path) -> bool {
    path.starts_with("/nix/store")
}

/// Decide whether a resolved (canonical) deny target should be skipped.
///
/// On Linux, symlink targets inside `/nix/store` are immutable and cannot
/// hold runtime secrets, so adding them to the deny list is both unnecessary
/// and harmful (causes Landlock deny-overlap errors when `/nix/store` is
/// allowed by the `nix_runtime` group). The original symlink path is still
/// denied, so the security posture is unchanged for non-Nix environments.
///
/// On macOS this always returns `false` — Seatbelt handles deny-within-allow
/// natively, and the canonical form is needed for correct kernel matching.
fn should_skip_resolved_deny_target(resolved: &Path) -> bool {
    cfg!(target_os = "linux") && is_nix_store_path(resolved)
}

/// Convert a PathBuf to a UTF-8 string, returning an error for non-UTF-8 paths.
///
/// Non-UTF-8 paths would produce incorrect Seatbelt rules via lossy conversion,
/// potentially targeting the wrong path in deny rules.
pub(crate) fn path_to_utf8(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| {
        NonoError::ConfigParse(format!("Path contains non-UTF-8 bytes: {}", path.display()))
    })
}

/// Escape a path for Seatbelt profile strings.
///
/// Paths are placed inside double-quoted S-expression strings where `\` and `"`
/// are the significant characters. Control characters are rejected (not stripped)
/// to match the library's escape_path behavior — silently stripping could cause
/// deny rules to target wrong paths.
pub(crate) fn escape_seatbelt_path(path: &str) -> Result<String> {
    let mut result = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_control() {
            return Err(NonoError::ConfigParse(format!(
                "Path contains control character: {:?}",
                path
            )));
        }
        match c {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            _ => result.push(c),
        }
    }
    Ok(result)
}

fn escape_seatbelt_regex_path(path: &str) -> Result<String> {
    let mut out = String::with_capacity(path.len() + 8);
    for c in path.chars() {
        if c.is_control() {
            return Err(NonoError::ConfigParse(format!(
                "Path contains control character: {:?}",
                path
            )));
        }
        match c {
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    Ok(out)
}

/// Builds an anchored ICU regex string for Seatbelt's `(regex #"...")` filter
/// from a literal path prefix plus a glob suffix.
///
/// `literal_prefix` is a real, already-canonicalized filesystem path (symlinks
/// resolved by the caller) — not something the profile author wrote as a
/// glob — so it may itself contain characters like `[` or `?` (e.g. a Next.js
/// `[locale]` route directory). It's escaped and embedded as a literal;
/// `glob_suffix` is the part the profile author actually wrote as glob syntax:
/// - `*`  — any characters within a single path segment (never crosses `/`)
/// - `**` — any characters across segment boundaries; `**/` also matches at
///   the root so `**/foo` covers both `foo` and `dir/foo`
///
/// `?` and `[…]` in `glob_suffix` are not supported and return an error.
/// Extend [`push_glob_as_seatbelt_regex`] when there is a concrete user need
/// for them.
///
/// Note: `foo/**` matches `foo/` and everything beneath it but does NOT match
/// `foo` itself (no trailing slash). Use a separate literal deny for the
/// parent directory if that is also required.
///
/// The returned string is anchored (`^…$`) and ready to embed in a Seatbelt
/// S-expression; double-quote characters are backslash-escaped.
#[cfg(target_os = "macos")]
pub(crate) fn glob_to_seatbelt_regex_with_literal_prefix(
    literal_prefix: &str,
    glob_suffix: &str,
) -> Result<String> {
    let mut out = String::with_capacity((literal_prefix.len() + glob_suffix.len()) * 2 + 4);
    out.push('^');
    out.push_str(&escape_seatbelt_regex_path(literal_prefix)?);
    push_glob_as_seatbelt_regex(glob_suffix, &mut out)?;
    out.push('$');
    Ok(out)
}

/// Translates glob syntax (`*`, `**`) into ICU regex, appending to `out`.
/// Shared by [`glob_to_seatbelt_regex`] and
/// [`glob_to_seatbelt_regex_with_literal_prefix`]; callers own the `^`/`$` anchors.
#[cfg(target_os = "macos")]
fn push_glob_as_seatbelt_regex(glob: &str, out: &mut String) -> Result<()> {
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_control() {
            return Err(NonoError::ConfigParse(format!(
                "Glob pattern contains control character: {glob:?}"
            )));
        }
        match c {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        // **/ → optional path prefix so **/foo matches both
                        // foo and subdir/foo at any depth. Must be a capturing
                        // group: Seatbelt's regex matcher silently ignores `(?:...)`.
                        out.push_str("(.*/)?");
                        i += 1;
                    } else {
                        // ** at end or before a non-slash: match anything
                        out.push_str(".*");
                    }
                } else {
                    out.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' | '[' => {
                return Err(NonoError::ConfigParse(format!(
                    "Unsupported glob metacharacter '{c}' in pattern {glob:?}: \
                     only * and ** are supported"
                )));
            }
            // ICU regex metacharacters that are literal in the supported glob syntax
            '.' | '+' | '(' | ')' | '{' | '}' | '|' | '^' | '$' | '\\' => {
                out.push('\\');
                out.push(c);
                i += 1;
            }
            // Escape double-quote for embedding in Seatbelt's quoted string
            '"' => {
                out.push_str("\\\"");
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }

    Ok(())
}

// ============================================================================
// Group resolution
// ============================================================================

/// Load policy from JSON string
pub fn load_policy(json: &str) -> Result<Policy> {
    serde_json::from_str(json)
        .map_err(|e| NonoError::ConfigParse(format!("Failed to parse policy.json: {}", e)))
}

/// Result of resolving policy groups
pub struct ResolvedGroups {
    /// Names of groups that were resolved (platform-matching only)
    pub names: Vec<String>,
    /// Whether unlink overrides should be applied after all paths are finalized.
    /// This is deferred because the caller may add more writable paths (e.g., from
    /// the profile's [filesystem] section or CLI flags) after group resolution.
    pub needs_unlink_overrides: bool,
    /// Expanded deny.access paths for post-resolution validation.
    /// On macOS these also generate platform_rules; on Linux they're
    /// validation-only since Landlock has no deny semantics.
    pub deny_paths: Vec<PathBuf>,
}

/// Resolve a list of group names into capability set entries and platform rules.
///
/// For each group:
/// - `allow.read` paths become `FsCapability` with `AccessMode::Read`
/// - `allow.write` paths become `FsCapability` with `AccessMode::Write`
/// - `allow.readwrite` paths become `FsCapability` with `AccessMode::ReadWrite`
/// - `deny.access` paths become platform rules (deny read data + deny write)
/// - `deny.unlink` becomes a platform rule
/// - `deny.commands` are added to the blocked commands list
/// - `symlink_pairs` become platform rules for non-canonical paths
///
/// Groups with a `platform` field that doesn't match the current OS are skipped.
/// Non-existent allow paths are skipped with a warning.
/// Non-existent deny paths still generate rules (defensive).
///
/// **Important**: If `resolved.needs_unlink_overrides` is true, the caller MUST call
/// `apply_unlink_overrides(caps)` after all writable paths have been added to the
/// capability set (including profile [filesystem] and CLI overrides).
pub fn resolve_groups(
    policy: &Policy,
    group_names: &[String],
    caps: &mut CapabilitySet,
) -> Result<ResolvedGroups> {
    let mut resolved_groups = Vec::new();
    let mut needs_unlink_overrides = false;
    let mut deny_paths = Vec::new();

    for name in group_names {
        let group = policy
            .groups
            .get(name.as_str())
            .ok_or_else(|| NonoError::ConfigParse(format!("Unknown policy group: '{}'", name)))?;

        if !group_matches_platform(group) {
            debug!(
                "Skipping group '{}' (platform {:?} != {})",
                name,
                group.platform,
                current_platform()
            );
            continue;
        }

        if resolve_single_group(name, group, caps, &mut deny_paths)? {
            needs_unlink_overrides = true;
        }
        resolved_groups.push(name.clone());
    }

    Ok(ResolvedGroups {
        names: resolved_groups,
        needs_unlink_overrides,
        deny_paths,
    })
}

/// Resolve a single group into capability set entries.
/// Returns true if unlink overrides were requested (to be deferred).
fn resolve_single_group(
    group_name: &str,
    group: &Group,
    caps: &mut CapabilitySet,
    deny_paths: &mut Vec<PathBuf>,
) -> Result<bool> {
    let source = CapabilitySource::Group(group_name.to_string());
    let mut needs_unlink_overrides = false;

    // Process allow operations
    if let Some(allow) = &group.allow {
        for path_str in &allow.read {
            add_fs_capability(group_name, path_str, AccessMode::Read, &source, caps)?;
        }
        for path_str in &allow.write {
            add_fs_capability(group_name, path_str, AccessMode::Write, &source, caps)?;
        }
        for path_str in &allow.readwrite {
            add_fs_capability(group_name, path_str, AccessMode::ReadWrite, &source, caps)?;
        }
    }

    // Process deny operations
    if let Some(deny) = &group.deny {
        for path_str in &deny.access {
            add_deny_access_rules(path_str, caps, deny_paths)?;
        }

        // Seatbelt-only: global unlink denial. Landlock handles file/directory
        // deletion via AccessFs flags in access_to_landlock() (RemoveFile + RemoveDir).
        if deny.unlink && cfg!(target_os = "macos") {
            caps.add_platform_rule("(deny file-write-unlink)")?;
        }

        if deny.unlink_override_for_user_writable {
            // Deferred: caller must call apply_unlink_overrides() after all writable
            // paths are finalized (profile [filesystem] + CLI overrides).
            needs_unlink_overrides = true;
        }

        for cmd in &deny.commands {
            caps.add_blocked_command(cmd.clone());
        }
    }

    // Process symlink pairs (Seatbelt-only: macOS symlink → target path handling)
    if cfg!(target_os = "macos")
        && let Some(pairs) = &group.symlink_pairs
    {
        for symlink in pairs.keys() {
            let expanded = expand_path(symlink)?;
            let escaped = escape_seatbelt_path(path_to_utf8(&expanded)?)?;
            caps.add_platform_rule(format!("(allow file-read* (subpath \"{}\"))", escaped))?;
        }
    }

    Ok(needs_unlink_overrides)
}

fn canonicalize_for_comparison(path: &Path) -> PathBuf {
    match path.canonicalize() {
        Ok(canonical) => canonical,
        Err(_) => path.to_path_buf(),
    }
}

/// Skip implicit Linux temp-root grants that would cover HOME.
///
/// Landlock cannot enforce deny paths beneath an allowed parent. When HOME is
/// nested under `/tmp` or `$TMPDIR`, the broad system temp grants from
/// `system_write_linux` would silently disable default deny rules such as
/// `~/.aws` and `~/.bash_history`. In that environment, fail secure by dropping
/// the broad system grant and requiring explicit user/profile grants instead.
fn should_skip_group_allow_path(group_name: &str, path: &Path) -> Result<bool> {
    if !cfg!(target_os = "linux") || group_name != "system_write_linux" || !path.is_dir() {
        return Ok(false);
    }

    let home = PathBuf::from(crate::config::validated_home()?);
    let home_raw_overlaps = home.starts_with(path);
    let home_canonical = canonicalize_for_comparison(&home);
    let path_canonical = canonicalize_for_comparison(path);
    let home_canonical_overlaps = home_canonical.starts_with(&path_canonical);

    if !home_raw_overlaps && !home_canonical_overlaps {
        return Ok(false);
    }

    warn!(
        "Skipping Linux system temp grant '{}' from group '{}' because HOME '{}' is nested \
         inside it. Landlock cannot enforce deny rules beneath an allowed parent.",
        path.display(),
        group_name,
        home.display()
    );
    Ok(true)
}

/// Add a filesystem capability from a group path, handling expansion and existence checks
fn add_fs_capability(
    group_name: &str,
    path_str: &str,
    mode: AccessMode,
    source: &CapabilitySource,
    caps: &mut CapabilitySet,
) -> Result<()> {
    let path = expand_path(path_str)?;

    if !path.exists() {
        debug!(
            "Group path '{}' (expanded to '{}') does not exist, skipping",
            path_str,
            path.display()
        );
        return Ok(());
    }

    if should_skip_group_allow_path(group_name, &path)? {
        return Ok(());
    }

    if path.is_dir() {
        match FsCapability::new_dir(&path, mode) {
            Ok(mut cap) => {
                cap.source = source.clone();
                caps.add_fs(cap);
            }
            Err(e) => {
                debug!("Could not add group directory {}: {}", path_str, e);
            }
        }
    } else {
        // Accepts regular files, character devices (/dev/urandom, /dev/null, etc.),
        // symlinks, and other non-directory paths — matching FsCapability::new_file()
        // which rejects only directories.
        match FsCapability::new_file(&path, mode) {
            Ok(mut cap) => {
                cap.source = source.clone();
                caps.add_fs(cap);
            }
            Err(e) => {
                debug!("Could not add group file {}: {}", path_str, e);
            }
        }
    }

    Ok(())
}

/// Resolve symlinks in parent directories when the leaf path does not exist.
///
/// `path.canonicalize()` fails when the leaf is absent (e.g. a socket that
/// hasn't been created yet). This helper walks upward until it finds an
/// existing ancestor, canonicalizes it, then re-appends the non-existent
/// suffix components. Returns `Ok(None)` when no symlinks are found in
/// parents (resolved path equals the original).
///
/// Example on macOS:
/// - requested path: `/var/run/future.sock`
/// - `/future.sock` doesn't exist, but `/var/run` does
/// - `/var/run` canonicalizes to `/private/var/run`
/// - result: `Some("/private/var/run/future.sock")`
fn resolve_parent_symlinks(path: &Path) -> Result<Option<PathBuf>> {
    let mut suffix = Vec::new();
    let mut cur = path;

    loop {
        if cur.exists() {
            break;
        }
        let name = cur.file_name().ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "cannot resolve parent symlinks for {}",
                path.display()
            ))
        })?;
        suffix.push(name.to_os_string());
        cur = cur.parent().ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "cannot resolve parent symlinks for {}",
                path.display()
            ))
        })?;
    }

    let mut resolved = cur
        .canonicalize()
        .map_err(|e| NonoError::ConfigParse(format!("canonicalize {}: {}", cur.display(), e)))?;
    for part in suffix.iter().rev() {
        resolved.push(part);
    }

    Ok((resolved != path).then_some(resolved))
}

/// Applies deny rules for a glob pattern.
///
/// Expands the pattern against the filesystem at sandbox start and calls
/// [`add_deny_access_rules`] for each match (both platforms).
///
/// On macOS, also emits a Seatbelt `(regex …)` deny rule so files created after
/// sandbox start are covered at the kernel level. The literal path prefix is
/// canonicalized before generating the regex so it matches the kernel's view.
///
/// On Linux, always warns that coverage is build-time only (Landlock has no
/// deny semantics, so matches created after sandbox start are never covered —
/// this holds regardless of whether other matches already existed at start).
pub(crate) fn add_glob_deny_rules(
    pattern: &str,
    caps: &mut CapabilitySet,
    deny_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    let expanded = expand_glob_deny_paths(pattern)?;
    for path in expanded {
        add_deny_access_rules(path_to_utf8(&path)?, caps, deny_paths)?;
    }

    #[cfg(target_os = "linux")]
    warn!(
        "Glob deny {pattern:?}: Landlock has no deny semantics, so this pattern is only \
         enforced against paths that existed at sandbox start — files matching it created \
         afterward will NOT be denied. Scope deny globs to paths that already exist, or \
         enable capability_elevation for runtime enforcement."
    );

    #[cfg(target_os = "macos")]
    {
        // Canonicalize the literal prefix so the regex matches kernel-resolved paths.
        // The prefix directory may not exist yet (denying a path before the sandboxed
        // process creates it is the normal use case for this feature) — plain
        // `canonicalize()` fails in that case, so fall back to resolving symlinks in
        // the nearest existing ancestor instead of using the raw, unresolved prefix.
        // Skipping that fallback would silently defeat the deny on macOS, where common
        // roots like /tmp, /etc, and /var are themselves symlinks into /private.
        let star = pattern.find('*').unwrap_or(pattern.len());
        let prefix_end = pattern[..star].rfind('/').map(|i| i + 1).unwrap_or(0);
        let (raw_prefix, glob_suffix) = pattern.split_at(prefix_end);
        let raw_prefix_path = Path::new(raw_prefix.trim_end_matches('/'));
        let canonical_prefix = match raw_prefix_path.canonicalize() {
            Ok(resolved) => resolved,
            Err(_) => resolve_parent_symlinks(raw_prefix_path)?
                .unwrap_or_else(|| raw_prefix_path.to_path_buf()),
        };
        let prefix_str = format!("{}/", canonical_prefix.display());
        let re = glob_to_seatbelt_regex_with_literal_prefix(&prefix_str, glob_suffix)?;
        caps.add_platform_rule(format!("(allow file-read-metadata (regex #\"{re}\"))"))?;
        caps.add_platform_rule(format!("(deny file-read-data (regex #\"{re}\"))"))?;
        caps.add_platform_rule(format!("(deny process-exec* (regex #\"{re}\"))"))?;
        caps.add_platform_rule(format!("(deny file-map-executable (regex #\"{re}\"))"))?;
        caps.add_platform_rule(format!("(deny file-write* (regex #\"{re}\"))"))?;
        // Unix socket connect(2) is mediated as network-outbound, not file I/O.
        caps.add_platform_rule(format!("(deny network-outbound (regex #\"{re}\"))"))?;
    }

    Ok(())
}

/// Add deny.access rules, collecting the expanded path for validation.
///
/// On macOS, generates Seatbelt platform rules:
/// - `(allow file-read-metadata ...)` — programs can stat/check existence
/// - `(deny file-read-data ...)` — deny reading content
/// - `(deny file-write* ...)` — deny writing
/// - `(deny network-outbound ...)` — blocks Unix socket connections, recursively
///   when the denied target is a directory
///
/// On Linux, deny paths are collected for overlap validation only —
/// Landlock has no deny semantics so platform rules would be ignored.
///
/// Uses `subpath` for directories, `literal` for files.
/// For non-existent paths, defaults to `subpath` (defensive).
///
/// Both the original and the kernel-resolved (canonical) path receive deny
/// rules so Seatbelt matches regardless of which form the kernel sees.
/// When the leaf does not yet exist (e.g. a future socket), parent symlinks
/// are resolved via `resolve_parent_symlinks` so the derived canonical path
/// is also covered.
pub(crate) fn add_deny_access_rules(
    path_str: &str,
    caps: &mut CapabilitySet,
    deny_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    let path = expand_path(path_str)?;
    deny_paths.push(path.clone());

    // Canonicalize to resolve symlinks anywhere in the path (the deny target
    // itself, or any parent directory such as /var -> /private/var on macOS).
    // Seatbelt operates on kernel-resolved paths, so deny rules must use
    // the canonical form. We also keep the original to cover both forms.
    let canonical = path.canonicalize().ok();
    if let Some(ref canonical) = canonical
        && *canonical != path
    {
        if should_skip_resolved_deny_target(canonical) {
            debug!(
                "Skipping deny canonical path '{}' (Nix store immutable symlink target of '{}')",
                canonical.display(),
                path.display(),
            );
        } else {
            deny_paths.push(canonical.clone());
        }
    }

    // When the full path doesn't exist yet (canonicalize failed), resolve
    // symlinks in parent directories so the derived canonical path is still
    // covered — important for sockets that are created after sandbox_init.
    let parent_resolved = if canonical.is_none() {
        match resolve_parent_symlinks(&path) {
            Ok(resolved) => resolved,
            Err(e) => {
                debug!(
                    "Skipping parent-symlink resolution for {}: {}",
                    path.display(),
                    e
                );
                None
            }
        }
    } else {
        None
    };
    if let Some(ref resolved) = parent_resolved {
        deny_paths.push(resolved.clone());
    }

    // Seatbelt deny rules only apply on macOS.
    if cfg!(target_os = "macos") {
        // Emit deny rules for the original path
        emit_macos_deny_rules_for_path(&path, caps)?;

        // Emit deny rules for the canonical path too (covers parent symlinks on existing paths)
        if let Some(ref canonical) = canonical
            && *canonical != path
            && let Err(e) = emit_macos_deny_rules_for_path(canonical, caps)
        {
            warn!(
                "Skipping canonical deny rules for {}: {}",
                canonical.display(),
                e
            );
        }

        // Emit deny rules for the parent-resolved path (covers non-existent paths
        // whose parents contain symlinks, e.g. /var/run/future.sock -> /private/var/run/future.sock)
        if let Some(ref resolved) = parent_resolved
            && let Err(e) = emit_macos_deny_rules_for_path(resolved, caps)
        {
            warn!(
                "Skipping parent-resolved deny rules for {}: {}",
                resolved.display(),
                e
            );
        }
    }

    Ok(())
}

/// Emit macOS Seatbelt denials for file operations and Unix-socket connects.
///
/// Seatbelt treats `connect(2)` to an AF_UNIX pathname as `network-outbound`,
/// not file I/O. Directory filesystem denials are recursive, so the matching
/// network denial must also use `subpath`; an exact `path` rule on the
/// directory does not cover sockets below it. Non-existent targets retain the
/// existing fail-secure directory interpretation. Existing non-directories,
/// including socket nodes, use exact file and network paths.
pub(crate) fn emit_macos_deny_rules_for_path(path: &Path, caps: &mut CapabilitySet) -> Result<()> {
    let escaped = escape_seatbelt_path(path_to_utf8(path)?)?;
    let is_existing_leaf = path.exists() && !path.is_dir();
    let file_filter = if is_existing_leaf {
        format!("literal \"{}\"", escaped)
    } else {
        format!("subpath \"{}\"", escaped)
    };
    let network_filter = if is_existing_leaf {
        format!("path \"{}\"", escaped)
    } else {
        format!("subpath \"{}\"", escaped)
    };

    caps.add_platform_rule(format!("(allow file-read-metadata ({}))", file_filter))?;
    caps.add_platform_rule(format!("(deny file-read-data ({}))", file_filter))?;
    // A denied read must not stay executable or mappable.
    caps.add_platform_rule(format!("(deny process-exec* ({}))", file_filter))?;
    caps.add_platform_rule(format!("(deny file-map-executable ({}))", file_filter))?;
    caps.add_platform_rule(format!("(deny file-write* ({}))", file_filter))?;
    caps.add_platform_rule(format!("(deny network-outbound ({}))", network_filter))?;
    Ok(())
}

/// Resolved deny paths together with the `filesystem.bypass_protection` paths
/// that punch through them.
///
/// SECURITY: a filesystem grant supplies access but never defeats a covering
/// deny; only a bypass covering the same path does. The surviving deny list
/// read without these bypasses reports a bypassed path as denied while the
/// sandbox allows it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedBypass {
    pub path: PathBuf,
    pub access: AccessMode,
    /// Whether Seatbelt reopened a literal file rather than a subtree.
    #[serde(default = "AppliedBypass::literal_by_default")]
    pub is_file: bool,
    /// Deny rules removed from bookkeeping by this bypass. Seatbelt still
    /// enforces them for access modes the bypass did not reopen.
    pub removed_denies: Vec<PathBuf>,
}

impl AppliedBypass {
    // Older state files do not record filter shape. Never infer a subtree
    // exception from the filesystem's current (potentially changed) type.
    fn literal_by_default() -> bool {
        true
    }
}

#[derive(Debug, Clone)]
pub struct EffectiveDenyPolicy {
    deny_paths: Vec<PathBuf>,
    bypass_paths: Vec<PathBuf>,
    bypasses: Vec<AppliedBypass>,
}

impl EffectiveDenyPolicy {
    /// Snapshot the outer keychain filesystem restrictions for mediated children.
    ///
    /// These are denies with mode-specific holes, never new grants. Consequently
    /// a broad command grant cannot defeat them, and a bypass cannot give a
    /// command access it did not request. Unrelated delegated credentials remain
    /// governed by the command policy. Build once at runtime preparation, not
    /// after an untrusted child has had an opportunity to change symlinks.
    #[cfg(target_os = "macos")]
    pub(crate) fn keychain_child_deny_rules(&self) -> Result<Vec<String>> {
        let mut roots = Vec::new();
        for root in [
            expand_path("~/Library/Keychains")?,
            PathBuf::from("/Library/Keychains"),
        ] {
            if let Some(resolved) = resolve_parent_symlinks(&root)? {
                roots.push(resolved);
            }
            roots.push(root);
        }

        let filter = |path: &Path, is_file: bool| -> Result<String> {
            let kind = if is_file { "literal" } else { "subpath" };
            Ok(format!(
                "({kind} \"{}\")",
                escape_seatbelt_path(path_to_utf8(path)?)?
            ))
        };

        let mut protected_paths = Vec::new();
        for deny in &self.deny_paths {
            for root in &roots {
                // Intersect an outer deny with the keychain subtree, so a deny
                // on HOME does not suppress unrelated command-only grants.
                let path = if deny.starts_with(root) {
                    deny
                } else if root.starts_with(deny) {
                    root
                } else {
                    continue;
                };
                protected_paths.push(path.clone());
                // An explicitly denied DB may itself be a symlink outside the
                // keychain directory. Carry its already-denied target too.
                if let Some(resolved) = resolve_parent_symlinks(path)?
                    && self
                        .deny_paths
                        .iter()
                        .any(|deny| resolved.starts_with(deny))
                {
                    protected_paths.push(resolved);
                }
            }
        }
        protected_paths.sort_unstable();
        protected_paths.dedup();
        let mut rules = Vec::new();
        for path in &protected_paths {
            for (access, operation) in [
                (AccessMode::Read, "file-read-data"),
                (AccessMode::Write, "file-write*"),
            ] {
                let mut conditions = vec![filter(path, false)?];
                for bypass in &self.bypasses {
                    if bypass.access.contains(access)
                        && (bypass.path.starts_with(path) || path.starts_with(&bypass.path))
                    {
                        conditions.push(format!(
                            "(require-not {})",
                            filter(&bypass.path, bypass.is_file)?
                        ));
                    }
                }
                rules.push(format!(
                    "(deny {operation} (require-all {}))",
                    conditions.join(" ")
                ));
            }
        }
        rules.sort_unstable();
        rules.dedup();
        Ok(rules)
    }

    /// Build from deny paths left standing after `apply_deny_overrides` and the
    /// bypass paths that were applied to them.
    ///
    /// `apply_deny_overrides` already records both the given and resolved forms
    /// of each bypass. Do not resolve them again: a symlink may have changed
    /// since launch, and that must not create new bypass authority.
    ///
    /// Deny paths are stored exactly as given, never resolved here: the caller's
    /// list is authoritative. `add_deny_access_rules` already pushes every form
    /// it emits a rule for, and deliberately omits the resolved form of a Nix
    /// store target, so resolving here would report denies the sandbox does not
    /// enforce.
    #[must_use]
    pub fn from_applied_bypasses(deny_paths: &[PathBuf], bypasses: &[AppliedBypass]) -> Self {
        let mut deny_paths = deny_paths.to_vec();
        if cfg!(target_os = "macos") {
            deny_paths.extend(
                bypasses
                    .iter()
                    .flat_map(|bypass| bypass.removed_denies.iter().cloned()),
            );
        }
        deny_paths.sort_unstable();
        deny_paths.dedup();

        let mut bypass_paths: Vec<PathBuf> =
            bypasses.iter().map(|bypass| bypass.path.clone()).collect();
        bypass_paths.sort_unstable();
        bypass_paths.dedup();

        Self {
            deny_paths,
            bypass_paths,
            bypasses: bypasses.to_vec(),
        }
    }

    #[cfg(test)]
    pub fn new(deny_paths: &[PathBuf], bypass_paths: &[PathBuf]) -> Self {
        let bypasses: Vec<AppliedBypass> = bypass_paths
            .iter()
            .flat_map(|path| {
                [path.clone(), nono::try_canonicalize(path)]
                    .into_iter()
                    .map(|path| AppliedBypass {
                        path: path.clone(),
                        access: AccessMode::ReadWrite,
                        is_file: path.is_file(),
                        removed_denies: Vec::new(),
                    })
            })
            .collect();
        Self::from_applied_bypasses(deny_paths, &bypasses)
    }

    /// This policy with `extra` bypasses applied on top, for a mediated
    /// command whose own policy lifts a deny the agent keeps. The deny paths
    /// are unchanged, so `extra` reopens only the modes it records.
    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn with_additional_bypasses(&self, extra: &[AppliedBypass]) -> Self {
        let mut bypasses = self.bypasses.clone();
        bypasses.extend_from_slice(extra);
        let mut bypass_paths = self.bypass_paths.clone();
        bypass_paths.extend(extra.iter().map(|bypass| bypass.path.clone()));
        bypass_paths.sort_unstable();
        bypass_paths.dedup();
        Self {
            deny_paths: self.deny_paths.clone(),
            bypass_paths,
            bypasses,
        }
    }

    /// The bypass paths, in both their given and their resolved forms.
    #[must_use]
    pub fn bypass_paths(&self) -> &[PathBuf] {
        &self.bypass_paths
    }

    /// Whether `path` sits under a deny rule that no bypass reopens.
    #[cfg(test)]
    #[must_use]
    pub fn is_effectively_denied(&self, path: &Path) -> bool {
        self.matching_deny(path).is_some()
    }

    /// The most specific deny rule covering `path`, or `None` when no deny
    /// covers it or a bypass reopens it.
    ///
    /// The path is matched in both its given and its resolved form, so a query
    /// naming one side of a symlink meets the rule installed for the other;
    /// resolution walks existing ancestors so a leaf that does not exist yet
    /// (the create-file case) compares like the rules installed at launch.
    /// Comparison is by path component (`Path::starts_with`), never by string
    /// prefix, so a deny on `/home/user` does not cover `/home/username`.
    #[cfg(test)]
    #[must_use]
    pub fn matching_deny(&self, path: &Path) -> Option<&PathBuf> {
        self.matching_deny_for_access(path, AccessMode::ReadWrite)
    }

    /// Match a deny unless the applied bypass grants every requested mode.
    #[must_use]
    pub fn matching_deny_for_access(&self, path: &Path, requested: AccessMode) -> Option<&PathBuf> {
        let resolved = nono::try_canonicalize(path);
        let covers = |rule: &Path| path.starts_with(rule) || resolved.starts_with(rule);

        let bypass_has_read = self
            .bypasses
            .iter()
            .any(|bypass| covers(&bypass.path) && bypass.access.contains(AccessMode::Read));
        let bypass_has_write = self
            .bypasses
            .iter()
            .any(|bypass| covers(&bypass.path) && bypass.access.contains(AccessMode::Write));
        if (requested == AccessMode::Read || bypass_has_write)
            && (requested == AccessMode::Write || bypass_has_read)
        {
            return None;
        }
        self.deny_paths
            .iter()
            .filter(|deny| covers(deny))
            .max_by_key(|deny| deny.as_os_str().len())
    }
}

/// Mach services that broker Keychain access. The library's macOS profile denies
/// all of them unconditionally; an authorized grant re-allows them here.
const KEYCHAIN_MACH_SERVICES: [&str; 5] = [
    // Legacy keychain daemons (macOS < 13).
    "com.apple.SecurityServer",
    "com.apple.securityd",
    // Modern keychain daemon (macOS 13 Ventura+); legacy SecKeychain APIs route here.
    "com.apple.security.keychaind",
    // Modern security daemon: SecItem ("Data Protection") and iCloud Keychain.
    "com.apple.secd",
    // Authorization-dialog agent, which can return a credential on the process's behalf.
    "com.apple.security.agent",
];

/// The user's keychain DB files, derived from `$HOME`; empty when it is unset.
pub(crate) fn macos_user_keychain_dbs() -> Vec<PathBuf> {
    std::env::var("HOME")
        .ok()
        .map(|home| {
            vec![
                Path::new(&home).join("Library/Keychains/login.keychain-db"),
                Path::new(&home).join("Library/Keychains/metadata.keychain-db"),
            ]
        })
        .unwrap_or_default()
}

/// The keychain DB files a keychain exception can authorize: the user's and
/// the system's.
fn macos_keychain_db_candidates() -> Vec<PathBuf> {
    let mut dbs = macos_user_keychain_dbs();
    dbs.extend([
        PathBuf::from("/Library/Keychains/login.keychain-db"),
        PathBuf::from("/Library/Keychains/metadata.keychain-db"),
    ]);
    dbs
}

/// Add a narrow macOS exception for authorized keychain DB grants.
///
/// This keeps broad keychain deny groups active while allowing only the exact
/// file capability intended by a profile or CLI flag, plus the backing
/// SQLite/WAL/SHM files the Security framework actually touches under
/// `~/Library/Keychains/<UUID>/...`, and the Mach services that broker keychain
/// reads.
///
/// SECURITY: a grant alone is not authorization. These rules are emitted after
/// the `deny_keychains_macos` rules and win under Seatbelt's last-matching-rule
/// semantics, so emitting them for a bare `--read-file` would let a grant
/// silently defeat a deny that `nono why` still reports as blocking. A covering
/// deny must additionally be lifted by `filesystem.bypass_protection`.
pub fn apply_macos_keychain_db_exception(
    caps: &mut CapabilitySet,
    deny_policy: &EffectiveDenyPolicy,
) {
    if !cfg!(target_os = "macos") {
        return;
    }

    let all_keychain_dbs = macos_keychain_db_candidates();
    let is_keychain_db = |path: &Path| -> bool { all_keychain_dbs.iter().any(|db| path == db) };

    let merge_access = |existing: &mut AccessMode, next: AccessMode| {
        *existing = match (*existing, next) {
            (AccessMode::ReadWrite, _) | (_, AccessMode::ReadWrite) => AccessMode::ReadWrite,
            (AccessMode::Read, AccessMode::Write) | (AccessMode::Write, AccessMode::Read) => {
                AccessMode::ReadWrite
            }
            (mode, _) => mode,
        };
    };

    // A grant only authorizes the exception when no deny still covers it. Both
    // the original and the resolved form must clear the check, so a symlink
    // pointing at a denied keychain cannot launder the grant.
    let authorized = |cap: &FsCapability| -> bool {
        deny_policy
            .matching_deny_for_access(&cap.resolved, cap.access)
            .is_none()
            && deny_policy
                .matching_deny_for_access(&cap.original, cap.access)
                .is_none()
    };

    let mut explicit_paths: HashMap<PathBuf, AccessMode> = HashMap::new();
    let mut keychain_roots: HashMap<PathBuf, AccessMode> = HashMap::new();
    let mut mach_authorized = false;

    // Only user-intent grants trigger the exception. Group-sourced caps must not
    // emit specific-op allows — they land after the deny_keychains_macos rules
    // and would win under Seatbelt last-rule-wins, reopening the keychain.
    for cap in caps
        .fs_capabilities()
        .iter()
        .filter(|cap| cap.source.is_user_intent())
    {
        if !cap.is_file {
            // A directory grant covering a keychain DB (e.g. ~/Library/Keychains)
            // gets its file rules from the ordinary allow emission; it only needs
            // to be recognized here so the Mach services can be unlocked.
            if all_keychain_dbs.iter().any(|db| {
                (db.starts_with(&cap.resolved) || db.starts_with(&cap.original))
                    && deny_policy
                        .matching_deny_for_access(db, cap.access)
                        .is_none()
            }) {
                mach_authorized = true;
            }
            continue;
        }

        if !is_keychain_db(&cap.resolved) && !is_keychain_db(&cap.original) {
            continue;
        }

        if !authorized(cap) {
            continue;
        }

        mach_authorized = true;

        explicit_paths
            .entry(cap.resolved.clone())
            .and_modify(|mode| merge_access(mode, cap.access))
            .or_insert(cap.access);

        if let Some(root) = cap.resolved.parent() {
            keychain_roots
                .entry(root.to_path_buf())
                .and_modify(|mode| merge_access(mode, cap.access))
                .or_insert(cap.access);
        }
    }

    let mut allow_rules = Vec::new();

    // Mach IPC to the keychain daemons cannot be split by access mode — securityd
    // brokers the whole keychain over one service — so an authorized grant unlocks
    // the services regardless of the mode it requested. Without an authorized
    // grant the library's unconditional denies stand.
    if mach_authorized {
        for service in KEYCHAIN_MACH_SERVICES {
            allow_rules.push(format!("(allow mach-lookup (global-name \"{service}\"))"));
        }
    }

    for (path, access) in explicit_paths {
        let path_str = match path_to_utf8(&path) {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    "Skipping keychain DB exception for {}: {}",
                    path.display(),
                    e
                );
                continue;
            }
        };
        let escaped = match escape_seatbelt_path(path_str) {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "Skipping keychain DB exception for {}: {}",
                    path.display(),
                    e
                );
                continue;
            }
        };
        let filter = format!("literal \"{}\"", escaped);
        // Emit specific ops (file-read-data, file-write-data) in addition to the
        // wildcards. In Apple's Seatbelt evaluator, a wildcard-op allow does not
        // override an earlier specific-op deny on an overlapping path (the broad
        // `deny_keychains_macos` group emits `(deny file-read-data (subpath ...))`).
        // Emitting the specific op with a literal path ensures the override wins.
        match access {
            AccessMode::Read => {
                allow_rules.push(format!("(allow file-read-data ({}))", filter));
                allow_rules.push(format!("(allow file-read* ({}))", filter));
            }
            AccessMode::Write => {
                allow_rules.push(format!("(allow file-write-data ({}))", filter));
                allow_rules.push(format!("(allow file-write* ({}))", filter));
            }
            AccessMode::ReadWrite => {
                allow_rules.push(format!("(allow file-read-data ({}))", filter));
                allow_rules.push(format!("(allow file-read* ({}))", filter));
                allow_rules.push(format!("(allow file-write-data ({}))", filter));
                allow_rules.push(format!("(allow file-write* ({}))", filter));
            }
        }

        // The Security framework saves a keychain by writing
        // `<db>.sb-XXXXXXXX-XXXXXX` and renaming it over the DB. Allow that
        // temp file for a write grant, as a regular file only, so it cannot be
        // a symlink or hard link renamed over the DB.
        if access.contains(AccessMode::Write) {
            let escaped_regex = match escape_seatbelt_regex_path(path_str) {
                Ok(v) => v,
                Err(e) => {
                    warn!(
                        "Skipping keychain save exception for {}: {}",
                        path.display(),
                        e
                    );
                    continue;
                }
            };
            let temp = format!(
                r#"require-all (regex #"^{}\.sb-[0-9A-Za-z]+-[0-9A-Za-z]+$") (vnode-type REGULAR-FILE)"#,
                escaped_regex
            );
            if access.contains(AccessMode::Read) {
                allow_rules.push(format!("(allow file-read-data ({temp}))"));
                allow_rules.push(format!("(allow file-read* ({temp}))"));
            }
            allow_rules.push(format!("(allow file-write-data ({temp}))"));
            allow_rules.push(format!("(allow file-write* ({temp}))"));
        }
    }

    // SECURITY: a write grant on a keychain DB also permits unlinking it, so
    // without these the process could put a symlink or hard link where the
    // DB was (or alias the DB elsewhere) and redirect every later unsandboxed
    // keychain save into a file it can read. Emitted after every allow so
    // they win under last-matching-rule.
    let mut hardening_rules = Vec::new();

    for (root, access) in keychain_roots {
        let root_str = match path_to_utf8(&root) {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    "Skipping keychain runtime exception for {}: {}",
                    root.display(),
                    e
                );
                continue;
            }
        };
        let escaped_root = match escape_seatbelt_regex_path(root_str) {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "Skipping keychain runtime exception for {}: {}",
                    root.display(),
                    e
                );
                continue;
            }
        };
        let filters = [
            format!(r#"regex #"^{}/\.fl[0-9A-Fa-f]+$""#, escaped_root),
            format!(
                r#"regex #"^{}/[^/]+/(?:[^/]+\.db(?:-(?:wal|shm))?|user\.kb)$""#,
                escaped_root
            ),
        ];

        if access.contains(AccessMode::Write) {
            match escape_seatbelt_path(root_str) {
                Ok(escaped) => {
                    hardening_rules.push(format!("(deny file-link (subpath \"{escaped}\"))"));
                    hardening_rules.push(format!(
                        "(deny file-write-create (require-all (subpath \"{escaped}\") \
                         (require-not (vnode-type REGULAR-FILE))))"
                    ));
                }
                Err(e) => {
                    // The root is a prefix of a DB path that escaped above, so
                    // this is unreachable in practice; still never emit a
                    // root's write exception without its hardening.
                    warn!(
                        "Skipping keychain runtime exception for {}: {}",
                        root.display(),
                        e
                    );
                    continue;
                }
            }
        }

        // See comment above: emit specific ops alongside wildcards so they override
        // the specific-op denies from deny_keychains_macos.
        for filter in filters {
            match access {
                AccessMode::Read => {
                    allow_rules.push(format!("(allow file-read-data ({}))", filter));
                    allow_rules.push(format!("(allow file-read* ({}))", filter));
                }
                AccessMode::Write => {
                    allow_rules.push(format!("(allow file-write-data ({}))", filter));
                    allow_rules.push(format!("(allow file-write* ({}))", filter));
                }
                AccessMode::ReadWrite => {
                    allow_rules.push(format!("(allow file-read-data ({}))", filter));
                    allow_rules.push(format!("(allow file-read* ({}))", filter));
                    allow_rules.push(format!("(allow file-write-data ({}))", filter));
                    allow_rules.push(format!("(allow file-write* ({}))", filter));
                }
            }
        }
    }

    allow_rules.sort_unstable();
    hardening_rules.sort_unstable();
    hardening_rules.dedup();

    for rule in allow_rules.into_iter().chain(hardening_rules) {
        if let Err(e) = caps.add_platform_rule(rule) {
            warn!("Failed to add keychain DB exception rule: {}", e);
        }
    }
}

/// Reopen only the intersection of a bypass and explicit socket grants.
#[cfg(target_os = "macos")]
fn emit_macos_socket_bypass_rules(
    caps: &mut CapabilitySet,
    canonical: &Path,
    expanded: &Path,
    is_file: bool,
) -> Result<()> {
    #[derive(Clone, Copy)]
    enum Filter {
        Path,
        Children,
        Subtree,
    }

    let socket_caps = caps.unix_socket_capabilities().to_vec();
    for cap in socket_caps.iter().filter(|cap| cap.source.is_user_intent()) {
        let Some((filter, mut paths)) =
            socket_bypass_intersection(cap, canonical, expanded, is_file)
        else {
            continue;
        };
        paths.sort_unstable();
        paths.dedup();

        for path in paths {
            let path = path_to_utf8(&path)?;
            let filter = match filter {
                Filter::Path => format!("path \"{}\"", escape_seatbelt_path(path)?),
                Filter::Children => {
                    format!("regex #\"^{}/[^/]+$\"", escape_seatbelt_regex_path(path)?)
                }
                Filter::Subtree => format!("subpath \"{}\"", escape_seatbelt_path(path)?),
            };
            caps.add_platform_rule(format!("(allow network-outbound ({}))", filter))?;
            if cap.mode.permits_bind() {
                caps.add_platform_rule(format!("(allow network-bind ({}))", filter))?;
            }
        }
    }

    fn socket_bypass_intersection(
        cap: &UnixSocketCapability,
        canonical: &Path,
        expanded: &Path,
        is_file: bool,
    ) -> Option<(Filter, Vec<PathBuf>)> {
        if is_file {
            return cap.covers(canonical).then(|| {
                (
                    Filter::Path,
                    vec![canonical.to_path_buf(), expanded.to_path_buf()],
                )
            });
        }

        match cap.scope {
            SocketScope::File if cap.resolved.starts_with(canonical) => Some((
                Filter::Path,
                vec![cap.resolved.clone(), cap.original.clone()],
            )),
            SocketScope::DirChildren if cap.resolved.starts_with(canonical) => Some((
                Filter::Children,
                vec![cap.resolved.clone(), cap.original.clone()],
            )),
            SocketScope::DirSubtree if cap.resolved.starts_with(canonical) => Some((
                Filter::Subtree,
                vec![cap.resolved.clone(), cap.original.clone()],
            )),
            SocketScope::DirSubtree if canonical.starts_with(&cap.resolved) => Some((
                Filter::Subtree,
                vec![canonical.to_path_buf(), expanded.to_path_buf()],
            )),
            _ => None,
        }
    }

    Ok(())
}

/// Seatbelt hole shape for one bypass path.
///
/// Non-directories stay exact: regular files, pathname sockets, and missing
/// paths. `Path::is_file()` is false for sockets, so this uses `!is_dir()`.
///
/// A directory stays exact when a user-intent exact-file grant names that
/// path and no directory grant names that same path. `allow_file` stores a
/// directory used as a lock file with `is_file: true`. A directory grant of
/// the bypass path itself still opens `subpath`. A parent directory grant
/// does not widen an exact-file bypass. The grant may name either the
/// canonical path or the expanded symlink path.
fn bypass_hole_is_literal(caps: &CapabilitySet, canonical: &Path, expanded: &Path) -> bool {
    if !canonical.is_dir() {
        return true;
    }
    let mut saw_exact_file = false;
    let mut saw_directory_grant = false;
    for cap in caps.fs_capabilities() {
        if !cap.source.is_user_intent() {
            continue;
        }
        let names_bypass = cap.resolved == canonical
            || cap.original == canonical
            || cap.resolved == expanded
            || cap.original == expanded;
        if !names_bypass {
            continue;
        }
        if cap.is_file {
            saw_exact_file = true;
        } else {
            saw_directory_grant = true;
        }
    }
    saw_exact_file && !saw_directory_grant
}

/// True when `deny` is covered by this bypass and should leave `deny_paths`.
///
/// A subtree hole covers the bypass path and its descendants. A literal hole
/// covers only the bypass path, so a child `filesystem.deny` stays in force.
fn bypass_removes_deny(deny: &Path, canonical: &Path, expanded: &Path, literal: bool) -> bool {
    if literal {
        return deny == canonical || deny == expanded;
    }
    deny.starts_with(canonical) || deny.starts_with(expanded)
}

/// Apply deny overrides for specific paths, punching targeted holes through deny groups.
///
/// For each override path:
/// 1. Expands `~`
/// 2. On macOS: emits Seatbelt allow rules more specific than the deny rules
/// 3. Removes the path from `deny_paths` so Linux `validate_deny_overlaps` passes
/// 4. Warns to stderr for each override applied (security relaxation must be visible)
///
/// The override path must also have an explicit filesystem or Unix socket grant.
/// `--bypass-protection` only removes the deny; it does not implicitly grant access.
///
/// Returns every applied path form (canonical and, when it differs, the
/// expanded symlink path), its permitted access mode, and any deny entries
/// removed from bookkeeping. Callers need these alongside the surviving
/// `deny_paths`: a child bypass leaves a parent deny standing, while an exact
/// bypass removes its deny entry even though Seatbelt still enforces the
/// unbypassed access modes — see [`EffectiveDenyPolicy`].
pub fn apply_deny_overrides(
    overrides: &[std::path::PathBuf],
    deny_paths: &mut Vec<PathBuf>,
    caps: &mut CapabilitySet,
) -> Result<Vec<AppliedBypass>> {
    let mut resolved_overrides = Vec::with_capacity(overrides.len());
    if overrides.is_empty() {
        return Ok(resolved_overrides);
    }

    for override_path in overrides {
        // Expand ~ in the override path
        let path_str = override_path.to_str().ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "Override path contains non-UTF-8 bytes: {}",
                override_path.display()
            ))
        })?;
        let expanded = expand_path(path_str)?;

        // Canonicalize if the path exists, otherwise use the expanded form
        let canonical = if expanded.exists() {
            expanded.canonicalize().map_err(|e| {
                NonoError::ConfigParse(format!(
                    "Failed to canonicalize override path {}: {}",
                    expanded.display(),
                    e
                ))
            })?
        } else {
            expanded.clone()
        };

        // Verify the override path is actually granted via explicit user intent
        // (CLI flags or profile filesystem/policy config), not just covered by a
        // system or group grant. Without this, a deny override under /tmp would
        // silently pass because system_write_macos grants /var/folders, creating
        // an unintended permission grant.
        //
        // Compute the union of access modes across ALL matching user-intent grants.
        // This runs before deduplicate() which merges complementary Read + Write
        // grants into ReadWrite, so we must aggregate here to avoid emitting
        // Seatbelt allow rules for only the first grant's access mode.
        let mut grant_has_read = false;
        let mut grant_has_write = false;
        for cap in caps.fs_capabilities() {
            if !cap.source.is_user_intent() {
                continue;
            }
            let covers = if cap.is_file {
                cap.resolved == canonical
            } else {
                canonical.starts_with(&cap.resolved)
            };
            if covers {
                match cap.access {
                    AccessMode::Read => grant_has_read = true,
                    AccessMode::Write => grant_has_write = true,
                    AccessMode::ReadWrite => {
                        grant_has_read = true;
                        grant_has_write = true;
                    }
                }
            }
        }
        if !grant_has_read && !grant_has_write {
            return Err(NonoError::SandboxInit(format!(
                "bypass_protection '{}' has no matching grant. \
                 Add a filesystem or Unix socket grant for this path.",
                override_path.display(),
            )));
        }

        // Warn about the security relaxation
        info!(
            "bypass_protection relaxing deny rule for '{}'",
            canonical.display()
        );

        let is_file = bypass_hole_is_literal(caps, &canonical, &expanded);

        // On macOS: emit Seatbelt allow rules to punch through deny.
        // Only emit rules matching the effective access mode from the union
        // of all covering grants to preserve least-privilege.
        #[cfg(target_os = "macos")]
        {
            // Emit allow rules for both the canonical path and the original
            // expanded path (if it differs, e.g. symlink). This mirrors
            // add_deny_access_rules which denies both the symlink and target.
            let mut override_paths = vec![canonical.clone()];
            if expanded != canonical {
                override_paths.push(expanded.clone());
            }

            for op in &override_paths {
                let path_utf8 = path_to_utf8(op)?;
                let escaped = escape_seatbelt_path(path_utf8)?;

                let filter = if is_file {
                    format!("literal \"{}\"", escaped)
                } else {
                    format!("subpath \"{}\"", escaped)
                };

                if grant_has_read {
                    caps.add_platform_rule(format!("(allow file-read-data ({}))", filter))?;
                    caps.add_platform_rule(format!("(allow process-exec* ({}))", filter))?;
                    caps.add_platform_rule(format!("(allow file-map-executable ({}))", filter))?;
                }
                if grant_has_write {
                    caps.add_platform_rule(format!("(allow file-write* ({}))", filter))?;
                }
            }

            emit_macos_socket_bypass_rules(caps, &canonical, &expanded, is_file)?;
        }

        // Remove deny entries that the override covers. Check both the
        // canonical and expanded (symlink) forms so that deny entries recorded
        // for either the symlink or its target are removed. A subtree hole
        // also removes descendants. A literal hole removes only the bypass
        // path, so a child deny stays. Do NOT remove a broader parent deny
        // when the override is a child: overriding ~/.aws must not remove a
        // deny on the entire home directory.
        let mut removed_denies = Vec::new();
        deny_paths.retain(|dp| {
            if bypass_removes_deny(dp, &canonical, &expanded, is_file) {
                removed_denies.push(dp.clone());
                false
            } else {
                true
            }
        });

        let access = if grant_has_read && grant_has_write {
            AccessMode::ReadWrite
        } else if grant_has_read {
            AccessMode::Read
        } else {
            AccessMode::Write
        };
        resolved_overrides.push(AppliedBypass {
            path: canonical.clone(),
            access,
            is_file,
            removed_denies,
        });
        if expanded != canonical {
            resolved_overrides.push(AppliedBypass {
                path: expanded,
                access,
                is_file,
                removed_denies: Vec::new(),
            });
        }
    }

    Ok(resolved_overrides)
}

/// Apply unlink override rules for all writable paths in the capability set.
///
/// This allows file deletion in paths that have Write or ReadWrite access,
/// counteracting a global `(deny file-write-unlink)` rule.
///
/// Seatbelt-only: Landlock handles file deletion via `AccessFs` flags in
/// `access_to_landlock()` and has no equivalent deny-then-allow mechanism.
///
/// **Must be called after all paths are finalized** (groups + profile + CLI overrides).
pub fn apply_unlink_overrides(caps: &mut CapabilitySet) {
    if cfg!(target_os = "linux") {
        return; // Unlink overrides are Seatbelt-specific
    }

    let mut unlink_rules = Vec::new();

    for cap in caps
        .fs_capabilities()
        .iter()
        .filter(|cap| matches!(cap.access, AccessMode::Write | AccessMode::ReadWrite))
    {
        for path in [&cap.original, &cap.resolved] {
            let path_str = match path_to_utf8(path) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("Skipping unlink override for {}: {}", path.display(), e);
                    continue;
                }
            };
            let escaped = match escape_seatbelt_path(path_str) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!("Skipping unlink override for {}: {}", path.display(), e);
                    continue;
                }
            };
            let filter = if cap.is_file {
                format!("literal \"{}\"", escaped)
            } else {
                format!("subpath \"{}\"", escaped)
            };
            unlink_rules.push(format!("(allow file-write-unlink ({}))", filter));

            // Atomic replacement unlinks/renames the sibling temp file as well as
            // the destination. This rule is emitted after the global unlink deny,
            // matching the narrow temp-file grant added for writable file caps.
            if cap.is_file {
                let regex_path = match escape_seatbelt_regex_path(path_str) {
                    Ok(path) => path,
                    Err(e) => {
                        tracing::warn!(
                            "Skipping atomic-write unlink override for {}: {}",
                            path.display(),
                            e
                        );
                        continue;
                    }
                };
                unlink_rules.push(format!(
                    "(allow file-write-unlink (regex #\"^{}\\.tmp\\.[0-9]+\\.[0-9a-f]+$\"))",
                    regex_path
                ));
            }
        }
    }

    unlink_rules.sort_unstable();
    unlink_rules.dedup();

    for rule in unlink_rules {
        if let Err(e) = caps.add_platform_rule(rule) {
            tracing::warn!("Skipping unlink override rule: {}", e);
        }
    }
}

/// Resolve deny.access paths for a group list without mutating caller capabilities.
#[cfg(test)]
pub fn resolve_deny_paths_for_groups(
    policy: &Policy,
    group_names: &[String],
) -> Result<Vec<PathBuf>> {
    let mut tmp_caps = CapabilitySet::new();
    let resolved = resolve_groups(policy, group_names, &mut tmp_caps)?;
    Ok(resolved.deny_paths)
}

/// Check for deny paths that overlap with allowed paths on Linux.
///
/// Landlock is strictly allow-list and cannot deny a child of an allowed parent.
/// On Linux, overlap between `deny.access` and allowed parent paths is a hard error
/// because the deny rule would silently have no effect.
///
/// On macOS this is a no-op (Seatbelt handles deny-within-allow natively).
///
/// **Must be called after all paths are finalized** (groups + profile + CLI overrides + CWD).
pub fn validate_deny_overlaps(deny_paths: &[PathBuf], caps: &CapabilitySet) -> Result<()> {
    if cfg!(target_os = "macos") {
        return Ok(());
    }

    let mut fatal_conflicts = Vec::new();

    for deny_path in deny_paths {
        for cap in caps.fs_capabilities() {
            if cap.is_file {
                continue; // File caps can't cover a directory subtree
            }
            // Check if deny path is a child of an allowed directory
            if deny_path.starts_with(&cap.resolved) && *deny_path != cap.resolved {
                fatal_conflicts.push(format!(
                    "deny '{}' overlaps allowed parent '{}' (source: {})",
                    deny_path.display(),
                    cap.resolved.display(),
                    cap.source,
                ));
            }
        }
    }

    if fatal_conflicts.is_empty() {
        return Ok(());
    }

    fatal_conflicts.sort();
    fatal_conflicts.dedup();

    let count = fatal_conflicts.len();
    const PREVIEW_LIMIT: usize = 5;
    let preview = fatal_conflicts
        .iter()
        .take(PREVIEW_LIMIT)
        .map(|conflict| format!("- {conflict}"))
        .collect::<Vec<_>>()
        .join("\n");

    let remainder = count.saturating_sub(PREVIEW_LIMIT);
    let more = if remainder > 0 {
        format!("\n- ... and {remainder} more conflict(s)")
    } else {
        String::new()
    };

    Err(NonoError::SandboxInit(format!(
        "Landlock deny-overlap is not enforceable on Linux. Refusing to start with conflicting policy.\n\
         {count} deny rule(s) cannot apply under an allowed parent directory.\n\
         Conflicts:\n{preview}{more}\n\
         Remove the broad allow path, remove the deny path, or restructure permissions.",
    )))
}

/// Find user-granted paths that are blocked by deny rules.
///
/// Returns a list of `(deny_path, group_name)` pairs where the deny path overlaps
/// with an explicit user-intent grant (via `--allow`, `--read`, `--write`, or profile
/// `filesystem`). On macOS, these grants are silently ineffective because Seatbelt
/// deny rules override earlier allow rules for content access. The caller should
/// warn the user to use `--bypass-protection`.
///
/// The group name is `None` when the deny comes from a profile-level
/// `add_deny_access` rather than a named policy group.
///
/// This function is platform-independent (the overlap detection is pure logic),
/// but the caller should only emit warnings on macOS where the conflict is real.
pub fn find_denied_user_grants(
    deny_paths: &[PathBuf],
    caps: &CapabilitySet,
    policy: &Policy,
) -> Vec<(PathBuf, Option<String>)> {
    let mut conflicts = Vec::new();

    for deny_path in deny_paths {
        let has_user_grant = caps.fs_capabilities().iter().any(|cap| {
            if !cap.source.is_user_intent() {
                return false;
            }
            if cap.is_file {
                cap.resolved.starts_with(deny_path)
            } else {
                deny_path.starts_with(&cap.resolved)
            }
        });

        if !has_user_grant {
            continue;
        }

        let group_name = find_deny_group_for_path(policy, deny_path);
        conflicts.push((deny_path.clone(), group_name));
    }

    conflicts
}

/// Find which deny group blocks a given path by cross-referencing the policy.
fn find_deny_group_for_path(policy: &Policy, deny_path: &Path) -> Option<String> {
    for (name, group) in &policy.groups {
        if let Some(deny) = &group.deny {
            for path_str in &deny.access {
                if let Ok(expanded) = expand_path(path_str) {
                    if expanded == deny_path {
                        return Some(name.clone());
                    }
                    if let Ok(canonical) = expanded.canonicalize()
                        && canonical == *deny_path
                    {
                        return Some(name.clone());
                    }
                }
            }
        }
    }
    None
}

/// Get the list of all group names defined in the policy
#[cfg(test)]
pub fn list_groups(policy: &Policy) -> Vec<&str> {
    let mut names: Vec<&str> = policy.groups.keys().map(|s| s.as_str()).collect();
    names.sort();
    names
}

/// Get group description by name
#[cfg(test)]
pub fn group_description<'a>(policy: &'a Policy, name: &str) -> Option<&'a str> {
    policy.groups.get(name).map(|g| g.description.as_str())
}

// ============================================================================
// Query helpers: extract flat lists from policy groups
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivePathRule {
    pub expanded_path: String,
    pub group_name: String,
    pub description: String,
}

/// Get all sensitive (deny.access) paths from platform-matching policy groups.
///
/// Returns a list of expanded deny rules suitable for display in `nono why`.
/// Paths are expanded (~ -> $HOME, $TMPDIR -> value).
pub fn get_sensitive_paths(policy: &Policy) -> Result<Vec<SensitivePathRule>> {
    let mut result = Vec::new();

    for (group_name, group) in &policy.groups {
        if !group_matches_platform(group) {
            continue;
        }
        if let Some(deny) = &group.deny {
            for path_str in &deny.access {
                let expanded = expand_path(path_str)?;
                result.push(SensitivePathRule {
                    expanded_path: expanded.to_string_lossy().into_owned(),
                    group_name: group_name.clone(),
                    description: group.description.clone(),
                });

                // If the deny path is a symlink, also mark the resolved target
                // as sensitive. Without this, querying a symlinked path like
                // ~/.zshrc -> ~/dev/dotfiles/.zshrc would miss the deny.
                //
                // Exception: on Linux, skip resolved targets inside /nix/store.
                // NixOS home-manager creates symlinks from shell configs into the
                // immutable Nix store, and the sandbox correctly allows reading
                // those paths (see add_deny_access_rules). Marking the Nix store
                // target as sensitive would cause `nono why` to report a false
                // denial for paths the sandbox actually permits.
                if expanded.is_symlink()
                    && let Ok(resolved) = expanded.canonicalize()
                    && resolved != expanded
                    && !should_skip_resolved_deny_target(&resolved)
                {
                    result.push(SensitivePathRule {
                        expanded_path: resolved.to_string_lossy().into_owned(),
                        group_name: group_name.clone(),
                        description: group.description.clone(),
                    });
                }
            }
        }
    }

    Ok(result)
}

/// Get all dangerous (deny.commands) from platform-matching policy groups.
///
/// Returns a flat set of command names that should be blocked.
pub fn get_dangerous_commands(policy: &Policy) -> HashSet<String> {
    let mut result = HashSet::new();

    for group in policy.groups.values() {
        if !group_matches_platform(group) {
            continue;
        }
        if let Some(deny) = &group.deny {
            for cmd in &deny.commands {
                result.insert(cmd.clone());
            }
        }
    }

    result
}

/// Validate that a group exclusion list does not attempt to remove required groups.
///
/// Required groups have `required: true` in policy.json and cannot be excluded
/// by profiles or user configuration. Returns an error listing all violations.
pub fn validate_group_exclusions(policy: &Policy, excluded_groups: &[String]) -> Result<()> {
    let violations: Vec<&String> = excluded_groups
        .iter()
        .filter(|name| policy.groups.get(name.as_str()).is_some_and(|g| g.required))
        .collect();

    if violations.is_empty() {
        return Ok(());
    }

    let names = violations
        .iter()
        .map(|n| format!("'{}'", n))
        .collect::<Vec<_>>()
        .join(", ");

    Err(NonoError::ConfigParse(format!(
        "Cannot exclude required groups: {}",
        names
    )))
}

/// Get a built-in profile from embedded policy.json.
///
/// Returns `None` if the profile name is not defined in policy.json.
pub fn get_policy_profile(name: &str) -> Result<Option<profile::Profile>> {
    let policy = load_embedded_policy()?;
    match policy.profiles.get(name) {
        Some(def) => Ok(Some(crate::profile::resolve_and_finalize_profile(
            def.to_raw_profile(),
        )?)),
        None => Ok(None),
    }
}

/// List all built-in profile names from embedded policy.json.
pub fn list_policy_profiles() -> Result<Vec<String>> {
    let policy = load_embedded_policy()?;
    let mut names: Vec<String> = policy.profiles.keys().cloned().collect();
    names.sort();
    Ok(names)
}

pub(crate) fn delivered_policy(
    groups: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<Policy> {
    let mut policy = load_policy(crate::config::embedded::embedded_policy_json())?;
    for (name, value) in groups {
        if policy.groups.contains_key(name) {
            return Err(NonoError::ProfileParse(format!(
                "delivered group '{name}' collides with a built-in group"
            )));
        }
        let group = serde_json::from_value::<Group>(value.clone()).map_err(|error| {
            NonoError::ProfileParse(format!("invalid delivered group '{name}': {error}"))
        })?;
        policy.groups.insert(name.clone(), group);
    }
    Ok(policy)
}

/// Cache local policy independently of the policy delivered for any launch.
pub fn load_embedded_policy() -> Result<Policy> {
    static CACHED: std::sync::OnceLock<Policy> = std::sync::OnceLock::new();

    // The embedded JSON is baked in at build time — parse failure here means
    // a build-system bug, not a runtime condition.  We cache the successful
    // parse and clone on each call (cheap: Policy is a handful of HashMaps
    // whose keys and values are small strings).
    if let Some(policy) = CACHED.get() {
        return Ok(policy.clone());
    }

    let json = crate::config::embedded::embedded_policy_json();
    let mut policy = load_policy(json)?;
    load_package_groups(&mut policy)?;
    // Another thread may have raced us; that's fine — OnceLock keeps the
    // first value and our `policy` is simply dropped.
    let _ = CACHED.set(policy.clone());
    Ok(policy)
}

pub(crate) fn package_group_documents()
-> Result<std::collections::BTreeMap<String, serde_json::Value>> {
    let lockfile = match package::read_lockfile() {
        Ok(lockfile) => lockfile,
        Err(_) => return Ok(std::collections::BTreeMap::new()),
    };
    let mut documents = std::collections::BTreeMap::new();
    for package_key in lockfile.packages.keys() {
        for (name, group) in read_package_groups(package_key)? {
            if documents.insert(name.clone(), group).is_some() {
                return Err(NonoError::PackageInstall(format!(
                    "package group '{name}' collides with an existing policy group"
                )));
            }
        }
    }
    Ok(documents)
}

fn read_package_groups(key: &str) -> Result<std::collections::BTreeMap<String, serde_json::Value>> {
    let (namespace, name) = key
        .split_once('/')
        .ok_or_else(|| NonoError::PackageInstall(format!("invalid package key '{key}'")))?;
    let path = package::package_groups_path(namespace, name)?;
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(std::collections::BTreeMap::new());
        }
        Err(source) => return Err(NonoError::ConfigRead { path, source }),
    };
    serde_json::from_str(&content).map_err(|error| {
        NonoError::ConfigParse(format!("failed to parse {}: {error}", path.display()))
    })
}

/// Extend the verified policy with groups from the packs selected for this launch.
/// An identical group can be shared by both layers without replacing the delivered one.
pub(crate) fn advisory_policy(delivered: &Policy, packs: &[String]) -> Result<Policy> {
    let mut policy = delivered.clone();
    for key in packs {
        for (name, value) in read_package_groups(key)? {
            let group = serde_json::from_value::<Group>(value).map_err(|error| {
                NonoError::ConfigParse(format!("invalid group '{name}' in pack '{key}': {error}"))
            })?;
            if let Some(existing) = policy.groups.get(&name) {
                if existing != &group {
                    return Err(NonoError::ProfileInheritance(format!(
                        "group '{name}' in local pack '{key}' conflicts with another group"
                    )));
                }
            } else {
                policy.groups.insert(name, group);
            }
        }
    }
    Ok(policy)
}

pub fn load_package_groups(policy: &mut Policy) -> Result<()> {
    for (name, value) in package_group_documents()? {
        if policy.groups.contains_key(&name) {
            return Err(NonoError::PackageInstall(format!(
                "package group '{name}' collides with an existing policy group"
            )));
        }
        let group = serde_json::from_value(value).map_err(|error| {
            NonoError::ConfigParse(format!("invalid package group '{name}': {error}"))
        })?;
        policy.groups.insert(name, group);
    }
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy_json() -> &'static str {
        r#"{
            "meta": { "version": 2, "schema_version": "2.0" },
            "groups": {
                "test_read": {
                    "description": "Test read group",
                    "allow": { "read": ["/tmp"] }
                },
                "test_deny": {
                    "description": "Test deny group",
                    "deny": { "access": ["/nonexistent/test/path"] }
                },
                "test_commands": {
                    "description": "Test command blocking",
                    "deny": { "commands": ["rm", "dd"] }
                },
                "test_macos_only": {
                    "description": "macOS-only group",
                    "platform": "macos",
                    "allow": { "read": ["/tmp"] }
                },
                "test_linux_only": {
                    "description": "Linux-only group",
                    "platform": "linux",
                    "allow": { "read": ["/tmp"] }
                },
                "test_unlink": {
                    "description": "Unlink protection",
                    "deny": { "unlink": true }
                },
                "test_symlinks": {
                    "description": "Symlink test",
                    "symlink_pairs": { "/etc": "/private/etc" }
                },
                "test_required": {
                    "description": "Required deny group",
                    "required": true,
                    "deny": { "access": ["/nonexistent/required/path"] }
                }
            }
        }"#
    }

    #[test]
    fn test_load_policy() {
        let policy = load_policy(sample_policy_json());
        assert!(policy.is_ok());
        let policy = policy.expect("parse failed");
        assert_eq!(policy.meta.version, 2);
        assert_eq!(policy.groups.len(), 8);
    }

    #[test]
    fn test_load_embedded_policy() {
        let json = crate::config::embedded::embedded_policy_json();
        let policy = load_policy(json);
        assert!(policy.is_ok(), "Failed to parse embedded policy.json");
        let policy = policy.expect("parse failed");
        assert!(policy.meta.version >= 2);
        assert!(!policy.groups.is_empty());
    }

    #[test]
    fn test_embedded_claude_code_profile_was_removed() {
        // Removed in v0.43.0: claude-code now ships via the registry pack
        // `nolabs-ai/claude` (formerly `always-further/claude`). The platform GROUPS it referenced
        // (claude_code_macos / claude_code_linux) remain so the pack profile
        // can resolve them by name.
        let policy = load_embedded_policy().expect("embedded policy");
        assert!(
            !policy.profiles.contains_key("claude-code"),
            "claude-code profile must not be in the embedded policy.json"
        );
        assert!(policy.groups.contains_key("claude_code_macos"));
        assert!(policy.groups.contains_key("claude_code_linux"));
    }

    #[test]
    fn test_embedded_claude_code_platform_groups_have_expected_paths() {
        let policy = load_embedded_policy().expect("embedded policy");

        let claude_code_macos = policy
            .groups
            .get("claude_code_macos")
            .expect("claude_code_macos group missing");
        assert_eq!(claude_code_macos.platform.as_deref(), Some("macos"));
        let claude_code_macos_paths = &claude_code_macos
            .allow
            .as_ref()
            .expect("claude_code_macos allow missing")
            .readwrite;
        assert!(
            claude_code_macos
                .allow
                .as_ref()
                .expect("claude_code_macos allow missing")
                .read
                .contains(&"$HOME/.local/share/claude".to_string())
        );
        assert!(
            claude_code_macos
                .allow
                .as_ref()
                .expect("claude_code_macos allow missing")
                .read
                .contains(&"$HOME/Applications/Claude Code URL Handler.app".to_string())
        );
        assert!(claude_code_macos_paths.contains(&"$HOME/Library/Keychains".to_string()));
        assert!(
            claude_code_macos_paths
                .contains(&"$HOME/Library/Keychains/login.keychain-db".to_string())
        );
        assert!(
            claude_code_macos_paths
                .contains(&"$HOME/Library/Keychains/metadata.keychain-db".to_string())
        );

        let claude_code_linux = policy
            .groups
            .get("claude_code_linux")
            .expect("claude_code_linux group missing");
        assert_eq!(claude_code_linux.platform.as_deref(), Some("linux"));
        assert!(
            claude_code_linux
                .allow
                .as_ref()
                .expect("claude_code_linux allow missing")
                .read
                .contains(&"$HOME/.local/share/claude".to_string())
        );

        let vscode_macos = policy
            .groups
            .get("vscode_macos")
            .expect("vscode_macos group missing");
        assert_eq!(vscode_macos.platform.as_deref(), Some("macos"));
        let vscode_macos_paths = &vscode_macos
            .allow
            .as_ref()
            .expect("vscode_macos allow missing")
            .readwrite;
        assert!(vscode_macos_paths.contains(&"$HOME/.vscode".to_string()));
        assert!(vscode_macos_paths.contains(&"$HOME/Library/Application Support/Code".to_string()));

        let vscode_linux = policy
            .groups
            .get("vscode_linux")
            .expect("vscode_linux group missing");
        assert_eq!(vscode_linux.platform.as_deref(), Some("linux"));
        let vscode_linux_paths = &vscode_linux
            .allow
            .as_ref()
            .expect("vscode_linux allow missing")
            .readwrite;
        assert!(vscode_linux_paths.contains(&"$HOME/.vscode".to_string()));
        assert!(vscode_linux_paths.contains(&"$HOME/.config/Code".to_string()));
    }

    #[test]
    fn test_embedded_claude_code_platform_groups_filter_by_os() {
        let policy = load_embedded_policy().expect("embedded policy");
        let mut caps = CapabilitySet::new();
        let resolved = resolve_groups(
            &policy,
            &[
                "claude_code_macos".to_string(),
                "claude_code_linux".to_string(),
                "vscode_macos".to_string(),
                "vscode_linux".to_string(),
            ],
            &mut caps,
        )
        .expect("resolve failed");

        assert_eq!(resolved.names.len(), 2);

        if cfg!(target_os = "macos") {
            assert!(resolved.names.contains(&"claude_code_macos".to_string()));
            assert!(resolved.names.contains(&"vscode_macos".to_string()));
        } else {
            assert!(resolved.names.contains(&"claude_code_linux".to_string()));
            assert!(resolved.names.contains(&"vscode_linux".to_string()));
        }
    }

    #[test]
    fn test_resolve_read_group() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let resolved = resolve_groups(&policy, &["test_read".to_string()], &mut caps);
        assert!(resolved.is_ok());
        // /tmp should exist on all platforms
        assert!(caps.has_fs());
    }

    #[test]
    fn test_resolve_deny_group() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let resolved =
            resolve_groups(&policy, &["test_deny".to_string()], &mut caps).expect("resolve failed");

        // Deny paths should always be collected regardless of platform
        assert!(!resolved.deny_paths.is_empty());

        if cfg!(target_os = "macos") {
            // On macOS, should have platform rules for deny
            assert!(!caps.platform_rules().is_empty());
            let rules = caps.platform_rules().join("\n");
            assert!(rules.contains("deny file-read-data"));
            assert!(rules.contains("deny file-write*"));
            assert!(rules.contains("allow file-read-metadata"));
        } else {
            // On Linux, no platform rules (Landlock has no deny semantics)
            assert!(caps.platform_rules().is_empty());
        }
    }

    #[test]
    fn test_add_glob_deny_rules_unmatched_pattern_still_covers_future_files_on_macos() {
        // #1735: an unmatched deny glob still enforces prospectively on macOS
        // (Seatbelt regex rule), but not on Linux (Landlock is allow-list only).
        let dir = tempfile::tempdir().expect("tempdir");
        let pattern = format!("{}/**/.env", dir.path().display());

        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();
        add_glob_deny_rules(&pattern, &mut caps, &mut deny_paths).expect("add_glob_deny_rules");

        // No existing file matched, so nothing was carved out of the allow-list.
        assert!(deny_paths.is_empty());

        if cfg!(target_os = "macos") {
            // The regex-based rule still denies future-created matches.
            let rules = caps.platform_rules().join("\n");
            assert!(rules.contains("deny file-write*"));
            assert!(rules.contains("deny file-read-data"));
        } else {
            // Landlock has no deny semantics; nothing to enforce prospectively.
            assert!(caps.platform_rules().is_empty());
        }
    }

    #[test]
    fn test_resolve_command_group() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let resolved = resolve_groups(&policy, &["test_commands".to_string()], &mut caps);
        assert!(resolved.is_ok());
        assert!(caps.blocked_commands().contains(&"rm".to_string()));
        assert!(caps.blocked_commands().contains(&"dd".to_string()));
    }

    #[test]
    fn test_platform_filtering() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();

        // Resolve both platform groups - only the matching one should be active
        let resolved = resolve_groups(
            &policy,
            &["test_macos_only".to_string(), "test_linux_only".to_string()],
            &mut caps,
        )
        .expect("resolve failed");

        // Exactly one should have been resolved
        assert_eq!(resolved.names.len(), 1);

        if cfg!(target_os = "macos") {
            assert_eq!(resolved.names[0], "test_macos_only");
        } else {
            assert_eq!(resolved.names[0], "test_linux_only");
        }
    }

    #[test]
    fn test_unknown_group_error() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let result = resolve_groups(&policy, &["nonexistent_group".to_string()], &mut caps);
        assert!(result.is_err());
    }

    #[test]
    fn test_unlink_protection() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let resolved = resolve_groups(&policy, &["test_unlink".to_string()], &mut caps);
        assert!(resolved.is_ok());

        if cfg!(target_os = "macos") {
            assert!(
                caps.platform_rules()
                    .iter()
                    .any(|r| r.contains("deny file-write-unlink"))
            );
        } else {
            // On Linux, unlink protection is Seatbelt-only
            assert!(
                !caps
                    .platform_rules()
                    .iter()
                    .any(|r| r.contains("deny file-write-unlink"))
            );
        }
    }

    #[test]
    fn test_symlink_pairs() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let resolved = resolve_groups(&policy, &["test_symlinks".to_string()], &mut caps);
        assert!(resolved.is_ok());

        if cfg!(target_os = "macos") {
            assert!(caps.platform_rules().iter().any(|r| r.contains("/etc")));
        } else {
            // On Linux, symlink pairs are Seatbelt-only
            assert!(caps.platform_rules().is_empty());
        }
    }

    #[test]
    fn test_expand_path_tilde() {
        let path = expand_path("~/.ssh").expect("HOME must be valid");
        assert!(path.to_string_lossy().contains(".ssh"));
        assert!(!path.to_string_lossy().starts_with("~"));
    }

    #[test]
    fn test_expand_path_tmpdir() {
        let path = expand_path("$TMPDIR").expect("TMPDIR must be valid");
        assert!(!path.to_string_lossy().starts_with("$"));
    }

    #[test]
    fn test_expand_path_absolute() {
        let path = expand_path("/usr/bin").expect("absolute path needs no env");
        assert_eq!(path, PathBuf::from("/usr/bin"));
    }

    #[test]
    fn test_expand_path_custom_env_var() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[("_TEST_SFROOT_POLICY", "/opt/vendor")]);
        let path = expand_path("$_TEST_SFROOT_POLICY/profiles").expect("should expand");
        assert_eq!(path, PathBuf::from("/opt/vendor/profiles"));
    }

    #[test]
    fn test_expand_path_custom_env_var_unset_errors() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env =
            crate::test_env::EnvVarGuard::set_all(&[("_TEST_SFROOT_POLICY_UNSET", "placeholder")]);
        _env.remove("_TEST_SFROOT_POLICY_UNSET");
        let result = expand_path("$_TEST_SFROOT_POLICY_UNSET/profiles");
        assert!(result.is_err());
    }

    #[test]
    fn test_expand_env_vars_expands_set_vars_and_preserves_unset() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[("_TEST_POLICY_ROOT", "/opt/tool")]);
        assert_eq!(
            expand_env_vars("$_TEST_POLICY_ROOT/bin/$_UNSET_VAR"),
            "/opt/tool/bin/$_UNSET_VAR"
        );
    }

    #[test]
    fn expand_env_vars_strict_no_substitution() {
        assert_eq!(
            expand_env_vars_strict("/usr/bin/true").expect("literal"),
            "/usr/bin/true"
        );
    }

    #[test]
    fn expand_env_vars_strict_substitutes_named_var() {
        let _lock = match crate::test_env::ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let var = "NONO_TEST_EXPAND_ENV_VARS_HELPER_DIR";
        let _env = crate::test_env::EnvVarGuard::set_all(&[(var, "/opt/libexec")]);
        let plain = expand_env_vars_strict(&format!("${var}/helper")).expect("plain expand");
        assert_eq!(plain, "/opt/libexec/helper");
    }

    #[test]
    fn expand_env_vars_strict_errors_on_unset() {
        let _lock = match crate::test_env::ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let var = "NONO_TEST_EXPAND_ENV_VARS_DEFINITELY_UNSET";
        // Manage the key through the guard (so drop restores the original), then
        // remove it to exercise the unset path.
        let env = crate::test_env::EnvVarGuard::set_all(&[(var, "placeholder")]);
        env.remove(var);
        let err = expand_env_vars_strict(&format!("${var}/x")).expect_err("unset var must error");
        assert!(matches!(err, NonoError::EnvVarValidation { .. }));
    }

    #[test]
    fn test_list_groups() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let names = list_groups(&policy);
        assert!(names.contains(&"test_read"));
        assert!(names.contains(&"test_deny"));
    }

    #[test]
    fn test_group_description() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        assert_eq!(
            group_description(&policy, "test_read"),
            Some("Test read group")
        );
        assert_eq!(group_description(&policy, "nonexistent"), None);
    }

    #[test]
    fn test_deny_access_collects_path_and_generates_rules() {
        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();
        add_deny_access_rules("/nonexistent/test/deny", &mut caps, &mut deny_paths)
            .expect("expand_path should succeed for absolute paths");

        // Deny path should always be collected regardless of platform
        assert_eq!(deny_paths.len(), 1);
        assert_eq!(deny_paths[0], PathBuf::from("/nonexistent/test/deny"));

        if cfg!(target_os = "macos") {
            // On macOS, Seatbelt platform rules should be generated
            let rules = caps.platform_rules();
            assert_eq!(rules.len(), 6);
            assert!(rules[0].contains("allow file-read-metadata"));
            assert!(rules[1].contains("deny file-read-data"));
            assert!(rules[2].contains("deny process-exec*"));
            assert!(rules[3].contains("deny file-map-executable"));
            assert!(rules[4].contains("deny file-write*"));
            assert!(
                rules[5].contains("deny network-outbound")
                    && rules[5].contains("subpath \"/nonexistent/test/deny\"")
            );
        } else {
            // On Linux, no platform rules generated (Landlock has no deny semantics)
            assert!(caps.platform_rules().is_empty());
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_deny_access_directory_recursively_denies_unix_sockets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();

        add_deny_access_rules(
            dir.path().to_str().expect("UTF-8 temp path"),
            &mut caps,
            &mut deny_paths,
        )
        .expect("add directory deny rules");

        let expected = format!(
            "(deny network-outbound (subpath \"{}\"))",
            dir.path().display()
        );
        assert!(
            caps.platform_rules().iter().any(|rule| rule == &expected),
            "directory deny must recursively cover nested socket paths: {:?}",
            caps.platform_rules()
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_deny_access_socket_uses_exact_file_and_network_paths() {
        let dir = tempfile::Builder::new()
            .prefix("nono-deny-sock-")
            .tempdir_in("/tmp")
            .expect("tempdir in /tmp");
        let socket_path = dir.path().join("service.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind test socket");
        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();

        add_deny_access_rules(
            socket_path.to_str().expect("UTF-8 socket path"),
            &mut caps,
            &mut deny_paths,
        )
        .expect("add socket deny rules");

        let expected_file = format!(
            "(deny file-read-data (literal \"{}\"))",
            socket_path.display()
        );
        let expected_network = format!(
            "(deny network-outbound (path \"{}\"))",
            socket_path.display()
        );
        assert!(
            caps.platform_rules()
                .iter()
                .any(|rule| rule == &expected_file),
            "socket file deny must be exact: {:?}",
            caps.platform_rules()
        );
        assert!(
            caps.platform_rules()
                .iter()
                .any(|rule| rule == &expected_network),
            "socket network deny must be exact: {:?}",
            caps.platform_rules()
        );
    }

    #[test]
    fn test_add_glob_deny_rules_expands_and_denies_matches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        std::fs::write(root.join("appsettings.json"), "").expect("write");
        std::fs::write(root.join("appsettings.dev.json"), "").expect("write");
        std::fs::write(root.join("other.txt"), "").expect("write");
        std::fs::create_dir(root.join("sub")).expect("mkdir");
        std::fs::write(root.join("sub").join("appsettings.json"), "").expect("write");

        let pattern = format!("{}/**/*.json", root.display());
        let mut caps = CapabilitySet::new();
        let mut deny_paths: Vec<PathBuf> = Vec::new();

        add_glob_deny_rules(&pattern, &mut caps, &mut deny_paths).expect("ok");

        // All three .json files must be in deny_paths (exact files get canonical too,
        // so there may be more entries — just check the three originals are present).
        assert!(deny_paths.contains(&root.join("appsettings.json")));
        assert!(deny_paths.contains(&root.join("appsettings.dev.json")));
        assert!(deny_paths.contains(&root.join("sub").join("appsettings.json")));

        // .txt must not appear
        assert!(
            !deny_paths
                .iter()
                .any(|p| p.extension().is_some_and(|e| e == "txt"))
        );

        #[cfg(target_os = "macos")]
        {
            // A regex-based Seatbelt rule must have been emitted for runtime coverage.
            let rules = caps.platform_rules();
            assert!(
                rules
                    .iter()
                    .any(|r| r.contains("deny file-read-data") && r.contains("regex"))
            );
            assert!(
                rules
                    .iter()
                    .any(|r| r.contains("deny file-write*") && r.contains("regex"))
            );
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_glob_deny_blocks_future_unix_socket_connections() {
        // Socket does not exist yet at sandbox start — the normal case.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("runtime-sockets");
        std::fs::create_dir(&root).expect("mkdir");
        let sock_path = root.join("agent.sock");
        assert!(
            !sock_path.exists(),
            "precondition: socket must not exist yet"
        );

        let pattern = format!("{}/*.sock", root.display());
        let mut caps = CapabilitySet::new();
        let mut deny_paths: Vec<PathBuf> = Vec::new();
        add_glob_deny_rules(&pattern, &mut caps, &mut deny_paths).expect("must not error");

        let rules = caps.platform_rules();
        assert!(
            rules
                .iter()
                .any(|r| r.contains("deny network-outbound") && r.contains("regex")),
            "glob deny must emit a network-outbound regex rule to cover future Unix socket connects"
        );
    }

    #[test]
    fn test_add_glob_deny_rules_with_bracket_in_root_path() {
        // A literal `[` in an ancestor directory (e.g. a Next.js `[locale]`
        // route dir) must not make deny-glob setup fail: the seatbelt regex
        // generator must treat the canonicalized prefix as literal, not glob
        // syntax, matching expand_glob_path's escaping.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("app[locale]");
        std::fs::create_dir(&root).expect("mkdir");
        std::fs::write(root.join(".env"), "secret").expect("write");

        let pattern = format!("{}/**/.env", root.display());
        let mut caps = CapabilitySet::new();
        let mut deny_paths: Vec<PathBuf> = Vec::new();
        add_glob_deny_rules(&pattern, &mut caps, &mut deny_paths).expect("must not error");

        assert!(deny_paths.contains(&root.join(".env")));

        #[cfg(target_os = "macos")]
        {
            let rules = caps.platform_rules();
            assert!(
                rules
                    .iter()
                    .any(|r| r.contains("deny file-read-data") && r.contains("regex"))
            );
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_add_glob_deny_rules_prefix_not_yet_existing_resolves_symlinked_ancestor() {
        // The deny prefix directory does not exist yet at setup time — denying a
        // path before the sandboxed process creates it is the normal use case for
        // this feature. `tempfile::tempdir()` on macOS lives under `/var/...`,
        // itself a symlink to `/private/var/...`, so this exercises the exact
        // real-world condition: a not-yet-existing directory whose *existing*
        // ancestor is a symlink. Regression test for the bug where a bare
        // `canonicalize()` failure fell back to the raw, unresolved prefix,
        // producing a regex anchored on `/var/...` that the kernel (which only
        // ever reports `/private/var/...`) would never match.
        let dir = tempfile::tempdir().expect("tempdir");
        let not_yet = dir.path().join("not-yet-created");
        assert!(!not_yet.exists(), "precondition: prefix must not exist yet");

        let pattern = format!("{}/**", not_yet.display());
        let mut caps = CapabilitySet::new();
        let mut deny_paths: Vec<PathBuf> = Vec::new();
        add_glob_deny_rules(&pattern, &mut caps, &mut deny_paths).expect("must not error");

        let rules = caps.platform_rules();
        let deny_rule = rules
            .iter()
            .find(|r| r.contains("deny file-read-data") && r.contains("regex"))
            .expect("macOS regex deny rule must be emitted even when the prefix is missing");

        // Extract the regex out of `(deny file-read-data (regex #"...^...$"))`.
        let re_str = deny_rule
            .split("#\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("regex literal must be embeddable in the platform rule string");
        let re = regex::Regex::new(re_str).expect("emitted regex must compile");

        let canonical_leak_path = dir
            .path()
            .canonicalize()
            .expect("canon dir")
            .join("not-yet-created")
            .join("leak.json");
        assert!(
            re.is_match(canonical_leak_path.to_str().expect("utf8")),
            "regex {re_str:?} must match the kernel-resolved (canonical) path {canonical_leak_path:?} \
             — falling back to the raw, unresolved prefix would silently defeat the deny"
        );
    }

    #[test]
    fn test_deny_access_includes_symlink_target() {
        // Create a temp dir with a file and a symlink to it
        let dir = tempfile::tempdir().expect("create tempdir");
        let target = dir.path().join("real_file");
        std::fs::write(&target, "secret").expect("write target");
        let link = dir.path().join("link_file");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();
        let link_str = link.to_str().expect("valid utf8");
        add_deny_access_rules(link_str, &mut caps, &mut deny_paths)
            .expect("add deny rules for symlink");

        // Both the symlink path and resolved target should be in deny_paths
        let link_canonical = link.canonicalize().expect("canonicalize link");
        assert!(
            deny_paths.contains(&link),
            "deny_paths must contain the symlink path"
        );
        assert!(
            deny_paths.contains(&link_canonical),
            "deny_paths must contain the resolved target path"
        );

        if cfg!(target_os = "macos") {
            // Should have 12 rules: 6 for symlink path + 6 for resolved target
            let rules = caps.platform_rules();
            assert_eq!(
                rules.len(),
                12,
                "expected 12 Seatbelt rules for symlink deny"
            );
        }
    }

    #[test]
    fn test_deny_access_non_symlink_no_duplicate() {
        // A regular (non-symlink) file whose parents also resolve to the same
        // canonical path should produce one deny_paths entry. On macOS tempdir
        // lives under /var/folders (symlink to /private/var/folders), so the
        // canonical and original paths differ — that's two entries, which is
        // correct because Seatbelt needs both forms.
        let dir = tempfile::tempdir().expect("create tempdir");
        let file = dir.path().join("regular_file");
        std::fs::write(&file, "content").expect("write file");

        let canonical = file.canonicalize().expect("canonicalize");
        let parent_is_symlinked = canonical != file;

        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();
        let file_str = file.to_str().expect("valid utf8");
        add_deny_access_rules(file_str, &mut caps, &mut deny_paths)
            .expect("add deny rules for regular file");

        let expected = if parent_is_symlinked { 2 } else { 1 };
        assert_eq!(
            deny_paths.len(),
            expected,
            "deny_paths entries: expected {} (parent symlinked: {}), got {:?}",
            expected,
            parent_is_symlinked,
            deny_paths
        );
    }

    #[test]
    fn test_resolve_parent_symlinks_nonexistent_leaf() {
        // Create a dir with a symlinked parent, then ask for a non-existent
        // child inside it. resolve_parent_symlinks should give back the
        // canonical form with the leaf appended.
        let dir = tempfile::tempdir().expect("create tempdir");

        // Build: dir/real_dir/  and  dir/link_dir -> real_dir
        let real_dir = dir.path().join("real_dir");
        std::fs::create_dir(&real_dir).expect("create real_dir");
        let link_dir = dir.path().join("link_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create symlink");

        // The leaf (future.sock) does not exist yet
        let future = link_dir.join("future.sock");
        assert!(!future.exists(), "test precondition: leaf must not exist");

        let result = resolve_parent_symlinks(&future).expect("resolve_parent_symlinks");

        // The real_dir canonical path must be used as the parent
        let real_dir_canonical = real_dir.canonicalize().expect("canonicalize real_dir");
        let expected = real_dir_canonical.join("future.sock");

        // Only returns Some when the resolved path differs from the original
        if link_dir.canonicalize().ok().as_deref() != Some(&*real_dir_canonical)
            || link_dir != real_dir
        {
            assert_eq!(result, Some(expected));
        }
    }

    #[test]
    fn test_resolve_parent_symlinks_existing_path() {
        // When the full path already exists, resolve_parent_symlinks returns
        // None if it equals the original (no parent symlinks), or Some if
        // parent symlinks make it differ — consistent with canonicalize().
        let dir = tempfile::tempdir().expect("create tempdir");
        let file = dir.path().join("existing.txt");
        std::fs::write(&file, "content").expect("write file");

        let result = resolve_parent_symlinks(&file).expect("resolve_parent_symlinks");
        let canonical = file.canonicalize().expect("canonicalize");
        if canonical == file {
            assert_eq!(result, None, "no parent symlinks means None");
        } else {
            assert_eq!(
                result,
                Some(canonical),
                "parent symlinks means Some(canonical)"
            );
        }
    }

    #[test]
    fn test_deny_access_nonexistent_under_symlinked_parent() {
        // Simulate /var/run/future.sock on macOS: the leaf doesn't exist yet
        // but the parent directory contains a symlink. Both the original and
        // the parent-resolved path should appear in deny_paths, and on macOS
        // both should get Seatbelt rules (4 rules each = 8 total).
        let dir = tempfile::tempdir().expect("create tempdir");

        let real_dir = dir.path().join("real_run");
        std::fs::create_dir(&real_dir).expect("create real_run");
        let link_dir = dir.path().join("run");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create symlink");

        let socket_path = link_dir.join("daemon.sock");
        assert!(
            !socket_path.exists(),
            "test precondition: socket must not exist"
        );

        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();
        let path_str = socket_path.to_str().expect("valid utf8");
        add_deny_access_rules(path_str, &mut caps, &mut deny_paths)
            .expect("add deny rules for non-existent socket under symlinked parent");

        let real_dir_canonical = real_dir.canonicalize().expect("canonicalize real_dir");
        let resolved_socket = real_dir_canonical.join("daemon.sock");

        let parent_is_symlinked = link_dir.canonicalize().ok().as_deref()
            != Some(&*real_dir_canonical)
            || link_dir != real_dir;

        if parent_is_symlinked && resolved_socket != socket_path {
            assert!(
                deny_paths.contains(&socket_path.to_path_buf()),
                "deny_paths must contain the original path"
            );
            assert!(
                deny_paths.contains(&resolved_socket),
                "deny_paths must contain the parent-resolved path; got {:?}",
                deny_paths
            );

            if cfg!(target_os = "macos") {
                let rules = caps.platform_rules();
                assert_eq!(
                    rules.len(),
                    12,
                    "expected 12 Seatbelt rules (6 original + 6 resolved); got: {:?}",
                    rules
                );
            }
        } else {
            // Parent was not actually a symlink (unlikely in this test but safe to handle)
            assert!(deny_paths.contains(&socket_path.to_path_buf()));
        }
    }

    #[test]
    fn test_sensitive_paths_includes_symlink_targets() {
        // Create a temp dir with a symlink
        let dir = tempfile::tempdir().expect("create tempdir");
        let target = dir.path().join("real_config");
        std::fs::write(&target, "secret").expect("write target");
        let link = dir.path().join("link_config");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        // Build a minimal policy with a deny group pointing at the symlink
        let link_str = link.to_str().expect("valid utf8");
        let json = format!(
            r#"{{
              "meta": {{ "version": 1, "schema_version": "1.0" }},
              "groups": {{
                "test_deny_symlink": {{
                  "description": "Test deny with symlink",
                  "deny": {{ "access": ["{}"] }}
                }}
              }}
            }}"#,
            link_str
        );
        let policy = load_policy(&json).expect("parse test policy");
        let sensitive = get_sensitive_paths(&policy).expect("get sensitive paths");

        let link_canonical = link.canonicalize().expect("canonicalize");
        let paths: Vec<&str> = sensitive
            .iter()
            .map(|rule| rule.expanded_path.as_str())
            .collect();
        assert!(
            paths.contains(&link_str),
            "sensitive paths must contain symlink path"
        );
        assert!(
            paths.contains(&link_canonical.to_str().expect("utf8")),
            "sensitive paths must contain resolved target"
        );
    }

    #[test]
    fn test_should_skip_resolved_deny_target() {
        // Directly exercise the shared predicate used by both
        // add_deny_access_rules and get_sensitive_paths.

        let nix_paths = [
            Path::new("/nix/store/abc123-home-manager-files/.zshrc"),
            Path::new("/nix/store/xyz789-zsh-5.9/share/zsh"),
            Path::new("/nix/store"),
        ];

        let non_nix_paths = [
            Path::new("/home/user/.zshrc"),
            Path::new("/nix/var/nix/profiles/default"),
            Path::new("/nix"),
            Path::new("/nix/stored-elsewhere"),
            Path::new("/tmp/nix/store/fake"),
        ];

        for p in &nix_paths {
            if cfg!(target_os = "linux") {
                assert!(
                    should_skip_resolved_deny_target(p),
                    "Linux must skip Nix store target: {}",
                    p.display()
                );
            } else {
                assert!(
                    !should_skip_resolved_deny_target(p),
                    "macOS must NOT skip Nix store target (Seatbelt needs it): {}",
                    p.display()
                );
            }
        }

        for p in &non_nix_paths {
            assert!(
                !should_skip_resolved_deny_target(p),
                "must never skip non-Nix-store path: {}",
                p.display()
            );
        }
    }

    #[test]
    fn test_sensitive_paths_nix_store_symlink_end_to_end() {
        // End-to-end: a symlinked deny target whose canonical form is NOT
        // in /nix/store is included. We cannot create real /nix/store files
        // in tests, but should_skip_resolved_deny_target (tested above)
        // covers the /nix/store branch directly. Here we verify that the
        // integration between get_sensitive_paths and the predicate works:
        // non-skipped symlink targets must appear in the result.
        let dir = tempfile::tempdir().expect("create tempdir");
        let target = dir.path().join("real_zshrc");
        std::fs::write(&target, "config").expect("write");
        let link = dir.path().join("linked_zshrc");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let link_str = link.to_str().expect("utf8");
        let json = format!(
            r#"{{
              "meta": {{ "version": 1, "schema_version": "1.0" }},
              "groups": {{
                "test_deny": {{
                  "description": "Test deny",
                  "deny": {{ "access": ["{}"] }}
                }}
              }}
            }}"#,
            link_str
        );
        let policy = load_policy(&json).expect("parse");
        let sensitive = get_sensitive_paths(&policy).expect("sensitive paths");
        let canonical = link.canonicalize().expect("canonicalize");
        let paths: Vec<&str> = sensitive.iter().map(|r| r.expanded_path.as_str()).collect();

        // The canonical target is not in /nix/store, so it must be included
        assert!(
            !should_skip_resolved_deny_target(&canonical),
            "precondition: tempdir canonical is not a nix store path"
        );
        assert!(
            paths.contains(&link_str),
            "sensitive paths must contain the symlink path"
        );
        assert!(
            paths.contains(&canonical.to_str().expect("utf8")),
            "non-nix canonical target must be in sensitive paths"
        );
    }

    #[test]
    fn test_escape_seatbelt_path() {
        assert_eq!(
            escape_seatbelt_path("/simple/path").expect("simple path"),
            "/simple/path"
        );
        assert_eq!(
            escape_seatbelt_path("/path with\\slash").expect("backslash"),
            "/path with\\\\slash"
        );
        assert_eq!(
            escape_seatbelt_path("/path\"quoted").expect("quote"),
            "/path\\\"quoted"
        );
    }

    #[test]
    fn test_escape_seatbelt_path_rejects_control_chars() {
        assert!(escape_seatbelt_path("/path\nwith\nnewlines").is_err());
        assert!(escape_seatbelt_path("/path\rwith\rreturns").is_err());
        assert!(escape_seatbelt_path("/path\0with\0nulls").is_err());
        assert!(escape_seatbelt_path("/path\twith\ttabs").is_err());
        assert!(escape_seatbelt_path("/path\x0bwith\x0cfeeds").is_err());
        assert!(escape_seatbelt_path("/path\x1bwith\x1bescape").is_err());
        assert!(escape_seatbelt_path("/path\x7fwith\x7fdel").is_err());
    }

    #[test]
    fn test_escape_seatbelt_path_injection_via_newline() {
        let malicious = "/tmp/evil\n(allow file-read* (subpath \"/\"))";
        // Control characters are now rejected outright
        assert!(escape_seatbelt_path(malicious).is_err());
    }

    #[test]
    fn test_escape_seatbelt_path_injection_via_quote() {
        let malicious = "/tmp/evil\")(allow file-read* (subpath \"/\"))(\"";
        let escaped = escape_seatbelt_path(malicious).expect("no control chars");
        let chars: Vec<char> = escaped.chars().collect();
        for (i, &c) in chars.iter().enumerate() {
            if c == '"' {
                assert!(
                    i > 0 && chars[i - 1] == '\\',
                    "unescaped quote at position {}",
                    i
                );
            }
        }
    }

    #[test]
    fn test_escape_seatbelt_regex_path() {
        assert_eq!(
            escape_seatbelt_regex_path("/simple/path").expect("simple path"),
            "/simple/path"
        );
        assert_eq!(
            escape_seatbelt_regex_path("/path.with+regex?(chars)").expect("regex chars"),
            "/path\\.with\\+regex\\?\\(chars\\)"
        );
        assert_eq!(
            escape_seatbelt_regex_path("/path\"quoted").expect("quote"),
            "/path\\\"quoted"
        );
    }

    #[test]
    fn test_escape_seatbelt_regex_path_rejects_control_chars() {
        assert!(escape_seatbelt_regex_path("/path\nwith\nnewlines").is_err());
        assert!(escape_seatbelt_regex_path("/path\rwith\rreturns").is_err());
        assert!(escape_seatbelt_regex_path("/path\0with\0nulls").is_err());
        assert!(escape_seatbelt_regex_path("/path\twith\ttabs").is_err());
        assert!(escape_seatbelt_regex_path("/path\x0bwith\x0cfeeds").is_err());
        assert!(escape_seatbelt_regex_path("/path\x1bwith\x1bescape").is_err());
        assert!(escape_seatbelt_regex_path("/path\x7fwith\x7fdel").is_err());
    }

    #[test]
    fn test_validate_deny_overlaps_detects_conflict() {
        use nono::FsCapability;

        let mut caps = CapabilitySet::new();
        // Allow /tmp (parent)
        let cap = FsCapability::new_dir(std::path::Path::new("/tmp"), AccessMode::Read)
            .expect("/tmp must exist");
        caps.add_fs(cap);

        // Deny /tmp/secret (child of allowed parent)
        let deny_paths = vec![PathBuf::from("/tmp/secret")];

        // On macOS: no-op (Seatbelt handles deny-within-allow natively)
        // On Linux: would warn, but we can't assert on warn!() easily
        // Instead, verify the detection logic directly
        if cfg!(target_os = "linux") {
            // Manually check the overlap detection logic
            let has_overlap = deny_paths.iter().any(|deny| {
                caps.fs_capabilities().iter().any(|cap| {
                    !cap.is_file && deny.starts_with(&cap.resolved) && *deny != cap.resolved
                })
            });
            assert!(
                has_overlap,
                "Should detect /tmp/secret overlapping with /tmp"
            );
        }

        // macOS: no-op, Linux: hard error
        if cfg!(target_os = "linux") {
            let err = validate_deny_overlaps(&deny_paths, &caps)
                .expect_err("Expected overlap to fail on Linux");
            assert!(
                err.to_string().contains("Landlock deny-overlap"),
                "Expected deny-overlap error message, got: {err}"
            );
        } else {
            validate_deny_overlaps(&deny_paths, &caps).expect("no-op on macOS");
        }
    }

    #[test]
    fn test_validate_deny_overlaps_no_false_positive() {
        use nono::FsCapability;

        let mut caps = CapabilitySet::new();
        // Allow /tmp
        let cap = FsCapability::new_dir(std::path::Path::new("/tmp"), AccessMode::Read)
            .expect("/tmp must exist");
        caps.add_fs(cap);

        // Deny /home/secret (NOT under /tmp — no overlap)
        let deny_paths = vec![PathBuf::from("/home/secret")];

        // Should not detect overlap
        let has_overlap = deny_paths.iter().any(|deny| {
            caps.fs_capabilities()
                .iter()
                .any(|cap| !cap.is_file && deny.starts_with(&cap.resolved) && *deny != cap.resolved)
        });
        assert!(
            !has_overlap,
            "Should not detect overlap for unrelated paths"
        );

        validate_deny_overlaps(&deny_paths, &caps).expect("No overlap should succeed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_should_skip_system_write_linux_tmp_grant_when_home_is_nested() {
        // Use `keep()` so the temp dir is NOT auto-deleted. Tests that call
        // `tempdir()` concurrently (without the env lock) may create dirs
        // inside our temp_root while TMPDIR points to it. If we deleted it,
        // those dirs would vanish and cause flaky failures.  The OS reclaims
        // /tmp contents on its own schedule.
        let temp_root = tempfile::tempdir().expect("tmpdir").keep();
        let home = temp_root.join("home");
        std::fs::create_dir_all(&home).expect("create home");

        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let original_tmpdir = std::env::var("TMPDIR").unwrap_or("/tmp".to_string());

        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("HOME", home.to_str().expect("home path")),
            ("TMPDIR", temp_root.to_str().expect("tmpdir path")),
        ]);

        let skip_tmp =
            should_skip_group_allow_path("system_write_linux", Path::new(&original_tmpdir))
                .expect("check original TMPDIR skip");
        let skip_tmpdir = should_skip_group_allow_path("system_write_linux", &temp_root)
            .expect("check new TMPDIR skip");

        assert!(
            skip_tmp,
            "original TMPDIR should be skipped when HOME is nested under it"
        );
        assert!(
            skip_tmpdir,
            "$TMPDIR should be skipped when HOME is nested under it"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_validate_deny_overlaps_group_overlap_is_fatal() {
        use nono::FsCapability;

        let mut caps = CapabilitySet::new();
        let mut cap = FsCapability::new_dir(std::path::Path::new("/tmp"), AccessMode::Read)
            .expect("/tmp must exist");
        cap.source = CapabilitySource::Group("user_tools".to_string());
        caps.add_fs(cap);

        let deny_paths = vec![PathBuf::from("/tmp/secret")];

        // Group-sourced overlaps must be fatal on Linux — Landlock cannot
        // enforce deny-within-allow, so silently ignoring the conflict
        // gives the user a false sense of security.
        // On macOS this is a no-op (Seatbelt handles deny-within-allow natively).
        let result = validate_deny_overlaps(&deny_paths, &caps);
        assert!(
            result.is_err(),
            "group-sourced deny overlap must be a hard error on Linux"
        );
    }

    #[test]
    fn test_all_groups_no_deny_within_allow_overlap() {
        // Invariant: across ALL Linux-applicable groups in the policy, no
        // deny.access path may be equal to or a child of any allow path.
        // Landlock is strictly allow-list: it cannot deny a path that falls
        // under an allowed subtree, and allowing + denying the same directory
        // means the allow wins. Both cases silently disable the deny.
        //
        // We check every group because profiles can
        // combine arbitrary groups, and validate_deny_overlaps rejects
        // overlaps at runtime. This test catches regressions in the
        // embedded policy at compile time.
        //
        // We filter to Linux-applicable groups (platform: None or "linux")
        // and check directly from parsed policy so this catches regressions
        // on all CI platforms (including macOS).
        //
        // We hold ENV_LOCK because expand_path() reads HOME/TMPDIR from the
        // process env, and other tests in the suite mutate those vars.
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let policy = load_embedded_policy().expect("embedded policy must load");

        let is_linux_applicable =
            |g: &Group| g.platform.is_none() || g.platform.as_deref() == Some("linux");

        let mut deny_paths: Vec<(String, PathBuf)> = Vec::new();
        let mut allow_paths: Vec<(String, PathBuf)> = Vec::new();

        for (name, group) in &policy.groups {
            if !is_linux_applicable(group) {
                continue;
            }

            if let Some(deny) = &group.deny {
                for p in &deny.access {
                    let expanded = expand_path(p).unwrap_or_else(|e| {
                        panic!("expand_path({p}) failed in group '{name}': {e}")
                    });
                    deny_paths.push((name.clone(), expanded));
                }
            }

            if let Some(allow) = &group.allow {
                for p in allow
                    .read
                    .iter()
                    .chain(&allow.write)
                    .chain(&allow.readwrite)
                {
                    let expanded = expand_path(p).unwrap_or_else(|e| {
                        panic!("expand_path({p}) failed in group '{name}': {e}")
                    });
                    if should_skip_group_allow_path(name, &expanded).unwrap_or_else(|e| {
                        panic!(
                            "should_skip_group_allow_path({}, {}) failed: {e}",
                            name,
                            expanded.display()
                        )
                    }) {
                        continue;
                    }
                    allow_paths.push((name.clone(), expanded));
                }
            }
        }

        for (deny_group, deny_path) in &deny_paths {
            for (allow_group, allow_path) in &allow_paths {
                // Landlock is purely additive: if a path is allowed, denying
                // that same path or any child has no effect. This covers both
                // child overlaps (deny starts_with allow) and exact matches.
                assert!(
                    !deny_path.starts_with(allow_path),
                    "Deny-within-allow overlap on Linux: deny '{}' (group: {}) \
                     is under or equal to allowed '{}' (group: {}). Landlock \
                     cannot enforce this. Narrow the allow path or move the \
                     deny into a separate explicit grant path.",
                    deny_path.display(),
                    deny_group,
                    allow_path.display(),
                    allow_group,
                );
            }
        }
    }

    #[test]
    fn test_resolve_deny_group_collects_deny_paths() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let mut caps = CapabilitySet::new();
        let resolved =
            resolve_groups(&policy, &["test_deny".to_string()], &mut caps).expect("resolve failed");

        // deny_paths should be populated with the expanded deny.access paths
        assert_eq!(resolved.deny_paths.len(), 1);
        assert!(
            resolved.deny_paths[0]
                .to_string_lossy()
                .contains("nonexistent/test/path"),
            "Expected deny path to contain 'nonexistent/test/path', got: {}",
            resolved.deny_paths[0].display()
        );
    }

    #[test]
    fn test_validate_group_exclusions_allows_non_required() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let result = validate_group_exclusions(&policy, &["test_read".to_string()]);
        assert!(result.is_ok(), "Non-required group should be removable");
    }

    #[test]
    fn test_validate_group_exclusions_rejects_required() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let result = validate_group_exclusions(&policy, &["test_required".to_string()]);
        assert!(result.is_err(), "Required group must not be removable");
        let err = result.expect_err("expected error");
        assert!(
            err.to_string().contains("test_required"),
            "Error should name the group: {}",
            err
        );
    }

    #[test]
    fn test_validate_group_exclusions_ignores_unknown() {
        let policy = load_policy(sample_policy_json()).expect("parse failed");
        let result = validate_group_exclusions(&policy, &["nonexistent_group".to_string()]);
        assert!(
            result.is_ok(),
            "Unknown groups should not trigger required check"
        );
    }

    #[test]
    fn test_profile_def_to_raw_profile_preserves_canonical_groups_exclude() {
        let def = ProfileDef {
            groups: profile::GroupsConfig {
                exclude: vec!["excluded".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let raw = def.to_raw_profile();

        assert_eq!(raw.groups.exclude, vec!["excluded".to_string()]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_character_device_files() {
        // Character device files like /dev/urandom must be included in the
        // capability set. Rust's Path::is_file() returns false for device
        // files, so the resolver must not gate on is_file().
        let policy_json = r#"{
            "meta": { "version": 2, "schema_version": "2.0" },
            "groups": {
                "test_devices": {
                    "description": "Device files",
                    "platform": "linux",
                    "allow": { "read": ["/dev/urandom", "/dev/null", "/dev/zero"] }
                }
            }
        }"#;
        let policy = load_policy(policy_json).expect("parse failed");
        let mut caps = CapabilitySet::new();
        resolve_groups(&policy, &["test_devices".to_string()], &mut caps).expect("resolve failed");

        let resolved_paths: Vec<PathBuf> = caps
            .fs_capabilities()
            .iter()
            .map(|c| c.resolved.clone())
            .collect();

        for device in &["/dev/urandom", "/dev/null", "/dev/zero"] {
            assert!(
                resolved_paths.iter().any(|p| p == Path::new(device)),
                "{} must be included, got: {:?}",
                device,
                resolved_paths
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_embedded_policy_includes_device_files() {
        // The system_read_linux_core group lists /dev/urandom, /dev/null, etc.
        // Verify they survive policy resolution and end up in the capability set.
        let policy = load_embedded_policy().expect("embedded policy");
        let mut caps = CapabilitySet::new();
        resolve_groups(&policy, &["system_read_linux_core".to_string()], &mut caps)
            .expect("resolve failed");

        let resolved_paths: Vec<PathBuf> = caps
            .fs_capabilities()
            .iter()
            .map(|c| c.resolved.clone())
            .collect();

        for device in &["/dev/urandom", "/dev/null", "/dev/zero", "/dev/random"] {
            assert!(
                resolved_paths.iter().any(|p| p == Path::new(device)),
                "{} must be included in system_read_linux_core capabilities, got: {:?}",
                device,
                resolved_paths
            );
        }
    }

    #[test]
    fn test_embedded_policy_required_groups() {
        let policy = load_embedded_policy().expect("embedded policy");
        let required: Vec<&str> = policy
            .groups
            .iter()
            .filter(|(_, g)| g.required)
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(
            required.contains(&"deny_credentials"),
            "deny_credentials must be required"
        );
        assert!(
            required.contains(&"deny_shell_configs"),
            "deny_shell_configs must be required"
        );
    }

    #[test]
    fn test_system_read_linux_core_has_narrow_etc_grants() {
        let policy = load_embedded_policy().expect("embedded policy must parse");
        let group = policy
            .groups
            .get("system_read_linux_core")
            .expect("system_read_linux_core group must exist");
        let read_paths = group
            .allow
            .as_ref()
            .map(|a| a.read.as_slice())
            .unwrap_or(&[]);

        assert!(
            read_paths.iter().any(|p| p == "/etc/mime.types"),
            "system_read_linux_core must grant read access to '/etc/mime.types'"
        );
        assert!(
            read_paths.iter().any(|p| p == "/etc/debian_version"),
            "system_read_linux_core must grant read access to '/etc/debian_version'"
        );
        assert!(
            !read_paths.iter().any(|p| p == "/etc"),
            "system_read_linux_core must not grant bare '/etc'; use specific paths instead. Found: {:?}",
            read_paths
        );
        assert!(
            !read_paths.iter().any(|p| p == "/proc"),
            "system_read_linux_core must not grant bare '/proc'; use specific paths instead. Found: {:?}",
            read_paths
        );
    }

    #[test]
    fn test_linux_core_excludes_runtime_state_sysfs_temp_and_nix() {
        let policy = load_embedded_policy().expect("embedded policy must parse");
        let group = policy
            .groups
            .get("system_read_linux_core")
            .expect("system_read_linux_core group must exist");
        let read_paths = group
            .allow
            .as_ref()
            .map(|a| a.read.as_slice())
            .unwrap_or(&[]);

        for disallowed in ["/run", "/var/run", "/sys", "/tmp", "/nix"] {
            assert!(
                !read_paths.iter().any(|p| p == disallowed),
                "system_read_linux_core must not include '{}'. Found: {:?}",
                disallowed,
                read_paths
            );
        }
    }

    /// `/dev/pts` holds the terminals of every session of the user. A session's
    /// own terminal is covered by `/dev/tty` and by `/dev/stdin`, `/dev/stdout`
    /// and `/dev/stderr`, which are resolved in the sandboxed child.
    #[test]
    fn test_no_group_grants_all_pseudo_terminals() {
        let policy = load_embedded_policy().expect("embedded policy must parse");
        for (name, group) in &policy.groups {
            let Some(allow) = group.allow.as_ref() else {
                continue;
            };
            if group.platform.as_deref() == Some("macos") {
                continue;
            }
            for path in allow
                .read
                .iter()
                .chain(&allow.write)
                .chain(&allow.readwrite)
            {
                assert!(
                    !["/dev", "/dev/pts"].contains(&path.trim_end_matches('/')),
                    "group '{name}' must not grant '{path}': it exposes other sessions' terminals"
                );
            }
        }
    }

    #[test]
    fn test_linux_compat_groups_expose_expected_paths() {
        let policy = load_embedded_policy().expect("embedded policy must parse");

        let runtime = policy
            .groups
            .get("linux_runtime_state")
            .expect("linux_runtime_state group must exist");
        let runtime_paths = runtime
            .allow
            .as_ref()
            .map(|a| a.read.as_slice())
            .unwrap_or(&[]);
        assert!(runtime_paths.iter().any(|p| p == "/run"));
        assert!(runtime_paths.iter().any(|p| p == "/var/run"));

        let sysfs = policy
            .groups
            .get("linux_sysfs_read")
            .expect("linux_sysfs_read group must exist");
        let sysfs_paths = sysfs
            .allow
            .as_ref()
            .map(|a| a.read.as_slice())
            .unwrap_or(&[]);
        assert_eq!(sysfs_paths, ["/sys"]);

        let temp = policy
            .groups
            .get("linux_temp_read")
            .expect("linux_temp_read group must exist");
        let temp_paths = temp
            .allow
            .as_ref()
            .map(|a| a.read.as_slice())
            .unwrap_or(&[]);
        assert_eq!(temp_paths, ["/tmp"]);
    }

    #[test]
    fn test_default_user_groups_do_not_grant_local_state() {
        let policy = load_embedded_policy().expect("embedded policy must parse");

        let user_tools = policy
            .groups
            .get("user_tools")
            .expect("user_tools group must exist");
        let user_tools_allow = user_tools.allow.as_ref().expect("user_tools allow rules");
        assert!(
            !user_tools_allow.read.iter().any(|p| p == "~/.local/state"),
            "user_tools must not grant ~/.local/state"
        );
        assert!(
            !user_tools_allow
                .readwrite
                .iter()
                .any(|p| p == "~/.local/state"),
            "user_tools must not grant ~/.local/state"
        );

        let user_caches_linux = policy
            .groups
            .get("user_caches_linux")
            .expect("user_caches_linux group must exist");
        let user_caches_allow = user_caches_linux
            .allow
            .as_ref()
            .expect("user_caches_linux allow rules");
        assert!(
            !user_caches_allow.read.iter().any(|p| p == "~/.local/state"),
            "user_caches_linux must not grant ~/.local/state"
        );
        assert!(
            !user_caches_allow
                .readwrite
                .iter()
                .any(|p| p == "~/.local/state"),
            "user_caches_linux must not grant ~/.local/state"
        );
    }

    #[test]
    fn test_apply_deny_overrides_removes_from_deny_paths() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let denied = dir.path().join("denied");
        std::fs::create_dir_all(&denied).expect("mkdir denied");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).expect("mkdir other");

        let denied_canonical = denied.canonicalize().expect("canonicalize denied");
        let other_canonical = other.canonicalize().expect("canonicalize other");

        let mut deny_paths = vec![denied_canonical.clone(), other_canonical.clone()];
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability::new_dir(dir.path(), AccessMode::ReadWrite).expect("grant dir"));
        let overrides = vec![denied.clone()];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        assert_eq!(deny_paths.len(), 1);
        assert_eq!(deny_paths[0], other_canonical);
    }

    #[test]
    fn test_apply_deny_overrides_empty_is_noop() {
        let mut deny_paths = vec![PathBuf::from("/tmp/denied")];
        let mut caps = CapabilitySet::new();

        apply_deny_overrides(&[], &mut deny_paths, &mut caps)
            .expect("empty overrides should succeed");

        assert_eq!(deny_paths.len(), 1, "deny_paths should be unchanged");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_apply_deny_overrides_emits_seatbelt_rules() {
        let mut deny_paths = vec![PathBuf::from("/tmp")];
        let mut caps = CapabilitySet::new();
        // Add a grant covering the override path (required by validation)
        caps.add_fs(
            FsCapability::new_dir(Path::new("/tmp"), AccessMode::ReadWrite).expect("grant /tmp"),
        );
        let overrides = vec![PathBuf::from("/tmp")];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        let rules = caps.platform_rules().join("\n");
        assert!(
            rules.contains("allow file-read-data"),
            "should emit read allow rule, got: {}",
            rules
        );
        assert!(
            rules.contains("allow file-write*"),
            "should emit write allow rule, got: {}",
            rules
        );
        // /tmp is a directory, so should use subpath
        assert!(
            rules.contains("subpath"),
            "should use subpath for directory, got: {}",
            rules
        );
        assert!(!rules.contains("allow network-outbound"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_apply_deny_overrides_reopens_explicit_unix_socket() {
        let dir = tempfile::Builder::new()
            .prefix("nono-bypass-sock-")
            .tempdir_in("/tmp")
            .expect("tempdir in /tmp");
        let socket_path = dir.path().join("agent.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&socket_path).expect("bind test socket");
        let canonical = socket_path.canonicalize().expect("canonicalize socket");
        let mut deny_paths = vec![dir.path().canonicalize().expect("canonicalize deny")];
        let mut caps = CapabilitySet::new();
        caps.add_fs(
            FsCapability::new_file(&socket_path, AccessMode::Read).expect("grant socket path"),
        );
        caps.add_unix_socket(
            nono::UnixSocketCapability::new_file(&socket_path, nono::UnixSocketMode::Connect)
                .expect("grant socket connect"),
        );

        apply_deny_overrides(
            std::slice::from_ref(&socket_path),
            &mut deny_paths,
            &mut caps,
        )
        .expect("apply socket bypass");

        let expected = format!(
            "(allow network-outbound (path \"{}\"))",
            canonical.display()
        );
        assert!(
            caps.platform_rules().iter().any(|rule| rule == &expected),
            "socket bypass must emit an exact network exception: {:?}",
            caps.platform_rules()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_apply_unlink_overrides_emits_literal_rule_for_writable_file_caps() {
        let mut caps = CapabilitySet::new();
        let file_path = PathBuf::from("/tmp/.claude.lock");
        caps.add_fs(FsCapability {
            original: file_path.clone(),
            resolved: file_path.clone(),
            access: AccessMode::ReadWrite,
            is_file: true,
            source: CapabilitySource::Profile,
        });

        apply_unlink_overrides(&mut caps);

        let escaped =
            escape_seatbelt_path(file_path.to_str().expect("utf8 path")).expect("escaped path");
        let rules = caps.platform_rules().join("\n");
        assert!(
            rules.contains(&format!(
                "(allow file-write-unlink (literal \"{}\"))",
                escaped
            )),
            "expected literal unlink override for writable file cap, got: {}",
            rules
        );
        let regex_path = escape_seatbelt_regex_path(file_path.to_str().expect("utf8 path"))
            .expect("escaped regex path");
        assert!(
            rules.contains(&format!(
                "(allow file-write-unlink (regex #\"^{}\\.tmp\\.[0-9]+\\.[0-9a-f]+$\"))",
                regex_path
            )),
            "expected atomic temp-file unlink override for writable file cap, got: {}",
            rules
        );
    }

    #[cfg(target_os = "macos")]
    fn keychain_exception_rules(
        cap: FsCapability,
        deny_paths: &[PathBuf],
        bypass_paths: &[PathBuf],
    ) -> String {
        let mut caps = CapabilitySet::new();
        caps.add_fs(cap);
        let deny_policy = EffectiveDenyPolicy::new(deny_paths, bypass_paths);
        apply_macos_keychain_db_exception(&mut caps, &deny_policy);
        caps.platform_rules().join("\n")
    }

    #[cfg(target_os = "macos")]
    fn assert_no_keychain_exception(rules: &str, context: &str) {
        assert!(
            rules.is_empty(),
            "{context}: expected no keychain exception rules, got: {rules}"
        );
    }

    /// Exception rules are keyed on the capability's resolved path, so a fixture
    /// under a symlinked temp dir must expect the canonical spelling.
    #[cfg(target_os = "macos")]
    fn literal_rule(op: &str, path: &Path) -> String {
        let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        format!(
            "(allow {op} (literal \"{}\"))",
            escape_seatbelt_path(resolved.to_str().expect("utf8 path")).expect("escaped path")
        )
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_write_grant_allows_regular_save_temp_and_denies_links() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );
        let db = fixture.login_db.canonicalize().expect("canonical db");
        let root = db.parent().expect("keychain root");
        let db_regex =
            escape_seatbelt_regex_path(db.to_str().expect("utf8 path")).expect("escaped regex");
        let root_escaped =
            escape_seatbelt_path(root.to_str().expect("utf8 path")).expect("escaped root");

        let temp = format!(
            "(allow file-write* (require-all (regex #\"^{db_regex}\\.sb-[0-9A-Za-z]+-[0-9A-Za-z]+$\") (vnode-type REGULAR-FILE)))"
        );
        let deny_link = format!("(deny file-link (subpath \"{root_escaped}\"))");
        let deny_create = format!(
            "(deny file-write-create (require-all (subpath \"{root_escaped}\") (require-not (vnode-type REGULAR-FILE))))"
        );
        let lines: Vec<&str> = rules.lines().collect();
        for expected in [&temp, &deny_link, &deny_create] {
            assert!(
                lines.contains(&expected.as_str()),
                "missing {expected}, got: {rules}"
            );
        }
        // The denies must follow every allow to win under last-matching-rule.
        let last_allow = lines
            .iter()
            .rposition(|rule| rule.starts_with("(allow"))
            .expect("allow rules");
        let first_deny = lines
            .iter()
            .position(|rule| rule.starts_with("(deny"))
            .expect("deny rules");
        assert!(
            first_deny > last_allow,
            "hardening denies must come after the allows, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_read_grant_emits_no_save_temp_or_link_rules() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        assert!(
            rules.contains("file-read-data"),
            "expected read rules, got: {rules}"
        );
        assert!(
            !rules.contains(".sb-"),
            "read must not open the save temp file: {rules}"
        );
        assert!(
            !rules.contains("(deny"),
            "read needs no write hardening: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_read_file_grant_without_bypass_emits_no_exception() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            &[],
        );

        assert_no_keychain_exception(&rules, "read_file grant without bypass");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_write_file_grant_without_bypass_emits_no_exception() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Write,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            &[],
        );

        assert_no_keychain_exception(&rules, "write_file grant without bypass");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_allow_file_grant_without_bypass_emits_no_exception() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            &[],
        );

        assert_no_keychain_exception(&rules, "allow_file grant without bypass");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_read_file_grant_with_bypass_emits_only_read() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        for op in ["file-read-data", "file-read*"] {
            assert!(
                rules.contains(&literal_rule(op, &fixture.login_db)),
                "expected {op} exception for bypassed read grant, got: {rules}"
            );
        }
        assert!(
            !rules.contains("file-write"),
            "read-only grant must not emit write rules, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_write_file_grant_with_bypass_emits_only_write() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Write,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        for op in ["file-write-data", "file-write*"] {
            assert!(
                rules.contains(&literal_rule(op, &fixture.login_db)),
                "expected {op} exception for bypassed write grant, got: {rules}"
            );
        }
        assert!(
            !rules.contains("file-read"),
            "write-only grant must not emit read rules, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_allow_file_grant_with_bypass_emits_read_and_write() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        for op in [
            "file-read-data",
            "file-read*",
            "file-write-data",
            "file-write*",
        ] {
            assert!(
                rules.contains(&literal_rule(op, &fixture.login_db)),
                "expected {op} exception for bypassed read+write grant, got: {rules}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_metadata_db_grant_with_bypass_is_authorized() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.metadata_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.metadata_db),
        );

        assert!(
            rules.contains(&literal_rule("file-read-data", &fixture.metadata_db)),
            "expected metadata keychain DB exception, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_sibling_bypass_does_not_authorize_grant() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.metadata_db),
        );

        assert_no_keychain_exception(&rules, "sibling bypass");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_unrelated_bypass_does_not_authorize_grant() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            &[fixture.home.join("Documents")],
        );

        assert_no_keychain_exception(&rules, "unrelated bypass");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_child_bypass_under_broader_deny_is_authorized() {
        // The deny covers all of ~/Library; only login.keychain-db is bypassed.
        // The broader deny survives `apply_deny_overrides`, so the exception has
        // to consult the bypass list rather than the surviving denies alone.
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &[fixture.home.join("Library")],
            std::slice::from_ref(&fixture.login_db),
        );

        assert!(
            rules.contains(&literal_rule("file-read-data", &fixture.login_db)),
            "narrow child bypass under a broader deny must authorize, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_symlinked_home_grant_honors_canonical_deny() {
        // $HOME is a symlink; the deny is recorded against the canonical path
        // only. Checking just the grant's `original` would miss it.
        let fixture = crate::test_env::KeychainFixture::with_home(|root| {
            let link = root.join("home-link");
            std::os::unix::fs::symlink(root.join("home"), &link).expect("symlink home");
            link
        });
        let canonical_keychains = fixture
            .keychains
            .canonicalize()
            .expect("canonicalize keychains");
        assert_ne!(canonical_keychains, fixture.keychains);

        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &[canonical_keychains],
            &[],
        );

        assert_no_keychain_exception(&rules, "symlinked home with canonical deny");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_symlinked_home_bypass_matches_canonical_deny() {
        let fixture = crate::test_env::KeychainFixture::with_home(|root| {
            let link = root.join("home-link");
            std::os::unix::fs::symlink(root.join("home"), &link).expect("symlink home");
            link
        });
        let canonical_keychains = fixture
            .keychains
            .canonicalize()
            .expect("canonicalize keychains");

        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::Read,
                CapabilitySource::Profile,
            ),
            &[canonical_keychains],
            std::slice::from_ref(&fixture.login_db),
        );

        assert!(
            rules.contains("file-read-data"),
            "a bypass on the symlinked path must lift a deny on its target, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_group_sourced_grant_never_authorizes() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Group("claude_code_macos".to_string()),
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        assert_no_keychain_exception(&rules, "group-sourced grant");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_system_sourced_grant_never_authorizes() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::System,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        assert_no_keychain_exception(&rules, "system-sourced grant");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_mach_services_denied_without_bypass() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            &[],
        );

        assert!(
            !rules.contains("mach-lookup"),
            "a grant alone must not re-allow the keychain mach services, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_mach_services_allowed_when_authorized() {
        let fixture = crate::test_env::KeychainFixture::new();
        let rules = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );

        for service in KEYCHAIN_MACH_SERVICES {
            assert!(
                rules.contains(&format!("(allow mach-lookup (global-name \"{service}\"))")),
                "expected mach allow for {service}, got: {rules}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_directory_grant_without_bypass_does_not_unlock_mach() {
        let fixture = crate::test_env::KeychainFixture::new();
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: fixture.keychains.clone(),
            resolved: fixture.keychains.clone(),
            access: AccessMode::Read,
            is_file: false,
            source: CapabilitySource::Profile,
        });
        let deny_policy = EffectiveDenyPolicy::new(&fixture.keychain_denies(), &[]);

        apply_macos_keychain_db_exception(&mut caps, &deny_policy);

        assert_no_keychain_exception(&caps.platform_rules().join("\n"), "directory grant");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_directory_grant_with_bypass_unlocks_mach_only() {
        let fixture = crate::test_env::KeychainFixture::new();
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: fixture.keychains.clone(),
            resolved: fixture.keychains.clone(),
            access: AccessMode::Read,
            is_file: false,
            source: CapabilitySource::Profile,
        });
        let deny_policy = EffectiveDenyPolicy::new(
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.keychains),
        );

        apply_macos_keychain_db_exception(&mut caps, &deny_policy);

        let rules = caps.platform_rules().join("\n");
        assert!(
            rules.contains("(allow mach-lookup (global-name \"com.apple.securityd\"))"),
            "a bypassed directory grant must unlock the keychain mach services, got: {rules}"
        );
        assert!(
            !rules.contains("file-read"),
            "directory grant must not emit file exceptions, got: {rules}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_runtime_file_rules_require_bypass() {
        let fixture = crate::test_env::KeychainFixture::new();
        let canonical_keychains = fixture
            .keychains
            .canonicalize()
            .expect("canonicalize keychains");
        let escaped_root =
            escape_seatbelt_regex_path(canonical_keychains.to_str().expect("keychains path utf8"))
                .expect("escaped regex path");
        let fl_rule = format!(
            "(allow file-read* (regex #\"^{}/\\.fl[0-9A-Fa-f]+$\"))",
            escaped_root
        );
        let db_rule = format!(
            "(allow file-read* (regex #\"^{}/[^/]+/(?:[^/]+\\.db(?:-(?:wal|shm))?|user\\.kb)$\"))",
            escaped_root
        );

        let denied = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            &[],
        );
        assert!(
            !denied.contains("regex"),
            "runtime keychain files must stay denied without a bypass, got: {denied}"
        );

        let authorized = keychain_exception_rules(
            crate::test_env::keychain_file_cap(
                &fixture.login_db,
                AccessMode::ReadWrite,
                CapabilitySource::Profile,
            ),
            &fixture.keychain_denies(),
            std::slice::from_ref(&fixture.login_db),
        );
        for rule in [&fl_rule, &db_rule] {
            assert!(
                authorized.contains(rule.as_str()),
                "expected runtime keychain rule {rule}, got: {authorized}"
            );
        }
        for rule in [
            fl_rule.replace("file-read*", "file-write*"),
            db_rule.replace("file-read*", "file-write*"),
        ] {
            assert!(
                authorized.contains(rule.as_str()),
                "expected writable runtime keychain rule {rule}, got: {authorized}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_keychain_bypass_without_grant_is_rejected() {
        let fixture = crate::test_env::KeychainFixture::new();
        let mut caps = CapabilitySet::new();
        let mut deny_paths = fixture.keychain_denies();

        let result = apply_deny_overrides(
            std::slice::from_ref(&fixture.login_db),
            &mut deny_paths,
            &mut caps,
        );

        assert!(
            result.is_err(),
            "bypass_protection without a matching grant must be rejected"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_only_bypass_keeps_removed_deny_for_write_queries() {
        let fixture = crate::test_env::KeychainFixture::new();
        let mut caps = CapabilitySet::new();
        caps.add_fs(crate::test_env::keychain_file_cap(
            &fixture.login_db,
            AccessMode::Read,
            CapabilitySource::Profile,
        ));
        let mut denies = vec![fixture.login_db.clone()];
        let bypasses = apply_deny_overrides(
            std::slice::from_ref(&fixture.login_db),
            &mut denies,
            &mut caps,
        )
        .expect("apply bypass");
        assert!(denies.is_empty(), "the bookkeeping deny is removed");

        let policy = EffectiveDenyPolicy::from_applied_bypasses(&denies, &bypasses);
        assert!(
            policy
                .matching_deny_for_access(&fixture.login_db, AccessMode::Read)
                .is_none()
        );
        assert!(
            policy
                .matching_deny_for_access(&fixture.login_db, AccessMode::Write)
                .is_some(),
            "Seatbelt's write deny remains active"
        );
        let rules = caps.platform_rules().join("\n");
        assert!(rules.contains("(allow file-read-data"));
        assert!(!rules.contains("(allow file-write"));
    }

    #[test]
    fn test_effective_deny_policy_uses_path_components_not_string_prefix() {
        let policy = EffectiveDenyPolicy::new(&[PathBuf::from("/home/user")], &[]);

        assert!(policy.is_effectively_denied(Path::new("/home/user/secret")));
        assert!(!policy.is_effectively_denied(Path::new("/home/username/secret")));
    }

    #[test]
    fn test_effective_deny_policy_child_bypass_survives_parent_deny() {
        let policy = EffectiveDenyPolicy::new(
            &[PathBuf::from("/home/user/Library")],
            &[PathBuf::from(
                "/home/user/Library/Keychains/login.keychain-db",
            )],
        );

        assert!(
            !policy
                .is_effectively_denied(Path::new("/home/user/Library/Keychains/login.keychain-db"))
        );
        assert!(policy.is_effectively_denied(Path::new(
            "/home/user/Library/Keychains/metadata.keychain-db"
        )));
    }

    #[test]
    fn test_effective_deny_policy_without_deny_is_never_denied() {
        let policy = EffectiveDenyPolicy::new(&[], &[]);

        assert!(!policy.is_effectively_denied(Path::new("/home/user/Library")));
    }

    #[test]
    fn test_effective_deny_policy_reports_most_specific_deny() {
        let policy = EffectiveDenyPolicy::new(
            &[
                PathBuf::from("/home/user"),
                PathBuf::from("/home/user/Library/Keychains"),
            ],
            &[],
        );

        assert_eq!(
            policy.matching_deny(Path::new("/home/user/Library/Keychains/login.keychain-db")),
            Some(&PathBuf::from("/home/user/Library/Keychains"))
        );
    }

    #[test]
    fn test_effective_deny_policy_matches_query_named_through_symlink() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).expect("mkdir");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let resolved_target = target.canonicalize().expect("canonicalize target");

        let policy = EffectiveDenyPolicy::new(std::slice::from_ref(&resolved_target), &[]);

        assert!(policy.is_effectively_denied(&link.join("secret")));
        assert!(!policy.is_effectively_denied(&dir.path().join("elsewhere")));
    }

    #[test]
    fn test_effective_deny_policy_bypass_named_through_symlink_reopens_deny() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).expect("mkdir");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let resolved_target = target.canonicalize().expect("canonicalize target");

        let policy = EffectiveDenyPolicy::new(
            std::slice::from_ref(&resolved_target),
            std::slice::from_ref(&link),
        );

        assert!(!policy.is_effectively_denied(&resolved_target.join("secret")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_apply_deny_overrides_respects_read_only_grant() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let denied = dir.path().join("readonly");
        std::fs::create_dir_all(&denied).expect("mkdir");

        let denied_canonical = denied.canonicalize().expect("canonicalize");
        let mut deny_paths = vec![denied_canonical];
        let mut caps = CapabilitySet::new();
        // Grant read-only access
        caps.add_fs(FsCapability::new_dir(&denied, AccessMode::Read).expect("grant"));
        let overrides = vec![denied];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        let rules = caps.platform_rules().join("\n");
        assert!(
            rules.contains("allow file-read-data"),
            "should emit read rule for read-only grant, got: {}",
            rules
        );
        assert!(
            !rules.contains("allow file-write*"),
            "must NOT emit write rule for read-only grant, got: {}",
            rules
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_apply_deny_overrides_respects_write_only_grant() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let denied = dir.path().join("writeonly");
        std::fs::create_dir_all(&denied).expect("mkdir");

        let denied_canonical = denied.canonicalize().expect("canonicalize");
        let mut deny_paths = vec![denied_canonical];
        let mut caps = CapabilitySet::new();
        // Grant write-only access
        caps.add_fs(FsCapability::new_dir(&denied, AccessMode::Write).expect("grant"));
        let overrides = vec![denied];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        let rules = caps.platform_rules().join("\n");
        assert!(
            !rules.contains("allow file-read-data"),
            "must NOT emit read rule for write-only grant, got: {}",
            rules
        );
        assert!(
            rules.contains("allow file-write*"),
            "should emit write rule for write-only grant, got: {}",
            rules
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_apply_deny_overrides_merges_complementary_read_write_grants() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let denied = dir.path().join("merged_rw");
        std::fs::create_dir_all(&denied).expect("mkdir");

        let denied_canonical = denied.canonicalize().expect("canonicalize");
        let mut deny_paths = vec![denied_canonical];
        let mut caps = CapabilitySet::new();
        // Two separate grants: Read and Write (not yet deduplicated)
        caps.add_fs(FsCapability::new_dir(&denied, AccessMode::Read).expect("read grant"));
        caps.add_fs(FsCapability::new_dir(&denied, AccessMode::Write).expect("write grant"));
        let overrides = vec![denied];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        let rules = caps.platform_rules().join("\n");
        assert!(
            rules.contains("allow file-read-data"),
            "should emit read rule from merged Read+Write grants, got: {}",
            rules
        );
        assert!(
            rules.contains("allow file-write*"),
            "should emit write rule from merged Read+Write grants, got: {}",
            rules
        );
    }

    #[test]
    fn test_apply_deny_overrides_does_not_remove_broader_deny() {
        // Overriding a child path must NOT remove a broader parent deny.
        let dir = tempfile::tempdir().expect("tmpdir");
        let sub = dir.path().join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir sub");

        let dir_canonical = dir.path().canonicalize().expect("canonicalize dir");
        let sub_canonical = sub.canonicalize().expect("canonicalize sub");

        let mut deny_paths = vec![dir_canonical.clone(), sub_canonical.clone()];
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability::new_dir(&sub, AccessMode::ReadWrite).expect("grant sub"));
        let overrides = vec![sub.clone()];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        // sub should be removed, but parent dir must remain
        assert_eq!(deny_paths.len(), 1);
        assert_eq!(deny_paths[0], dir_canonical);
    }

    #[test]
    fn test_exact_file_directory_bypass_stays_literal_and_keeps_child_denies() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let lock_dir = dir.path().join("claude.lock");
        std::fs::create_dir_all(&lock_dir).expect("mkdir lock dir");
        let child = lock_dir.join("secret");
        std::fs::write(&child, "hidden").expect("write child");

        let lock_canonical = lock_dir.canonicalize().expect("canonicalize lock dir");
        let child_canonical = child.canonicalize().expect("canonicalize child");
        let parent_canonical = dir.path().canonicalize().expect("canonicalize parent");

        let mut deny_paths = vec![
            parent_canonical.clone(),
            lock_canonical.clone(),
            child_canonical.clone(),
        ];
        let mut caps = CapabilitySet::new();
        // Parent directory grant must not widen the exact-file hole.
        caps.add_fs(
            FsCapability::new_dir(dir.path(), AccessMode::ReadWrite).expect("parent grant"),
        );
        caps.add_fs(FsCapability {
            original: lock_dir.clone(),
            resolved: lock_canonical.clone(),
            access: AccessMode::ReadWrite,
            is_file: true,
            source: CapabilitySource::Profile,
        });

        let bypasses =
            apply_deny_overrides(std::slice::from_ref(&lock_dir), &mut deny_paths, &mut caps)
                .expect("exact-file directory bypass");

        assert!(
            bypasses
                .iter()
                .any(|bypass| bypass.path == lock_canonical && bypass.is_file),
            "exact-file directory bypass must stay literal, got: {bypasses:?}"
        );
        assert!(
            deny_paths.contains(&child_canonical),
            "child deny must survive a literal bypass, remaining: {deny_paths:?}"
        );
        assert!(
            !deny_paths.contains(&lock_canonical),
            "the bypass path itself is removed, remaining: {deny_paths:?}"
        );
        assert!(
            deny_paths.contains(&parent_canonical),
            "parent deny must survive, remaining: {deny_paths:?}"
        );

        #[cfg(target_os = "macos")]
        {
            let rules = caps.platform_rules().join("\n");
            assert!(
                rules.contains("literal"),
                "Seatbelt hole must be a literal path, got: {rules}"
            );
            assert!(
                !rules.contains("subpath"),
                "exact-file directory bypass must not emit subpath, got: {rules}"
            );
        }
    }

    #[test]
    fn test_exact_file_symlink_form_stays_literal() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let real = dir.path().join("claude.lock");
        std::fs::create_dir_all(&real).expect("mkdir lock");
        let child = real.join("secret");
        std::fs::write(&child, "hidden").expect("write child");
        let link = dir.path().join("link.lock");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let real_canonical = real.canonicalize().expect("canonicalize lock");
        let child_canonical = child.canonicalize().expect("canonicalize child");
        assert_ne!(
            link, real_canonical,
            "the symlink form must differ from the canonical path"
        );

        let mut deny_paths = vec![real_canonical.clone(), child_canonical.clone()];
        let mut caps = CapabilitySet::new();
        caps.add_fs(
            FsCapability::new_dir(dir.path(), AccessMode::ReadWrite).expect("parent grant"),
        );
        caps.add_fs(FsCapability {
            original: link.clone(),
            resolved: link.clone(),
            access: AccessMode::ReadWrite,
            is_file: true,
            source: CapabilitySource::Profile,
        });

        let bypasses =
            apply_deny_overrides(std::slice::from_ref(&link), &mut deny_paths, &mut caps)
                .expect("symlink-form exact-file bypass");

        assert!(
            bypasses.iter().any(|bypass| bypass.is_file),
            "an exact-file grant stored as the symlink must stay literal, got: {bypasses:?}"
        );
        assert!(
            deny_paths.contains(&child_canonical),
            "child deny must survive a literal bypass, remaining: {deny_paths:?}"
        );
        assert!(
            !deny_paths.contains(&real_canonical),
            "the bypass path itself is removed, remaining: {deny_paths:?}"
        );

        #[cfg(target_os = "macos")]
        {
            let rules = caps.platform_rules().join("\n");
            assert!(
                rules.contains("literal"),
                "Seatbelt hole must be a literal path, got: {rules}"
            );
            assert!(
                !rules.contains("subpath"),
                "symlink-form exact-file bypass must not emit subpath, got: {rules}"
            );
        }
    }

    #[test]
    fn test_directory_grant_symlink_form_still_opens_subtree() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let real = dir.path().join("aws");
        std::fs::create_dir_all(&real).expect("mkdir aws");
        let child = real.join("credentials");
        std::fs::write(&child, "secret").expect("write credentials");
        let link = dir.path().join("aws-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let real_canonical = real.canonicalize().expect("canonicalize aws");
        let child_canonical = child.canonicalize().expect("canonicalize child");
        let mut deny_paths = vec![real_canonical.clone(), child_canonical.clone()];
        let mut caps = CapabilitySet::new();
        caps.add_fs(
            FsCapability::new_dir(dir.path(), AccessMode::ReadWrite).expect("parent grant"),
        );
        caps.add_fs(FsCapability {
            original: link.clone(),
            resolved: link.clone(),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::Profile,
        });

        let bypasses =
            apply_deny_overrides(std::slice::from_ref(&link), &mut deny_paths, &mut caps)
                .expect("symlink-form directory bypass");

        assert!(
            bypasses.iter().any(|bypass| !bypass.is_file),
            "a directory grant stored as the symlink stays a subtree, got: {bypasses:?}"
        );
        assert!(
            deny_paths.is_empty(),
            "subtree bypass removes the directory and its child denies, remaining: {deny_paths:?}"
        );
    }

    #[test]
    fn test_directory_grant_bypass_still_opens_subtree() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let granted = dir.path().join("aws");
        std::fs::create_dir_all(&granted).expect("mkdir aws");
        let child = granted.join("credentials");
        std::fs::write(&child, "secret").expect("write credentials");

        let granted_canonical = granted.canonicalize().expect("canonicalize grant");
        let child_canonical = child.canonicalize().expect("canonicalize child");
        let mut deny_paths = vec![granted_canonical.clone(), child_canonical.clone()];
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability::new_dir(&granted, AccessMode::ReadWrite).expect("dir grant"));

        let bypasses =
            apply_deny_overrides(std::slice::from_ref(&granted), &mut deny_paths, &mut caps)
                .expect("directory bypass");

        assert!(
            bypasses
                .iter()
                .any(|bypass| bypass.path == granted_canonical && !bypass.is_file),
            "a directory grant bypass stays a subtree, got: {bypasses:?}"
        );
        assert!(
            deny_paths.is_empty(),
            "subtree bypass removes the directory and its child denies, remaining: {deny_paths:?}"
        );

        #[cfg(target_os = "macos")]
        {
            let rules = caps.platform_rules().join("\n");
            assert!(
                rules.contains("subpath"),
                "directory grant bypass must emit subpath, got: {rules}"
            );
        }
    }

    #[test]
    fn test_apply_deny_overrides_rejects_missing_grant() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let denied = dir.path().join("denied");
        std::fs::create_dir_all(&denied).expect("mkdir denied");

        let denied_canonical = denied.canonicalize().expect("canonicalize");
        let mut deny_paths = vec![denied_canonical];
        let mut caps = CapabilitySet::new();
        // No grant added — override should fail
        let overrides = vec![denied];

        let result = apply_deny_overrides(&overrides, &mut deny_paths, &mut caps);
        assert!(result.is_err());
        let err = result.expect_err("expected error");
        assert!(
            err.to_string().contains("no matching grant"),
            "error should mention missing grant, got: {}",
            err
        );
    }

    #[test]
    fn test_apply_deny_overrides_rejects_group_sourced_grant() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let denied = dir.path().join("group_granted");
        std::fs::create_dir_all(&denied).expect("mkdir");

        let denied_canonical = denied.canonicalize().expect("canonicalize");
        let mut deny_paths = vec![denied_canonical];
        let mut caps = CapabilitySet::new();
        // Add a group-sourced grant (not user intent)
        let mut cap = FsCapability::new_dir(dir.path(), AccessMode::ReadWrite).expect("grant");
        cap.source = CapabilitySource::Group("system_write".to_string());
        caps.add_fs(cap);
        let overrides = vec![denied];

        let result = apply_deny_overrides(&overrides, &mut deny_paths, &mut caps);
        assert!(result.is_err());
        let err = result.expect_err("expected error");
        assert!(
            err.to_string().contains("no matching grant"),
            "group grant should not satisfy bypass_protection, got: {}",
            err
        );
    }

    #[test]
    fn test_apply_deny_overrides_removes_symlink_and_target_deny_paths() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let target = dir.path().join("real_dir");
        std::fs::create_dir_all(&target).expect("mkdir target");
        let link = dir.path().join("link_dir");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let target_canonical = target.canonicalize().expect("canonicalize target");
        let link_expanded = link.clone();

        // add_deny_access_rules records both the symlink path and the resolved target
        let mut deny_paths = vec![link_expanded.clone(), target_canonical.clone()];
        let mut caps = CapabilitySet::new();
        // Grant via the target (which is what profile filesystem grants canonicalize to)
        caps.add_fs(FsCapability::new_dir(&target, AccessMode::ReadWrite).expect("grant"));
        // Override via the symlink path (what the user writes in their profile)
        let overrides = vec![link];

        apply_deny_overrides(&overrides, &mut deny_paths, &mut caps).expect("should succeed");

        assert!(
            deny_paths.is_empty(),
            "both symlink and target deny paths should be removed, remaining: {:?}",
            deny_paths
        );
    }

    #[test]
    fn test_deny_access_skips_nix_store_canonical_on_linux() {
        // Verify that add_deny_access_rules still includes canonical paths
        // for non-Nix-store symlinks (the skip logic only fires for
        // /nix/store targets, tested via should_skip_resolved_deny_target).
        let dir = tempfile::tempdir().expect("create tempdir");
        let target = dir.path().join("real_file");
        std::fs::write(&target, "content").expect("write target");
        let link = dir.path().join("link_file");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let mut caps = CapabilitySet::new();
        let mut deny_paths = Vec::new();
        let link_str = link.to_str().expect("valid utf8");
        add_deny_access_rules(link_str, &mut caps, &mut deny_paths).expect("add deny rules");

        let link_canonical = link.canonicalize().expect("canonicalize");

        // Precondition: the canonical is not a nix store path
        assert!(
            !should_skip_resolved_deny_target(&link_canonical),
            "precondition: tempdir canonical is not a nix store path"
        );

        // Both the symlink and its canonical target should be in deny_paths
        assert!(
            deny_paths.contains(&link),
            "deny_paths must contain the symlink path"
        );
        assert!(
            deny_paths.contains(&link_canonical),
            "non-nix-store canonical should still be added to deny_paths"
        );
    }

    #[test]
    fn test_nix_runtime_group_includes_expected_paths() {
        let json = crate::config::embedded::embedded_policy_json();
        let policy = load_policy(json).expect("parse policy.json");
        let group = policy
            .groups
            .get("nix_runtime")
            .expect("nix_runtime group must exist");
        let read_paths = &group
            .allow
            .as_ref()
            .expect("nix_runtime must have allow block")
            .read;
        assert!(
            read_paths.contains(&"/nix/store".to_string()),
            "nix_runtime group must include /nix/store for NixOS compatibility"
        );
        assert!(
            read_paths.contains(&"~/.local/share/nix".to_string()),
            "nix_runtime group must include ~/.local/share/nix (trusted-settings.json, chroot-store roots)"
        );
    }

    #[test]
    fn test_nix_profile_state_write_group_includes_profile_state_path() {
        let json = crate::config::embedded::embedded_policy_json();
        let policy = load_policy(json).expect("parse policy.json");
        let group = policy
            .groups
            .get("nix_profile_state_write")
            .expect("nix_profile_state_write group must exist");
        let allow = group
            .allow
            .as_ref()
            .expect("nix_profile_state_write must have allow block");
        let write_paths = &allow.write;
        assert!(
            write_paths.contains(&"~/.local/state/nix/profiles".to_string()),
            "nix_profile_state_write must grant write on ~/.local/state/nix/profiles \
             for Nix profile mutation"
        );
        assert!(
            allow.read.is_empty(),
            "nix_profile_state_write is write-only: read access stays in nix_runtime"
        );
    }

    #[test]
    fn test_rtk_state_group_grants_history_data_dir() {
        let json = crate::config::embedded::embedded_policy_json();
        let policy = load_policy(json).expect("parse policy.json");
        let group = policy
            .groups
            .get("rtk_state")
            .expect("rtk_state group must exist");
        let allow = group
            .allow
            .as_ref()
            .expect("rtk_state must have allow block");
        assert!(
            allow.readwrite.contains(&"~/.local/share/rtk".to_string()),
            "rtk_state must grant read-write access to ~/.local/share/rtk \
             so rtk can update history.db"
        );
        assert!(
            allow.read.is_empty() && allow.write.is_empty(),
            "rtk_state grants read-write only: history.db needs both to persist"
        );
    }

    #[test]
    fn test_snap_linux_group_includes_snap_mount_paths() {
        let json = crate::config::embedded::embedded_policy_json();
        let policy = load_policy(json).expect("parse policy.json");
        let group = policy
            .groups
            .get("snap_linux")
            .expect("snap_linux group must exist");
        let read_paths = &group
            .allow
            .as_ref()
            .expect("snap_linux must have allow block")
            .read;
        assert!(read_paths.contains(&"/snap".to_string()));
        assert!(read_paths.contains(&"/var/lib/snapd/snap".to_string()));
    }

    #[test]
    fn test_find_denied_user_grants_detects_overlap() {
        let path = PathBuf::from("/nonexistent/test/secret");
        let policy = load_policy(
            r#"{"meta":{"version":2,"schema_version":"2.0"},"groups":{
                "deny_creds":{"description":"creds","deny":{"access":["/nonexistent/test/secret"]}}
            }}"#,
        )
        .expect("parse policy");

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: path.clone(),
            resolved: path.clone(),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        let conflicts = find_denied_user_grants(&[path], &caps, &policy);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].1.as_deref(), Some("deny_creds"));
    }

    #[test]
    fn test_find_denied_user_grants_ignores_non_user_grants() {
        let path = PathBuf::from("/nonexistent/test/secret");
        let policy = load_policy(sample_policy_json()).expect("parse policy");

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: path.clone(),
            resolved: path.clone(),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::Group("system".to_string()),
        });

        let conflicts = find_denied_user_grants(&[path], &caps, &policy);
        assert!(conflicts.is_empty());
    }

    #[test]
    fn test_find_denied_user_grants_profile_deny_without_group() {
        let path = PathBuf::from("/nonexistent/test/profile_denied");
        let policy = load_policy(r#"{"meta":{"version":2,"schema_version":"2.0"},"groups":{}}"#)
            .expect("parse policy");

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: path.clone(),
            resolved: path.clone(),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        let conflicts = find_denied_user_grants(&[path], &caps, &policy);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].1.is_none());
    }

    #[cfg(target_os = "macos")]
    mod glob_regex_tests {
        use super::*;

        /// These tests exercise the whole pattern as glob syntax (no separate
        /// literal-path prefix), matching the pre-refactor `glob_to_seatbelt_regex`.
        fn glob_to_seatbelt_regex(glob: &str) -> Result<String> {
            glob_to_seatbelt_regex_with_literal_prefix("", glob)
        }

        #[test]
        fn test_glob_regex_literal_path() {
            let re = glob_to_seatbelt_regex("/home/user/file.json").expect("ok");
            assert_eq!(re, r"^/home/user/file\.json$");
        }

        #[test]
        fn test_glob_regex_single_star() {
            let re = glob_to_seatbelt_regex("/tmp/*.json").expect("ok");
            assert_eq!(re, r"^/tmp/[^/]*\.json$");
        }

        #[test]
        fn test_glob_regex_double_star_slash_prefix() {
            let re = glob_to_seatbelt_regex("**/appsettings.json").expect("ok");
            assert_eq!(re, r"^(.*/)?appsettings\.json$");
        }

        #[test]
        fn test_glob_regex_double_star_mid_pattern() {
            let re = glob_to_seatbelt_regex("/repo/**/appsettings.json").expect("ok");
            assert_eq!(re, r"^/repo/(.*/)?appsettings\.json$");
        }

        #[test]
        fn test_glob_regex_double_star_at_end() {
            // Does NOT match the prefix itself without a trailing slash.
            let re = glob_to_seatbelt_regex("/repo/**").expect("ok");
            assert_eq!(re, r"^/repo/.*$");
        }

        #[test]
        fn test_glob_regex_question_mark_errors() {
            let err = glob_to_seatbelt_regex("/tmp/emacs?").expect_err("must error");
            assert!(matches!(err, NonoError::ConfigParse(_)));
        }

        #[test]
        fn test_glob_regex_character_class_errors() {
            let err = glob_to_seatbelt_regex("/path/file[0-9].log").expect_err("must error");
            assert!(matches!(err, NonoError::ConfigParse(_)));
        }

        #[test]
        fn test_glob_regex_double_star_with_prefix_wildcard() {
            let re = glob_to_seatbelt_regex("/repo/**/appsettings*.json").expect("ok");
            assert_eq!(re, r"^/repo/(.*/)?appsettings[^/]*\.json$");
        }

        #[test]
        fn test_glob_regex_dot_env_wildcard() {
            let re = glob_to_seatbelt_regex("**/.env.*").expect("ok");
            assert_eq!(re, r"^(.*/)?\.env\.[^/]*$");
        }

        #[test]
        fn test_glob_regex_metachar_escaping() {
            let re = glob_to_seatbelt_regex("/path/f(o+o)|bar$.txt").expect("ok");
            assert_eq!(re, r"^/path/f\(o\+o\)\|bar\$\.txt$");
        }

        #[test]
        fn test_glob_regex_double_quote_escaped() {
            let re = glob_to_seatbelt_regex("/path/say\"hello\"").expect("ok");
            assert_eq!(re, "^/path/say\\\"hello\\\"$");
        }

        #[test]
        fn test_glob_regex_control_character_errors() {
            let err = glob_to_seatbelt_regex("/path/\x01bad").expect_err("must error");
            assert!(matches!(err, NonoError::ConfigParse(_)));
        }

        #[test]
        fn test_glob_regex_trailing_star() {
            let re = glob_to_seatbelt_regex("/var/folders/emacs*").expect("ok");
            assert_eq!(re, r"^/var/folders/emacs[^/]*$");
        }

        #[test]
        fn test_glob_regex_double_star_trailing() {
            // ^/path/.*$ requires the slash — does not match /path without one.
            let re = glob_to_seatbelt_regex("/path/**").expect("ok");
            assert_eq!(re, r"^/path/.*$");
        }
    }

    #[test]
    fn test_expand_glob_path_literal_passthrough() {
        let result = expand_glob_path("/nonexistent/literal/path.json").expect("ok");
        assert_eq!(
            result,
            vec![PathBuf::from("/nonexistent/literal/path.json")]
        );
    }

    #[test]
    fn test_expand_glob_path_single_star_stays_in_level() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        std::fs::write(root.join("a.json"), "").expect("write");
        std::fs::write(root.join("b.json"), "").expect("write");
        std::fs::write(root.join("c.txt"), "").expect("write");
        std::fs::create_dir(root.join("sub")).expect("mkdir");
        std::fs::write(root.join("sub").join("d.json"), "").expect("write");

        let pattern = format!("{}/*.json", root.display());
        let mut result = expand_glob_path(&pattern).expect("ok");
        result.sort();

        assert_eq!(result, vec![root.join("a.json"), root.join("b.json")]);
        assert!(!result.iter().any(|p| p.ends_with("d.json")));
    }

    #[test]
    fn test_expand_glob_path_double_star_crosses_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        std::fs::create_dir_all(root.join("a/b")).expect("mkdir");
        std::fs::write(root.join("top.json"), "").expect("write");
        std::fs::write(root.join("a").join("mid.json"), "").expect("write");
        std::fs::write(root.join("a/b").join("deep.json"), "").expect("write");
        std::fs::write(root.join("a").join("other.txt"), "").expect("write");

        let pattern = format!("{}/**/*.json", root.display());
        let mut result = expand_glob_path(&pattern).expect("ok");
        result.sort();

        assert!(result.contains(&root.join("top.json")));
        assert!(result.contains(&root.join("a").join("mid.json")));
        assert!(result.contains(&root.join("a/b").join("deep.json")));
        assert!(
            !result
                .iter()
                .any(|p| p.extension().is_some_and(|e| e == "txt"))
        );
    }

    #[test]
    fn test_expand_glob_path_empty_match_returns_empty() {
        let result = expand_glob_path("/nonexistent/path/**/*.json").expect("ok");
        assert!(result.is_empty());
    }

    #[test]
    fn test_expand_glob_path_star_does_not_enter_siblings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        std::fs::create_dir(root.join("sibling")).expect("mkdir");
        std::fs::write(root.join("sibling").join("secret.json"), "").expect("write");
        std::fs::write(root.join("safe.json"), "").expect("write");

        let pattern = format!("{}/*.json", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        assert_eq!(result, vec![root.join("safe.json")]);
    }

    #[test]
    #[cfg(unix)]
    fn test_expand_glob_path_rejects_symlink_escaping_root_via_double_star() {
        let outside = tempfile::tempdir().expect("tempdir");
        std::fs::write(outside.path().join("secret"), "top secret").expect("write");

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::os::unix::fs::symlink(outside.path(), root.join("escape")).expect("symlink");

        let pattern = format!("{}/**", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        assert!(
            !result.iter().any(|p| p.starts_with(outside.path())),
            "escaped outside root: {result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_expand_glob_path_allows_symlink_pointing_inside_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir(root.join("real")).expect("mkdir");
        std::fs::write(root.join("real").join("data.json"), "").expect("write");
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).expect("symlink");

        let pattern = format!("{}/*", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        // The symlink itself resolves inside the root, so matching it is fine —
        // it doesn't widen the grant beyond $root.
        assert!(result.contains(&root.join("alias")));
        assert!(result.contains(&root.join("real")));
    }

    #[test]
    #[cfg(unix)]
    fn test_expand_glob_path_skips_broken_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::os::unix::fs::symlink(root.join("does-not-exist"), root.join("broken.json"))
            .expect("symlink");

        let pattern = format!("{}/*.json", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        assert!(result.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn test_expand_glob_path_does_not_recurse_through_symlinked_dir_even_when_matching() {
        let outside = tempfile::tempdir().expect("tempdir");
        std::fs::write(outside.path().join("nested.json"), "").expect("write");

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::os::unix::fs::symlink(outside.path(), root.join("escape")).expect("symlink");

        let pattern = format!("{}/**/*.json", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        assert!(
            !result.iter().any(|p| p.starts_with(outside.path())),
            "walked into a symlinked directory outside root: {result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_expand_glob_path_rejects_symlink_cycle_without_hanging() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir(root.join("a")).expect("mkdir");
        std::os::unix::fs::symlink(root.join("a"), root.join("a").join("cycle")).expect("symlink");

        let pattern = format!("{}/**", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        // Should terminate (no infinite recursion via the self-referential symlink)
        // and the cycle entry itself resolves inside root, so it's allowed.
        assert!(result.contains(&root.join("a")));
    }

    #[test]
    fn test_expand_glob_path_literal_bracket_in_ancestor_dir_name_still_matches() {
        // Next.js-style dynamic route directories use literal `[param]` names;
        // a bracket anywhere in the walk root must not be glob-reinterpreted.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("proj[x]");
        std::fs::create_dir(&root).expect("mkdir");
        std::fs::write(root.join("safe.json"), "").expect("write");

        let pattern = format!("{}/*.json", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        assert_eq!(result, vec![root.join("safe.json")]);
    }

    #[test]
    fn test_expand_glob_path_question_mark_in_suffix_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("fileA.json"), "").expect("write");

        // '*' forces the code past the literal-passthrough early-return, into the
        // globset-building branch; '?' there must be rejected, not silently
        // treated as a single-char wildcard.
        let pattern = format!("{}/file?.*", root.display());
        expand_glob_path(&pattern).expect_err("must reject '?' as unsupported");
    }

    #[test]
    fn test_expand_glob_path_bracket_class_in_suffix_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("fileA.json"), "").expect("write");

        let pattern = format!("{}/file[A-Z]*.json", root.display());
        expand_glob_path(&pattern).expect_err("must reject '[...]' as unsupported");
    }

    #[test]
    fn test_expand_glob_path_literal_bracket_in_matched_filename() {
        // A real file whose own name contains brackets/braces must still be
        // matchable by a trailing `*` — the escaping must not break real matches.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("weird{name}.json"), "").expect("write");

        let pattern = format!("{}/*.json", root.display());
        let result = expand_glob_path(&pattern).expect("ok");

        assert_eq!(result, vec![root.join("weird{name}.json")]);
    }

    #[test]
    fn test_system_read_macos_does_not_grant_plain_volumes() {
        // Regression for the overbroad grant reported in discussion #1482:
        // `/Volumes` is where external drives, disk images, and network
        // shares mount, and unlike `/System/Volumes` (needed only to match
        // APFS firmlink-resolved paths, see docs/cli/internals/seatbelt.mdx),
        // no executable needs it to function. Granting it by default handed
        // every sandboxed process read access to the contents of any mounted
        // volume, regardless of what the invocation actually touches.
        let policy = load_embedded_policy().expect("load embedded policy");
        let group = policy
            .groups
            .get("system_read_macos")
            .expect("system_read_macos group must exist");
        let read_paths = &group.allow.as_ref().expect("allow ops").read;

        assert!(
            !read_paths.iter().any(|p| p == "/Volumes"),
            "system_read_macos must not grant plain /Volumes: {read_paths:?}"
        );
        assert!(
            read_paths.iter().any(|p| p == "/System/Volumes"),
            "system_read_macos should still grant /System/Volumes for firmlink resolution: {read_paths:?}"
        );
        // Exec is scoped to the read set, so platform helper dirs must be readable.
        assert!(
            read_paths.iter().any(|p| p == "/usr/libexec"),
            "system_read_macos must grant /usr/libexec: {read_paths:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_deny_rules_also_deny_exec_and_map_executable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("bin");
        std::fs::write(&file, b"x").expect("write");
        let mut caps = CapabilitySet::new();
        emit_macos_deny_rules_for_path(&file, &mut caps).expect("emit");
        let rules = caps.platform_rules();
        assert!(rules.iter().any(|r| r.contains("deny file-read-data")));
        assert!(rules.iter().any(|r| r.contains("deny file-map-executable")));
        assert!(
            rules
                .iter()
                .any(|r| r.contains("deny process-exec*") && r.contains("literal"))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn child_keychain_denies_preserve_bypass_modes_and_filter_shape() {
        let fixture = crate::test_env::KeychainFixture::new();
        let mut caps = CapabilitySet::new();
        caps.add_fs(crate::test_env::keychain_file_cap(
            &fixture.login_db,
            AccessMode::Read,
            CapabilitySource::User,
        ));
        let mut denies = fixture.keychain_denies();
        let bypasses = apply_deny_overrides(
            std::slice::from_ref(&fixture.login_db),
            &mut denies,
            &mut caps,
        )
        .expect("bypass");
        let policy = EffectiveDenyPolicy::from_applied_bypasses(&denies, &bypasses);
        // A file-to-directory replacement must not widen the recorded bypass.
        std::fs::remove_file(&fixture.login_db).expect("remove file");
        std::fs::create_dir(&fixture.login_db).expect("replace with directory");
        let rules = policy.keychain_child_deny_rules().expect("rules");
        assert!(
            rules
                .iter()
                .any(|rule| rule.starts_with("(deny file-read-data")
                    && rule.contains("(require-not (literal ")
                    && rule.contains("login.keychain-db"))
        );
        assert!(
            rules
                .iter()
                .filter(|rule| rule.starts_with("(deny file-write*"))
                .all(|rule| !rule.contains("require-not"))
        );
        for rule in rules {
            caps.add_platform_rule(rule).expect("valid platform rule");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn child_keychain_denies_limit_parent_denies_to_keychains() {
        let fixture = crate::test_env::KeychainFixture::with_home(|root| {
            let link = root.join("linked-home");
            std::os::unix::fs::symlink(root.join("home"), &link).expect("symlink");
            link
        });
        let policy = EffectiveDenyPolicy::from_applied_bypasses(
            &[
                fixture.home.clone(),
                fixture.home.canonicalize().expect("canonical home"),
            ],
            &[],
        );
        let rules = policy.keychain_child_deny_rules().expect("rules");
        assert!(!rules.is_empty());
        assert!(rules.iter().all(|rule| rule.contains("/Library/Keychains")));
        let canonical = fixture
            .keychains
            .canonicalize()
            .expect("canonical keychains");
        assert!(
            rules
                .iter()
                .any(|rule| rule.contains(canonical.to_str().expect("utf8")))
        );
        let unrelated =
            EffectiveDenyPolicy::from_applied_bypasses(&[fixture.home.join(".aws")], &[]);
        assert!(
            unrelated
                .keychain_child_deny_rules()
                .expect("rules")
                .is_empty()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn child_keychain_denies_include_explicitly_denied_symlink_targets() {
        let fixture = crate::test_env::KeychainFixture::new();
        let target = fixture.home.join("external-db");
        std::fs::write(&target, "synthetic").expect("target");
        std::fs::remove_file(&fixture.login_db).expect("remove db");
        std::os::unix::fs::symlink(&target, &fixture.login_db).expect("symlink db");
        let mut caps = CapabilitySet::new();
        let mut denies = Vec::new();
        add_deny_access_rules(
            fixture.login_db.to_str().expect("utf8"),
            &mut caps,
            &mut denies,
        )
        .expect("outer deny");
        let rules = EffectiveDenyPolicy::from_applied_bypasses(&denies, &[])
            .keychain_child_deny_rules()
            .expect("child rules");
        let target = target.canonicalize().expect("canonical target");
        for operation in ["file-read-data", "file-write*"] {
            assert!(
                rules
                    .iter()
                    .any(|rule| rule.starts_with(&format!("(deny {operation}"))
                        && rule.contains(target.to_str().expect("utf8 target")))
            );
        }
    }
}
