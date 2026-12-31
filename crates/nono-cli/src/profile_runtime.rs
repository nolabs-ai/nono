use crate::cli::SandboxArgs;
use crate::{package, profile};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, DirBuilder};
use std::path::{Component, Path, PathBuf};

pub(crate) struct PreparedProfile {
    pub(crate) loaded_profile: Option<profile::Profile>,
    pub(crate) command_policies: Option<crate::command_policy::CommandPoliciesConfig>,
    pub(crate) capability_elevation: bool,
    /// Named approval backends from the profile `security` section (decoupled
    /// from `command_policies`). Drives the supervised-mode approval backend.
    pub(crate) approval_backends:
        std::collections::BTreeMap<String, crate::command_policy::ApprovalBackendConfig>,
    /// Default routing for `approval_backends` (the backend name for supervised
    /// approvals).
    pub(crate) approval_defaults: Option<crate::command_policy::ApprovalDefaultsConfig>,
    #[cfg(target_os = "linux")]
    pub(crate) wsl2_proxy_policy: profile::Wsl2ProxyPolicy,
    #[cfg(target_os = "linux")]
    pub(crate) af_unix_mediation: profile::LinuxAfUnixMediation,
    #[cfg(target_os = "linux")]
    pub(crate) sandbox_policy: profile::LinuxSandboxPolicy,
    #[cfg(target_os = "linux")]
    pub(crate) explicit_sandbox_policy: Option<profile::LinuxSandboxPolicy>,
    #[cfg(target_os = "linux")]
    pub(crate) isolate: profile::LinuxIsolateConfig,
    pub(crate) workdir_access: Option<profile::WorkdirAccess>,
    pub(crate) rollback_exclude_patterns: Vec<String>,
    pub(crate) rollback_exclude_globs: Vec<String>,
    pub(crate) session_recording: Option<profile::SessionRecordingConfig>,
    pub(crate) network_profile: Option<String>,
    pub(crate) allow_domain: Vec<profile::AllowDomainEntry>,
    pub(crate) deny_domain: Vec<String>,
    pub(crate) credentials: Vec<String>,
    pub(crate) custom_credentials: HashMap<String, profile::CustomCredentialDef>,
    pub(crate) credential_providers: HashMap<String, profile::CredentialProviderDef>,
    pub(crate) credential_routes: Vec<profile::CredentialRouteDef>,
    pub(crate) tls_intercept: Option<profile::TlsInterceptConfig>,
    pub(crate) no_proxy: Vec<String>,
    pub(crate) upstream_proxy: Option<String>,
    pub(crate) upstream_bypass: Vec<String>,
    /// Named approval backends from the profile `network` section. When
    /// non-empty, a CONNECT host not on the allowlist triggers a runtime
    /// approval prompt (instead of an immediate 403).
    pub(crate) network_approval_backends:
        std::collections::BTreeMap<String, crate::command_policy::ApprovalBackendConfig>,
    /// Default routing for `network_approval_backends`.
    pub(crate) network_approval_defaults: Option<crate::command_policy::ApprovalDefaultsConfig>,
    pub(crate) listen_ports: Vec<u16>,
    pub(crate) open_url_origins: Vec<String>,
    pub(crate) open_url_allow_localhost: bool,
    pub(crate) allow_launch_services: bool,
    pub(crate) allow_gpu: bool,
    pub(crate) allow_parent_of_protected: bool,
    pub(crate) ignored_denial_paths: Vec<PathBuf>,
    pub(crate) suppressed_system_service_operations: Vec<String>,
    /// `diagnostics.redaction.extra_env_vars` from the profile: extra
    /// environment-variable name globs to redact in diagnostics and audit
    /// records. Add-only; never removes a secure default.
    pub(crate) redaction_extra_env_vars: Vec<String>,
    /// `diagnostics.network_denial_audit` from the profile: budget for
    /// recording denied network syscalls individually. Validated again when
    /// resolved against any CLI override.
    pub(crate) network_denial_audit: crate::profile::NetworkDenialAuditConfig,
    /// Environment variable names the profile itself marks as secret,
    /// derived from the profile rather than authored. See
    /// [`collect_derived_redaction_env_vars`].
    pub(crate) redaction_derived_env_vars: Vec<String>,
    pub(crate) allowed_env_vars: Option<Vec<String>>,
    pub(crate) denied_env_vars: Option<Vec<String>>,
    pub(crate) case_insensitive_env_vars: bool,
    /// Expanded `environment.set_vars` entries (key, expanded-value). `None`
    /// when the profile has no `set_vars`. Values are expanded with
    /// [`profile::expand_vars`] at prepare time.
    pub(crate) set_vars: Option<Vec<(String, String)>>,
    /// Command binaries already resolved (canonicalized, stat'd, hashed) while
    /// validating the profile's `command_policies`. Building the command-mediation
    /// plan reuses this instead of resolving — and re-hashing — every
    /// controlled binary a second time.
    pub(crate) resolved_command_binaries: Option<crate::command_policy::ResolvedCommandBinaries>,
}

#[derive(Clone, Copy)]
struct PrepareProfileOptions {
    install_hooks: bool,
    hook_output_silent: bool,
}

fn install_profile_hooks(_profile_name: Option<&str>, profile: &profile::Profile, silent: bool) {
    // In-binary hook installation was removed in v0.44.0 alongside
    // the hooks.rs module. Profiles that ship a `hooks.<target>`
    // block are surfaced as a one-line note; the actual wiring
    // belongs in the pack's `wiring` directives now.
    if profile.hooks.hooks.is_empty() {
        return;
    }
    if !silent {
        for target in profile.hooks.hooks.keys() {
            eprintln!(
                "  Note: profile declares hooks.{target} but in-profile hook \
                 installation has been removed; move the wiring into the pack's \
                 package.json `wiring` directives."
            );
        }
    }
}

/// Only profile artifacts covered by both the lockfile and the pinned
/// publisher's verified bundle can authorize raw Seatbelt policy.
#[derive(Debug, Default)]
struct VerifiedProfiles {
    files: std::collections::HashSet<profile::ProfileFile>,
}

impl VerifiedProfiles {
    fn record_pack(
        &mut self,
        install_dir: &Path,
        locked: &package::LockedPackage,
        signed: HashMap<String, String>,
    ) -> crate::Result<()> {
        let root = install_dir.canonicalize().map_err(nono::NonoError::Io)?;
        for (path, sha256) in signed {
            if locked.artifacts.get(&path).is_some_and(|artifact| {
                artifact.artifact_type == package::ArtifactType::Profile
                    && artifact.sha256 == sha256
            }) {
                // Resolve the store directory only. Following a symlink at
                // the artifact path would confer trust outside the pack.
                self.files.insert(profile::ProfileFile {
                    path: root.join(path),
                    sha256,
                });
            }
        }
        Ok(())
    }

    fn require_signed_sources(
        &self,
        pack: &str,
        sources: &profile::ProfileSources,
    ) -> crate::Result<()> {
        let package = package::parse_package_ref(pack)?;
        let public_profile = package::package_install_dir(&package.namespace, &package.name)?
            .canonicalize()
            .map_err(nono::NonoError::Io)?
            .join("profiles")
            .join(format!("{}.json", package.name));
        let reason = if sources
            .files
            .first()
            .is_none_or(|file| file.path != public_profile)
        {
            "The selected file differs from the pack's public profile.".to_string()
        } else if sources.builtin_seatbelt_rules {
            "A built-in base contributes raw Seatbelt rules.".to_string()
        } else if let Some(file) = sources.files.iter().find(|file| !self.files.contains(file)) {
            format!(
                "No signed profile artifact matches '{}'.",
                file.path.display()
            )
        } else {
            return Ok(());
        };
        Err(nono::NonoError::PackageVerification {
            package: pack.to_string(),
            reason: format!("raw macOS Seatbelt rules require verified profile sources. {reason}"),
        })
    }
}

/// Verify that all packs declared in the profile are installed and intact.
///
/// For each pack:
/// 1. Check the pack directory exists
/// 2. Verify artifact SHA-256 digests against the lockfile
/// 3. Re-verify Sigstore bundles from the stored `.nono-trust.bundle` file
fn verify_profile_packs(
    packs: &[String],
    profile: &profile::Profile,
) -> crate::Result<VerifiedProfiles> {
    let lockfile = if packs.is_empty() {
        package::Lockfile::default()
    } else {
        package::read_lockfile()?
    };
    verify_profile_packs_with_lock(packs, profile, &lockfile, false)
}

pub(crate) fn verify_advisory_packs(
    profile: &profile::Profile,
    dry_run: bool,
    silent: bool,
) -> crate::Result<Vec<crate::platform_policy::LocalPack>> {
    if profile.packs.is_empty() {
        return Ok(Vec::new());
    }

    let lockfile = package::read_lockfile()?;
    let mut identities = Vec::new();
    for key in &profile.packs {
        let package_ref = package::parse_package_ref(key)?;
        let installed = package::package_install_dir(&package_ref.namespace, &package_ref.name)?;
        if !installed.is_dir() {
            return Err(missing_advisory_pack(key));
        }
        let locked =
            lockfile
                .packages
                .get(key)
                .ok_or_else(|| nono::NonoError::PackageVerification {
                    package: key.clone(),
                    reason: format!("no lockfile entry; reinstall with: nono pull {key} --force"),
                })?;
        if installed.join("groups.json").is_file() && !locked.artifacts.contains_key("groups.json")
        {
            return Err(nono::NonoError::PackageVerification {
                package: key.clone(),
                reason: format!(
                    "groups.json is not in the lockfile; reinstall with: nono pull {key} --force"
                ),
            });
        }
        let artifacts = serde_json::to_vec(&locked.artifacts)
            .map_err(|error| nono::NonoError::ConfigParse(error.to_string()))?;
        identities.push(crate::platform_policy::LocalPack {
            name: key.clone(),
            version: locked.version.clone(),
            digest: format!("sha256:{}", crate::platform_client::sha256_hex(&artifacts)),
        });
    }
    if !dry_run {
        crate::package_status::enforce_for_resolved_packs(&profile.packs, silent)?;
        verify_profile_packs_with_lock(&profile.packs, profile, &lockfile, true)?;
    }
    Ok(identities)
}

fn missing_advisory_pack(key: &str) -> nono::NonoError {
    nono::NonoError::ActionRequired(format!(
        "local pack '{key}' is not installed; install it with: nono pull {key}"
    ))
}

fn verify_profile_packs_with_lock(
    packs: &[String],
    profile: &profile::Profile,
    lockfile: &package::Lockfile,
    require_installed: bool,
) -> crate::Result<VerifiedProfiles> {
    if let Some(hook) = [&profile.session_hooks.before, &profile.session_hooks.after]
        .into_iter()
        .flatten()
        .find(|hook| {
            hook.source_pack
                .as_ref()
                .is_some_and(|sp| !packs.contains(&sp.key()))
        })
    {
        // This indicates an internal logic error where the Profile was parsed, but the source_pack
        // the session hook references is not present in packs_to check
        return Err(nono::NonoError::PackageInstall(format!(
            "session_hook {} unexpectedly is not part of the packs to verify",
            hook.script.display()
        )));
    }

    let mut verified = VerifiedProfiles::default();
    for pack_ref in packs {
        let parts: Vec<&str> = pack_ref.splitn(2, '/').collect();
        if parts.len() != 2 {
            return Err(nono::NonoError::PackageInstall(format!(
                "invalid pack reference '{}': expected <namespace>/<name>",
                pack_ref
            )));
        }
        let (namespace, name) = (parts[0], parts[1]);

        let install_dir = package::package_install_dir(namespace, name)?;
        if !install_dir.exists() {
            if require_installed {
                return Err(missing_advisory_pack(pack_ref));
            }
            tracing::warn!(
                "Pack '{}' declared by profile but not installed. \
                 Install it with: nono pull {}",
                pack_ref,
                pack_ref
            );
            continue;
        }

        let locked_pkg = lockfile.packages.get(pack_ref).ok_or_else(|| {
            nono::NonoError::PackageVerification {
                package: pack_ref.clone(),
                reason: format!(
                    "pack '{}' has no lockfile entry - reinstall with: nono pull {} --force",
                    pack_ref, pack_ref
                ),
            }
        })?;

        for (artifact_name, locked_artifact) in &locked_pkg.artifacts {
            let artifact_path = install_dir.join(artifact_name);
            if !artifact_path.exists() {
                return Err(nono::NonoError::PackageInstall(format!(
                    "pack '{}' is missing artifact '{}'. Reinstall with: nono pull {} --force",
                    pack_ref, artifact_name, pack_ref
                )));
            }

            let bytes = std::fs::read(&artifact_path).map_err(|e| {
                nono::NonoError::PackageInstall(format!(
                    "failed to read artifact '{}' in pack '{}': {}",
                    artifact_name, pack_ref, e
                ))
            })?;
            let digest = Sha256::digest(&bytes);
            let hash = digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            if hash != locked_artifact.sha256 {
                return Err(nono::NonoError::PackageInstall(format!(
                    "pack '{}' artifact '{}' has been tampered with.\n\
                     Expected: {}\n\
                     Found:    {}\n\
                     Reinstall with: nono pull {} --force",
                    pack_ref, artifact_name, locked_artifact.sha256, hash, pack_ref
                )));
            }
        }

        for script_path in [&profile.session_hooks.before, &profile.session_hooks.after]
            .into_iter()
            .flatten()
            .filter(|hook| {
                hook.source_pack
                    .as_ref()
                    .is_some_and(|sp| sp.key() == *pack_ref)
            })
            .map(|hook| hook.script.as_path())
        {
            let relative_path = script_path
                .strip_prefix(&install_dir)
                .map_err(|_| {
                    nono::NonoError::PackageInstall(format!(
                        "session_hook with path {} is not within the pack",
                        script_path.display()
                    ))
                })?
                .to_str()
                .ok_or_else(|| {
                    nono::NonoError::PackageInstall("Invalid script_path characters".to_string())
                })?;
            if !locked_pkg.artifacts.contains_key(relative_path) {
                return Err(nono::NonoError::PackageInstall(format!(
                    "session_hook with path {} is not a declared artifact in the pack lockfile",
                    script_path.display()
                )));
            }
        }

        let bundle_path = install_dir.join(".nono-trust.bundle");
        if !bundle_path.exists() {
            return Err(nono::NonoError::PackageVerification {
                package: pack_ref.clone(),
                reason: format!(
                    "pack '{}' is missing .nono-trust.bundle - reinstall with: nono pull {} --force",
                    pack_ref, pack_ref
                ),
            });
        }

        let pinned_signer = locked_pkg
            .provenance
            .as_ref()
            .map(|p| p.signer_identity.as_str())
            .ok_or_else(|| nono::NonoError::PackageVerification {
                package: pack_ref.clone(),
                reason: format!(
                    "pack '{}' has no signer identity in the lockfile - reinstall with: nono pull {} --force",
                    pack_ref, pack_ref
                ),
            })?;
        let signed = verify_stored_bundles(&install_dir, &bundle_path, pack_ref, pinned_signer)?;
        verified.record_pack(&install_dir, locked_pkg, signed)?;
    }

    Ok(verified)
}

fn canonical_signer(uri: &str) -> &str {
    uri.rsplit_once('@').map_or(uri, |(prefix, _)| prefix)
}

/// Re-verify each artifact's Sigstore bundle from the stored trust bundle file.
fn verify_stored_bundles(
    install_dir: &Path,
    bundle_path: &Path,
    pack_ref: &str,
    pinned_signer: &str,
) -> crate::Result<HashMap<String, String>> {
    let bundle_content = std::fs::read_to_string(bundle_path).map_err(|e| {
        nono::NonoError::PackageInstall(format!(
            "failed to read trust bundle for pack '{}': {}",
            pack_ref, e
        ))
    })?;

    let entries: Vec<serde_json::Value> = serde_json::from_str(&bundle_content).map_err(|e| {
        nono::NonoError::PackageInstall(format!(
            "failed to parse trust bundle for pack '{}': {}",
            pack_ref, e
        ))
    })?;

    let trusted_root = nono::trust::load_production_trusted_root()?;
    let policy = nono::trust::VerificationPolicy::any_identity();

    let mut signed = HashMap::new();
    for entry in &entries {
        let artifact_name = entry
            .get("artifact")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                nono::NonoError::PackageInstall(format!(
                    "trust bundle entry missing 'artifact' field in pack '{}'",
                    pack_ref
                ))
            })?;
        let installed_path = entry
            .get("installed_path")
            .and_then(|v| v.as_str())
            .unwrap_or(artifact_name);

        let bundle_value = entry.get("bundle").ok_or_else(|| {
            nono::NonoError::PackageInstall(format!(
                "trust bundle entry missing 'bundle' field for '{}' in pack '{}'",
                artifact_name, pack_ref
            ))
        })?;
        let expected_digest = entry
            .get("digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                nono::NonoError::PackageInstall(format!(
                    "trust bundle entry missing 'digest' field for '{}' in pack '{}'",
                    artifact_name, pack_ref
                ))
            })?;

        let artifact_path = install_dir.join(validate_bundle_relative_path(
            installed_path,
            artifact_name,
            pack_ref,
        )?);
        if !artifact_path.exists() {
            // Missing bundle artifacts must fail verification rather than be skipped.
            return Err(nono::NonoError::PackageInstall(format!(
                "trust bundle entry for '{}' in pack '{}' points at a missing path ('{}') - \
                 reinstall with: nono pull {} --force",
                artifact_name, pack_ref, installed_path, pack_ref
            )));
        }

        let artifact_bytes = std::fs::read(&artifact_path).map_err(|e| {
            nono::NonoError::PackageInstall(format!(
                "failed to read '{}' for bundle verification in pack '{}': {}",
                artifact_name, pack_ref, e
            ))
        })?;

        let bundle_json = serde_json::to_string(bundle_value).map_err(|e| {
            nono::NonoError::PackageInstall(format!(
                "failed to serialize bundle for '{}' in pack '{}': {}",
                artifact_name, pack_ref, e
            ))
        })?;

        let bundle = nono::trust::load_bundle_from_str(
            &bundle_json,
            Path::new(&format!("{}.bundle", artifact_name)),
        )?;

        let subjects = nono::trust::extract_all_subjects(
            &bundle,
            Path::new(&format!("{}.bundle", artifact_name)),
        )?;
        if !subjects
            .iter()
            .any(|(name, digest)| name == artifact_name && digest == expected_digest)
        {
            return Err(nono::NonoError::PackageInstall(format!(
                "trust bundle for '{}' in pack '{}' does not contain the expected subject digest",
                artifact_name, pack_ref
            )));
        }
        nono::trust::verify_bundle(
            &artifact_bytes,
            &bundle,
            &trusted_root,
            &policy,
            Path::new(artifact_name),
        )
        .map_err(|e| {
            nono::NonoError::PackageInstall(format!(
                "Sigstore verification failed for '{}' in pack '{}': {}\n\
                 Reinstall with: nono pull {} --force",
                artifact_name, pack_ref, e, pack_ref
            ))
        })?;

        // Check the verified signer identity against the lockfile pin.
        // All artifacts in a pack share the same signer, so we check on each
        // entry and fail fast on any mismatch.
        let identity = nono::trust::extract_signer_identity(&bundle, Path::new(artifact_name))?;
        let verified_uri = match &identity {
            nono::trust::SignerIdentity::Keyless {
                repository,
                workflow,
                git_ref,
                ..
            } => format!("https://github.com/{repository}/{workflow}@{git_ref}"),
            nono::trust::SignerIdentity::Keyed { key_id } => {
                format!("keyed:{key_id}")
            }
        };
        // Strip @<git_ref> for canonical comparison — we pin repo+workflow,
        // not the specific tag that triggered each release.
        if canonical_signer(verified_uri.as_str()) != canonical_signer(pinned_signer) {
            return Err(nono::NonoError::PackageVerification {
                package: pack_ref.to_string(),
                reason: format!(
                    "signer identity mismatch for '{}': bundle was signed by '{}' \
                     but lockfile pins '{}'. Reinstall with: nono pull {} --force",
                    artifact_name, verified_uri, pinned_signer, pack_ref
                ),
            });
        }
        signed.insert(installed_path.to_owned(), expected_digest.to_owned());
    }

    Ok(signed)
}

fn validate_bundle_relative_path<'a>(
    installed_path: &'a str,
    artifact_name: &str,
    pack_ref: &str,
) -> crate::Result<&'a Path> {
    let path = Path::new(installed_path);
    if installed_path.is_empty() || path.is_absolute() {
        return Err(nono::NonoError::PackageInstall(format!(
            "trust bundle entry for '{}' in pack '{}' has unsafe installed_path '{}'",
            artifact_name, pack_ref, installed_path
        )));
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => {}
            _ => {
                return Err(nono::NonoError::PackageInstall(format!(
                    "trust bundle entry for '{}' in pack '{}' has unsafe installed_path '{}'",
                    artifact_name, pack_ref, installed_path
                )));
            }
        }
    }
    Ok(path)
}

fn expand_ignored_denial_path(path: &Path, workdir: &Path) -> PathBuf {
    let path_str = path.to_string_lossy();
    let expanded = profile::expand_vars(&path_str, workdir).unwrap_or_else(|_| path.to_path_buf());
    nono::try_canonicalize(&expanded)
}

/// Expand the values of `environment.set_vars` using the same variable
/// substitution as profile paths (`$HOME`, `~`, `$WORKDIR`, `$TMPDIR`,
/// `$XDG_*`, `$NONO_PACKAGES`). Keys are preserved verbatim. Returns `None`
/// when the profile has no `set_vars`. Expansion errors are fatal so a
/// misconfigured value never silently reaches the child.
fn expand_profile_set_vars(
    loaded_profile: Option<&profile::Profile>,
    workdir: &Path,
) -> crate::Result<Option<Vec<(String, String)>>> {
    let Some(env_config) = loaded_profile.and_then(|profile| profile.environment.as_ref()) else {
        return Ok(None);
    };
    if env_config.set_vars.is_empty() {
        return Ok(None);
    }

    // Sort keys for deterministic ordering (HashMap iteration order is random).
    let mut keys: Vec<&String> = env_config.set_vars.keys().collect();
    keys.sort();

    let mut expanded = Vec::with_capacity(keys.len());
    for key in keys {
        let Some(value) = env_config.set_vars.get(key) else {
            continue;
        };
        let expanded_value = profile::expand_vars(value, workdir)?
            .to_string_lossy()
            .into_owned();
        expanded.push((key.clone(), expanded_value));
    }
    Ok(Some(expanded))
}

fn collect_ignored_denial_paths(
    loaded_profile: Option<&profile::Profile>,
    cli_ignored_denials: &[PathBuf],
    workdir: &Path,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = loaded_profile
        .map(|profile| {
            profile
                .filesystem
                .suppress_save_prompt
                .iter()
                .filter_map(|template| {
                    profile::expand_vars(template, workdir)
                        .ok()
                        .map(|expanded| nono::try_canonicalize(&expanded))
                })
                .collect()
        })
        .unwrap_or_default();

    for path in cli_ignored_denials {
        let canonical = expand_ignored_denial_path(path, workdir);
        if !paths.contains(&canonical) {
            paths.push(canonical);
        }
    }

    paths
}

fn precreate_file_json_credential_store_dirs(
    loaded_profile: Option<&profile::Profile>,
    workdir: &Path,
) {
    let Some(loaded_profile) = loaded_profile else {
        return;
    };

    for (provider_name, provider) in &loaded_profile.credential_providers {
        let Some(profile::CredentialProviderStore::FileJson { path, .. }) =
            &provider.credential_store
        else {
            continue;
        };
        let expanded = match expanded_credential_store_path(path, workdir) {
            Ok(path) => path,
            Err(error) => {
                tracing::warn!(
                    "Failed to expand file_json credential store path for provider {}: {}",
                    provider_name,
                    error
                );
                continue;
            }
        };
        if !file_json_store_path_is_precreatable(loaded_profile, &expanded, workdir) {
            tracing::warn!(
                "Skipping file_json credential store directory pre-create for provider {} at {}: path is not under workdir or an explicit writable filesystem grant",
                provider_name,
                expanded.display()
            );
            continue;
        }
        let Some(parent) = expanded.parent() else {
            continue;
        };
        if let Err(error) = create_dir_all_owner_only(parent) {
            tracing::warn!(
                "Failed to pre-create file_json credential store directory {} for provider {}: {}",
                parent.display(),
                provider_name,
                error
            );
        }
    }
}

fn expanded_credential_store_path(path: &str, workdir: &Path) -> crate::Result<PathBuf> {
    let expanded = profile::expand_vars(path, workdir)?;
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        workdir.join(expanded)
    };
    Ok(lexically_normalize(&absolute))
}

fn file_json_store_path_is_precreatable(
    loaded_profile: &profile::Profile,
    store_path: &Path,
    workdir: &Path,
) -> bool {
    let normalized_workdir = lexically_normalize(workdir);
    if store_path.starts_with(&normalized_workdir) {
        return true;
    }

    writable_profile_dirs(loaded_profile, workdir)
        .into_iter()
        .any(|grant| store_path.starts_with(grant))
        || writable_profile_files(loaded_profile, workdir)
            .into_iter()
            .any(|grant| store_path == grant)
}

fn writable_profile_dirs(loaded_profile: &profile::Profile, workdir: &Path) -> Vec<PathBuf> {
    loaded_profile
        .filesystem
        .allow
        .iter()
        .chain(loaded_profile.filesystem.write.iter())
        .filter_map(|path| expanded_credential_store_path(path, workdir).ok())
        .collect()
}

fn writable_profile_files(loaded_profile: &profile::Profile, workdir: &Path) -> Vec<PathBuf> {
    loaded_profile
        .filesystem
        .allow_file
        .iter()
        .chain(loaded_profile.filesystem.write_file.iter())
        .filter_map(|path| expanded_credential_store_path(path, workdir).ok())
        .collect()
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

fn create_dir_all_owner_only(path: &Path) -> std::io::Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if current.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to create credential store directory through symlink '{}'",
                        current.display()
                    ),
                ));
            }
            Ok(metadata) if metadata.is_dir() => continue,
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "credential store path component '{}' is not a directory",
                        current.display()
                    ),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_owner_only_dir(&current)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn create_owner_only_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn prepare_profile_with_options(
    args: &SandboxArgs,
    workdir: &Path,
    options: PrepareProfileOptions,
) -> crate::Result<PreparedProfile> {
    // Ensure nono-managed profile dirs exist before the sandbox is built.
    // Landlock can't mkdir a path that's only granted by name — the
    // parent needs write permission. Pre-creating here means the leaf
    // grants in pack profiles are sufficient.
    if let Ok(config_dir) = profile::resolve_user_config_dir() {
        let profiles_dir = config_dir.join("nono").join("profiles");
        if !profiles_dir.exists() {
            let _ = std::fs::create_dir_all(&profiles_dir);
        }
        let drafts_dir = config_dir.join("nono").join("profile-drafts");
        if !drafts_dir.exists() {
            let _ = std::fs::create_dir_all(&drafts_dir);
        }
    }

    let mut verified_registry_rules = false;
    let (mut loaded_profile, resolved_command_binaries) = if let Some(profile) =
        &args.managed_profile
    {
        let binaries = validate_command_policy_runtime_support(&profile.profile)?;
        (Some(profile.profile.clone()), binaries)
    } else if let Some(ref profile_name) = args.profile {
        // Missing fully-qualified package profiles may offer to install the
        // exact registry package from every normal loading call site.
        let (profile, sources) = profile::load_profile_with_sources(profile_name, &args.extends)?;
        crate::package_status::enforce_for_active_profile(
            Some(profile_name),
            &args.extends,
            options.hook_output_silent,
        )?;
        // If the profile was addressed by pack ref (e.g. --profile nolabs-ai/hermes),
        // ensure that pack is verified even if the profile JSON doesn't list it in `packs`.
        // Pack refs are injected into profile.packs at load time for every
        // fully-qualified package resolution, so no post-hoc lookup is needed.
        let mut packs_to_verify = profile.packs.clone();
        let resolved_command_binaries = validate_command_policy_runtime_support(&profile)?;

        // For direct registry refs the pack key may not yet be in packs if
        // package loading found the pack installed but the profile JSON
        // predates the injection convention. Guard with a fallback.
        if profile::is_registry_ref(profile_name) {
            let key = profile_name
                .split_once('@')
                .map_or(profile_name.as_str(), |(p, _)| p)
                .to_string();
            if !packs_to_verify.contains(&key) {
                packs_to_verify.push(key);
            }
        }

        // `--dry-run` resolves the profile and prints the capabilities it
        // *would* apply, then exits without ever building the sandbox or
        // executing the target command (see command_runtime::run_command).
        // Pack verification (lockfile digest + signed trust bundle) gates the
        // execution of pack-shipped code; a preview executes nothing, so it is
        // not a verification boundary. Skipping it here keeps `--dry-run`
        // usable to inspect a pack's profile before a managed `nono pull`
        // completes (or while recovering missing metadata). A real run still
        // hits verify_profile_packs below and is rejected if unverified.
        if args.dry_run {
            if !packs_to_verify.is_empty() && !options.hook_output_silent {
                eprintln!(
                    "  Skipping pack verification on --dry-run ({} pack(s)); a real run verifies them",
                    packs_to_verify.len()
                );
            }
        } else {
            let verified = verify_profile_packs(&packs_to_verify, &profile)?;
            if cfg!(target_os = "macos")
                && profile::is_registry_ref(profile_name)
                && profile.has_unsafe_seatbelt_rules()
            {
                verified.require_signed_sources(profile_name, &sources)?;
                verified_registry_rules = true;
                if !options.hook_output_silent {
                    crate::output::print_warning(&format!(
                        "Signed profile '{profile_name}' uses raw macOS Seatbelt rules that can override sandbox restrictions. Review with `nono profile show {profile_name} --json`."
                    ));
                }
            }
            if !packs_to_verify.is_empty() && !options.hook_output_silent {
                eprintln!("  Verified {} pack(s)", packs_to_verify.len());
            }
        }

        if options.install_hooks {
            install_profile_hooks(Some(profile_name), &profile, options.hook_output_silent);
        }
        (Some(profile), resolved_command_binaries)
    } else {
        (None, None)
    };

    // Gate raw rules before cloning the command policies into PreparedProfile.
    // Dry runs and managed profiles never acquire registry trust by name.
    if !verified_registry_rules
        && let (Some(name), Some(profile)) = (args.profile.as_deref(), loaded_profile.as_mut())
    {
        crate::command_runtime::strip_untrusted_unsafe_seatbelt_rules(
            name,
            profile,
            options.hook_output_silent,
        );
    }

    precreate_file_json_credential_store_dirs(loaded_profile.as_ref(), workdir);

    if let Some(profile) = loaded_profile.as_ref() {
        for (label, ranges) in [
            (
                "open_port_range",
                profile.network.open_port_range.as_slice(),
            ),
            (
                "listen_port_range",
                profile.network.listen_port_range.as_slice(),
            ),
        ] {
            for &[start, end] in ranges {
                if start > end {
                    return Err(nono::NonoError::ProfileParse(format!(
                        "{label} entry [{start}, {end}] is invalid: start must be <= end",
                    )));
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let open_merged = nono::capability::merge_port_ranges(
                &profile
                    .network
                    .open_port_range
                    .iter()
                    .map(|&[s, e]| (s, e))
                    .collect::<Vec<_>>(),
            );
            let listen_merged = nono::capability::merge_port_ranges(
                &profile
                    .network
                    .listen_port_range
                    .iter()
                    .map(|&[s, e]| (s, e))
                    .collect::<Vec<_>>(),
            );
            let total_range_ports: u32 = open_merged
                .iter()
                .chain(listen_merged.iter())
                .map(|&(s, e)| (e as u32).saturating_sub(s as u32).saturating_add(1))
                .fold(0u32, |acc, n| acc.saturating_add(n));
            if total_range_ports > nono::capability::MACOS_PORT_RANGE_LIMIT {
                return Err(nono::NonoError::ProfileParse(format!(
                    "port ranges expand to {} unique ports, which exceeds the macOS limit of {} \
                     (sandbox_init crashes above ~17,770 rules); use smaller or fewer ranges",
                    total_range_ports,
                    nono::capability::MACOS_PORT_RANGE_LIMIT
                )));
            }
        }
    }

    Ok(PreparedProfile {
        capability_elevation: loaded_profile
            .as_ref()
            .and_then(|profile| profile.security.capability_elevation)
            .unwrap_or(false),
        approval_backends: loaded_profile
            .as_ref()
            .map(|profile| profile.security.approval_backends.clone())
            .unwrap_or_default(),
        approval_defaults: loaded_profile
            .as_ref()
            .and_then(|profile| profile.security.approval_defaults.clone()),
        #[cfg(target_os = "linux")]
        wsl2_proxy_policy: loaded_profile
            .as_ref()
            .and_then(|profile| profile.security.wsl2_proxy_policy)
            .unwrap_or_default(),
        #[cfg(target_os = "linux")]
        af_unix_mediation: loaded_profile
            .as_ref()
            .and_then(|profile| profile.linux.af_unix_mediation)
            .unwrap_or_default(),
        #[cfg(target_os = "linux")]
        sandbox_policy: loaded_profile
            .as_ref()
            .and_then(|profile| profile.linux.sandbox_policy)
            .unwrap_or_default(),
        #[cfg(target_os = "linux")]
        explicit_sandbox_policy: loaded_profile
            .as_ref()
            .and_then(|profile| profile.linux.sandbox_policy),
        #[cfg(target_os = "linux")]
        isolate: loaded_profile
            .as_ref()
            .map(|profile| profile.linux.isolate.clone())
            .unwrap_or_default(),
        workdir_access: loaded_profile
            .as_ref()
            .map(|profile| profile.workdir.access.clone()),
        rollback_exclude_patterns: loaded_profile
            .as_ref()
            .map(|profile| profile.rollback.exclude_patterns.clone())
            .unwrap_or_default(),
        rollback_exclude_globs: loaded_profile
            .as_ref()
            .map(|profile| profile.rollback.exclude_globs.clone())
            .unwrap_or_default(),
        session_recording: loaded_profile
            .as_ref()
            .and_then(|profile| profile.session_recording.clone()),
        network_profile: loaded_profile.as_ref().and_then(|profile| {
            profile
                .network
                .resolved_network_profile()
                .map(|value| value.to_string())
        }),
        allow_domain: loaded_profile
            .as_ref()
            .map(|profile| profile.network.allow_domain.clone())
            .unwrap_or_default(),
        deny_domain: loaded_profile
            .as_ref()
            .map(|profile| profile.network.deny_domain.clone())
            .unwrap_or_default(),
        credentials: loaded_profile
            .as_ref()
            .and_then(|profile| profile.network.credentials.clone())
            .unwrap_or_default(),
        custom_credentials: loaded_profile
            .as_ref()
            .map(|profile| profile.network.custom_credentials.clone())
            .unwrap_or_default(),
        credential_providers: loaded_profile
            .as_ref()
            .map(|profile| profile.credential_providers.clone())
            .unwrap_or_default(),
        credential_routes: loaded_profile
            .as_ref()
            .map(|profile| profile.credential_routes.clone())
            .unwrap_or_default(),
        tls_intercept: loaded_profile
            .as_ref()
            .and_then(|profile| profile.network.tls_intercept.clone()),
        no_proxy: loaded_profile
            .as_ref()
            .map(|profile| profile.network.no_proxy.clone())
            .unwrap_or_default(),
        upstream_proxy: loaded_profile
            .as_ref()
            .and_then(|profile| profile.network.upstream_proxy.clone()),
        upstream_bypass: loaded_profile
            .as_ref()
            .map(|profile| profile.network.upstream_bypass.clone())
            .unwrap_or_default(),
        network_approval_backends: loaded_profile
            .as_ref()
            .map(|profile| profile.network.approval_backends.clone())
            .unwrap_or_default(),
        network_approval_defaults: loaded_profile
            .as_ref()
            .and_then(|profile| profile.network.approval_defaults.clone()),
        listen_ports: {
            let mut ports = loaded_profile
                .as_ref()
                .map(|profile| profile.network.listen_port.clone())
                .unwrap_or_default();
            if let Some(profile) = loaded_profile.as_ref() {
                let raw: Vec<(u16, u16)> = profile
                    .network
                    .listen_port_range
                    .iter()
                    .map(|&[s, e]| (s, e))
                    .collect();
                for (start, end) in nono::capability::merge_port_ranges(&raw) {
                    if start == 0 {
                        return Err(nono::NonoError::ConfigParse(
                            "listen_port_range entry starting at 0 is invalid; port 0 has no defined meaning in a range"
                                .to_string(),
                        ));
                    }
                    ports.extend(start..=end);
                }
            }
            ports
        },
        open_url_origins: loaded_profile
            .as_ref()
            .and_then(|profile| profile.open_urls.as_ref())
            .map(|open_urls| open_urls.allow_origins.clone())
            .unwrap_or_default(),
        open_url_allow_localhost: loaded_profile
            .as_ref()
            .and_then(|profile| profile.open_urls.as_ref())
            .map(|open_urls| open_urls.allow_localhost)
            .unwrap_or(false),
        allow_launch_services: loaded_profile
            .as_ref()
            .and_then(|profile| profile.allow_launch_services)
            .unwrap_or(false),
        allow_gpu: loaded_profile
            .as_ref()
            .and_then(|profile| profile.allow_gpu)
            .unwrap_or(false),
        allow_parent_of_protected: loaded_profile
            .as_ref()
            .and_then(|profile| profile.allow_parent_of_protected)
            .unwrap_or(false),
        ignored_denial_paths: collect_ignored_denial_paths(
            loaded_profile.as_ref(),
            &args.suppress_save_prompt,
            workdir,
        ),
        suppressed_system_service_operations: loaded_profile
            .as_ref()
            .map(|profile| profile.diagnostics.suppress_system_services.clone())
            .unwrap_or_default(),
        redaction_extra_env_vars: loaded_profile
            .as_ref()
            .map(|profile| profile.diagnostics.redaction.extra_env_vars.clone())
            .unwrap_or_default(),
        network_denial_audit: loaded_profile
            .as_ref()
            .map(|profile| profile.diagnostics.network_denial_audit)
            .unwrap_or_default(),
        redaction_derived_env_vars: loaded_profile
            .as_ref()
            .map(collect_derived_redaction_env_vars)
            .unwrap_or_default(),
        // Patterns are validated at profile load; already well-formed here.
        allowed_env_vars: loaded_profile.as_ref().and_then(|profile| {
            profile
                .environment
                .as_ref()
                .and_then(|env_config| env_config.allow_vars.clone())
        }),
        denied_env_vars: loaded_profile.as_ref().and_then(|profile| {
            profile.environment.as_ref().and_then(|env_config| {
                if env_config.deny_vars.is_empty() {
                    None
                } else {
                    Some(env_config.deny_vars.clone())
                }
            })
        }),
        case_insensitive_env_vars: loaded_profile
            .as_ref()
            .and_then(|profile| profile.environment.as_ref())
            .is_some_and(|env_config| env_config.case_insensitive_vars),
        command_policies: loaded_profile
            .as_ref()
            .and_then(|profile| profile.command_policies.clone()),
        set_vars: expand_profile_set_vars(loaded_profile.as_ref(), workdir)?,
        resolved_command_binaries,
        loaded_profile,
    })
}

/// Validates that the active platform can support the profile's
/// `command_policies`, returning the binaries resolved along the way (if
/// any) so callers that go on to build a command-mediation plan can reuse this
/// resolution instead of re-reading and re-hashing every controlled binary.
fn validate_command_policy_runtime_support(
    profile: &profile::Profile,
) -> crate::Result<Option<crate::command_policy::ResolvedCommandBinaries>> {
    let Some(command_policies) = profile.command_policies.as_ref() else {
        return Ok(None);
    };
    if !command_policies.is_active() {
        return Ok(None);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(nono::NonoError::UnsupportedPlatform(
            "command policies are only supported on Linux and macOS".to_string(),
        ))
    }

    #[cfg(target_os = "linux")]
    {
        validate_linux_command_policy_runtime_support(profile)
    }

    #[cfg(target_os = "macos")]
    {
        validate_macos_command_policy_runtime_support(profile)
    }
}

#[cfg(target_os = "linux")]
fn validate_linux_command_policy_runtime_support(
    profile: &profile::Profile,
) -> crate::Result<Option<crate::command_policy::ResolvedCommandBinaries>> {
    let resolved = if let Some(command_policies) = profile.command_policies.as_ref() {
        Some(crate::command_policy::resolve_policy_command_binaries(
            command_policies,
            std::env::var_os("PATH"),
        )?)
    } else {
        None
    };

    if !command_policies_use_tcp_port_rules(profile) {
        return Ok(resolved);
    }

    let abi = nono::detect_abi().map_err(|err| {
        nono::NonoError::UnsupportedPlatform(format!(
            "command sandbox policy uses direct TCP port rules but Landlock enforcement is unavailable: {err}"
        ))
    })?;
    if !abi.has_network() {
        return Err(nono::NonoError::UnsupportedPlatform(format!(
            "command sandbox policy uses direct TCP port rules but {} lacks Landlock TCP support (requires ABI V4+)",
            abi
        )));
    }
    Ok(resolved)
}

#[cfg(target_os = "macos")]
fn validate_macos_command_policy_runtime_support(
    profile: &profile::Profile,
) -> crate::Result<Option<crate::command_policy::ResolvedCommandBinaries>> {
    let resolved = if let Some(command_policies) = profile.command_policies.as_ref() {
        Some(crate::command_policy::resolve_policy_command_binaries(
            command_policies,
            std::env::var_os("PATH"),
        )?)
    } else {
        None
    };
    Ok(resolved)
}

#[cfg(target_os = "linux")]
fn command_policies_use_tcp_port_rules(profile: &profile::Profile) -> bool {
    let Some(command_policies) = profile.command_policies.as_ref() else {
        return false;
    };

    for command in command_policies.commands.values() {
        if command
            .sandbox
            .as_ref()
            .is_some_and(command_sandbox_uses_tcp_port_rules)
        {
            return true;
        }

        for from_policy in command.from.values() {
            if let crate::command_policy::CommandFromConfig::Policy(sandbox) = from_policy
                && command_sandbox_uses_tcp_port_rules(sandbox)
            {
                return true;
            }
        }
    }

    false
}

#[cfg(target_os = "linux")]
fn command_sandbox_uses_tcp_port_rules(
    sandbox: &crate::command_policy::CommandSandboxConfig,
) -> bool {
    sandbox.network.as_ref().is_some_and(|network| {
        !network.tcp_connect_ports.is_empty() || !network.tcp_bind_ports.is_empty()
    })
}

pub(crate) fn prepare_profile(
    args: &SandboxArgs,
    silent: bool,
    workdir: &Path,
) -> crate::Result<PreparedProfile> {
    prepare_profile_with_options(
        args,
        workdir,
        PrepareProfileOptions {
            install_hooks: true,
            hook_output_silent: silent,
        },
    )
}

pub(crate) fn prepare_profile_for_preflight(
    args: &SandboxArgs,
    workdir: &Path,
) -> crate::Result<PreparedProfile> {
    prepare_profile_with_options(
        args,
        workdir,
        PrepareProfileOptions {
            install_hooks: false,
            hook_output_silent: true,
        },
    )
}

/// Environment variable names the profile itself marks as secret.
///
/// Declaring a variable as a credential is what makes its name secret, so an
/// author should not have to repeat that name under
/// `diagnostics.redaction.extra_env_vars` for it to be kept out of
/// diagnostics and audit output. A name omitted there is a silent leak, and
/// the profile already holds the information needed to avoid it. These names
/// are folded into the redaction policy alongside the authored list.
///
/// `environment.deny_vars` is one such declaration: stripping a variable
/// before it reaches the child says its value is a credential. Diagnostics
/// and audit output are written by the supervisor, which still sees the host
/// environment, so a denied variable is exactly the kind that can be stripped
/// from the child and still printed in a ledger.
///
/// Only exact `deny_vars` entries are taken. A glob entry such as `DD_*` is a
/// blast radius for stripping — a family denied for uniformity — not a claim
/// that every member of it holds a secret, and widening redaction to a whole
/// family would hide the non-secret context that makes a ledger readable.
///
/// Four further sources carry a credential to a destination variable:
///
/// - `env_credentials`, whose values are destination names;
/// - `command_policies.credentials`, whose `env_var` the mediated child sees;
/// - `network.custom_credentials`, whose `env_var` (or, for a bare keystore
///   account name, that name uppercased, matching the proxy's own derivation)
///   carries the phantom token;
/// - `credential_routes`, whose `env_var` carries the provider's token to the
///   sandbox-visible environment.
///
/// Deliberately excluded, because their values are not secrets and are useful
/// in a ledger: `local-socket` credentials, whose `env_var` holds a socket
/// path; `base_url_env_var`, which holds a loopback URL; and
/// `network.tls_intercept.ca_env_vars`, which hold a CA certificate path.
///
/// Returned as exact names, never globs — a derived entry must not silently
/// widen to a family of variables the author never mentioned.
fn collect_derived_redaction_env_vars(profile: &profile::Profile) -> Vec<String> {
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // `deny_vars` entries the author wrote out in full. Globs are skipped; see
    // the note above on why a denied family is not a family of secrets.
    if let Some(env_config) = profile.environment.as_ref() {
        names.extend(
            env_config
                .deny_vars
                .iter()
                .filter(|name| !name.contains('*'))
                .cloned(),
        );
    }

    // `env_credentials` maps a keystore account name to a destination variable.
    names.extend(profile.env_credentials.mappings.values().cloned());

    if let Some(command_policies) = profile.command_policies.as_ref() {
        for credential in command_policies.credentials.values() {
            if credential.credential_type
                == crate::command_policy::CommandCredentialType::LocalSocket
            {
                continue;
            }
            if let Some(env_var) = credential.env_var.as_ref() {
                names.insert(env_var.clone());
            }
        }
    }

    // A credential route binds a provider to the sandbox-visible variable that
    // carries its token. `base_url_env_var` is excluded above; it holds a
    // loopback URL, not a secret.
    for route in &profile.credential_routes {
        if let Some(env_var) = route.env_var.as_ref() {
            names.insert(env_var.clone());
        }
    }

    for (name, credential) in &profile.network.custom_credentials {
        if let Some(env_var) = credential.env_var.as_ref() {
            names.insert(env_var.clone());
            continue;
        }
        // The proxy derives the SDK env var from a bare keystore account name
        // by uppercasing it; a URI reference requires an explicit `env_var`,
        // which the branch above already took.
        let bare = credential
            .credential_key
            .as_ref()
            .filter(|key| !key.contains("://"));
        if let Some(key) = bare {
            names.insert(key.to_uppercase());
        } else if credential.credential_key.is_none() && credential.auth.is_none() {
            // Nothing names a destination for this route; `name` is the route
            // label, not an environment variable, so there is nothing to add.
            let _ = name;
        }
    }

    names.retain(|name| !name.is_empty());
    names.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    use crate::command_policy::{CommandPoliciesConfig, CommandPolicyConfig, CommandSandboxConfig};
    use profile::{SessionHook, SessionHooks};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::fs;
    use tempfile::tempdir;

    // -------------------------------------------------------------------------
    // Test helpers
    // -------------------------------------------------------------------------

    /// Run `f` inside a temporary directory that is set as `XDG_CONFIG_HOME`.
    ///
    /// Acquires `ENV_LOCK`, creates a canonicalized temp dir, sets the env var,
    /// and calls `f(config_dir)`.  The lock and env guard are dropped *after*
    /// `f` returns so the caller can return owned values and assert outside
    /// the locked region.
    fn with_config_env<F, R>(f: F) -> R
    where
        F: FnOnce(&std::path::Path) -> R,
    {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let tmp = tempdir().expect("tmpdir");
        let config_dir = tmp.path().canonicalize().expect("canonicalize");
        let _env = crate::test_env::EnvVarGuard::set_all(&[(
            "XDG_CONFIG_HOME",
            config_dir.to_str().expect("utf8"),
        )]);
        f(&config_dir)
    }

    #[test]
    fn expand_profile_set_vars_expands_home() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[("HOME", "/home/tester")]);

        let mut profile = profile::Profile::default();
        let mut set_vars = std::collections::HashMap::new();
        set_vars.insert("RUST_LOG".to_string(), "debug".to_string());
        set_vars.insert("CFG".to_string(), "$HOME/.config".to_string());
        profile.environment = Some(profile::EnvironmentConfig {
            allow_vars: None,
            deny_vars: vec![],
            case_insensitive_vars: false,
            set_vars,
        });

        let workdir = Path::new("/tmp/work");
        let expanded = expand_profile_set_vars(Some(&profile), workdir)
            .expect("expansion should succeed")
            .expect("set_vars should be present");

        // Keys are sorted for determinism: CFG before RUST_LOG.
        assert_eq!(
            expanded,
            vec![
                ("CFG".to_string(), "/home/tester/.config".to_string()),
                ("RUST_LOG".to_string(), "debug".to_string()),
            ]
        );
    }

    #[test]
    fn expand_profile_set_vars_none_when_absent() {
        let profile = profile::Profile::default();
        let result = expand_profile_set_vars(Some(&profile), Path::new("/tmp/work"))
            .expect("expansion should succeed");
        assert!(result.is_none());
    }

    #[test]
    fn precreate_file_json_credential_store_creates_parent_dir_only() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let tmp = tempdir().expect("tmpdir");
        let tmp_root = tmp.path().canonicalize().expect("canonical tmpdir");
        let home = tmp_root.join("home");
        let workdir = tmp_root.join("work");
        fs::create_dir(&home).expect("create home");
        fs::create_dir(&workdir).expect("create workdir");
        let _env =
            crate::test_env::EnvVarGuard::set_all(&[("HOME", home.to_str().expect("utf8 home"))]);

        let mut profile = profile::Profile::default();
        profile.credential_providers.insert(
            "codex_openai".to_string(),
            profile::CredentialProviderDef {
                provider_type: profile::CredentialProviderType::OauthCapture,
                token_endpoints: Vec::new(),
                api_hosts: Vec::new(),
                inject_header: None,
                credential_format: None,
                store: None,
                credential_store: Some(profile::CredentialProviderStore::FileJson {
                    path: "$HOME/.codex-nono-oauth/auth.json".to_string(),
                    phantom_fields: vec!["tokens.access_token".to_string()],
                }),
                helpers: None,
                narrow_network: true,
            },
        );
        profile
            .filesystem
            .allow
            .push("$HOME/.codex-nono-oauth".to_string());

        let store_path = home.join(".codex-nono-oauth").join("auth.json");
        assert!(!store_path.parent().expect("parent").exists());

        precreate_file_json_credential_store_dirs(Some(&profile), &workdir);

        assert!(store_path.parent().expect("parent").is_dir());
        assert!(!store_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store_path.parent().expect("parent"))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn file_json_credential_store_precreate_requires_safe_location() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let tmp = tempdir().expect("tmpdir");
        let tmp_root = tmp.path().canonicalize().expect("canonical tmpdir");
        let home = tmp_root.join("home");
        let workdir = tmp_root.join("work");
        fs::create_dir(&home).expect("create home");
        fs::create_dir(&workdir).expect("create workdir");
        let _env =
            crate::test_env::EnvVarGuard::set_all(&[("HOME", home.to_str().expect("utf8 home"))]);

        let mut profile = profile::Profile::default();
        profile.credential_providers.insert(
            "codex_openai".to_string(),
            profile::CredentialProviderDef {
                provider_type: profile::CredentialProviderType::OauthCapture,
                token_endpoints: Vec::new(),
                api_hosts: Vec::new(),
                inject_header: None,
                credential_format: None,
                store: None,
                credential_store: Some(profile::CredentialProviderStore::FileJson {
                    path: "$HOME/.codex-nono-oauth/auth.json".to_string(),
                    phantom_fields: vec!["tokens.access_token".to_string()],
                }),
                helpers: None,
                narrow_network: true,
            },
        );

        let store_path = home.join(".codex-nono-oauth").join("auth.json");
        precreate_file_json_credential_store_dirs(Some(&profile), &workdir);

        assert!(!store_path.parent().expect("parent").exists());
    }

    /// Build a minimal pack on disk under `<config_dir>/nono/packages/<ns>/<name>/`
    /// and return the install directory.
    ///
    /// `scripts` is a list of `(relative_path, content)` pairs.  Each file is
    /// written under the install directory and its SHA-256 is recorded in the
    /// returned `BTreeMap<String, package::LockedArtifact>` so the caller can
    /// incorporate it into a lockfile entry.
    fn build_pack_with_scripts(
        config_dir: &std::path::Path,
        ns: &str,
        pack_name: &str,
        scripts: &[(&str, &str)],
    ) -> (PathBuf, BTreeMap<String, package::LockedArtifact>) {
        let install_dir = config_dir
            .join("nono")
            .join("packages")
            .join(ns)
            .join(pack_name);

        fs::create_dir_all(&install_dir).expect("create install dir");

        let mut artifacts: BTreeMap<String, package::LockedArtifact> = BTreeMap::new();

        for (rel_path, content) in scripts {
            let full_path = install_dir.join(rel_path);
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent).expect("create script dir");
            }
            fs::write(&full_path, content.as_bytes()).expect("write script");

            let digest = Sha256::digest(content.as_bytes());
            let sha256 = digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();

            artifacts.insert(
                rel_path.to_string(),
                package::LockedArtifact {
                    sha256,
                    artifact_type: package::ArtifactType::Profile,
                },
            );
        }

        (install_dir, artifacts)
    }

    /// Write a lockfile at `<config_dir>/nono/packages/lockfile.json` containing
    /// the given entries.  Merges with any existing lockfile so multiple packs
    /// can be added across calls.
    fn write_test_lockfile(
        config_dir: &std::path::Path,
        entries: &[(&str, BTreeMap<String, package::LockedArtifact>)],
    ) {
        let lockfile_path = config_dir
            .join("nono")
            .join("packages")
            .join("lockfile.json");
        fs::create_dir_all(lockfile_path.parent().expect("parent")).expect("create packages dir");

        let mut lockfile = if lockfile_path.exists() {
            let content = fs::read_to_string(&lockfile_path).expect("read lockfile");
            serde_json::from_str::<package::Lockfile>(&content).expect("parse lockfile")
        } else {
            package::Lockfile {
                lockfile_version: package::LOCKFILE_VERSION,
                registry: String::new(),
                packages: BTreeMap::new(),
            }
        };

        for (pack_ref, artifacts) in entries {
            let pkg = package::LockedPackage {
                artifacts: artifacts.clone(),
                ..package::LockedPackage::default()
            };
            lockfile.packages.insert(pack_ref.to_string(), pkg);
        }

        let json = serde_json::to_string_pretty(&lockfile).expect("serialize lockfile");
        fs::write(&lockfile_path, format!("{json}\n")).expect("write lockfile");
    }

    fn seatbelt_pack(config_dir: &Path) -> (PathBuf, package::LockedPackage) {
        let (root, artifacts) = build_pack_with_scripts(
            config_dir,
            "acme",
            "widget",
            &[
                (
                    "profiles/widget.json",
                    r#"{"extends":"base","meta":{"name":"widget"}}"#,
                ),
                (
                    "profiles/base.json",
                    r#"{
                    "meta":{"name":"base"},
                    "unsafe_macos_seatbelt_rules":["(allow user-preference-read)"],
                    "command_policies":{"commands":{"true":{"sandbox":{
                        "unsafe_macos_seatbelt_rules":["(allow iokit-open)"]
                    }}}}
                }"#,
                ),
            ],
        );
        fs::write(
            root.join("package.json"),
            r#"{
            "schema_version":1,"name":"widget","artifacts":[
                {"type":"profile","path":"widget.json","install_as":"widget"},
                {"type":"profile","path":"base.json","install_as":"base"}
            ]
        }"#,
        )
        .expect("manifest");
        (
            root,
            package::LockedPackage {
                artifacts,
                ..Default::default()
            },
        )
    }

    #[test]
    fn registry_seatbelt_rules_require_signed_bytes_for_each_resolved_file() {
        with_config_env(|dir| {
            let (root, mut locked) = seatbelt_pack(dir);
            let name = "acme/widget";
            let (mut profile, sources) =
                profile::load_profile_with_sources(name, &[]).expect("load pack");
            assert_eq!(sources.files.len(), 2);
            assert_eq!(
                profile.unsafe_macos_seatbelt_rules,
                ["(allow user-preference-read)"]
            );
            profile.unsafe_macos_seatbelt_rules.clear();
            assert!(
                profile.has_unsafe_seatbelt_rules(),
                "nested rules alone require verification"
            );

            // Simulate the installed paths and digests returned by the bundle verifier.
            let signed: HashMap<_, _> = locked
                .artifacts
                .iter()
                .map(|(path, artifact)| (path.clone(), artifact.sha256.clone()))
                .collect();
            let mut verified = VerifiedProfiles::default();
            verified
                .record_pack(&root, &locked, signed.clone())
                .expect("record pack");
            verified
                .require_signed_sources(name, &sources)
                .expect("signed base and public profile");
            for path in signed.keys() {
                let mut partial = signed.clone();
                partial.remove(path);
                let mut incomplete = VerifiedProfiles::default();
                incomplete
                    .record_pack(&root, &locked, partial)
                    .expect("record partial pack");
                assert!(incomplete.require_signed_sources(name, &sources).is_err());
            }

            let base = "profiles/base.json";
            locked.artifacts.get_mut(base).expect("base").artifact_type =
                package::ArtifactType::Plugin;
            let mut wrong_type = VerifiedProfiles::default();
            wrong_type
                .record_pack(&root, &locked, signed)
                .expect("record plugin");
            assert!(wrong_type.require_signed_sources(name, &sources).is_err());

            // Restoring signed bytes after parsing cannot authorize the parsed replacement.
            let original = fs::read(root.join(base)).expect("read base");
            fs::write(root.join(base), [original.as_slice(), b" "].concat()).expect("change base");
            let (_, changed) =
                profile::load_profile_with_sources(name, &[]).expect("load changed pack");
            fs::write(root.join(base), &original).expect("restore base");
            assert!(verified.require_signed_sources(name, &changed).is_err());

            // Even an identical local sibling is outside the signed install paths.
            fs::write(root.join("profiles/base.jsonc"), original).expect("shadow base");
            let (_, shadowed) =
                profile::load_profile_with_sources(name, &[]).expect("load sibling");
            assert!(verified.require_signed_sources(name, &shadowed).is_err());
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn registry_seatbelt_rules_are_omitted_on_preview_and_reject_an_empty_bundle_on_launch() {
        with_config_env(|dir| {
            let (root, mut locked) = seatbelt_pack(dir);
            let mut args = SandboxArgs {
                profile: Some("acme/widget".to_string()),
                dry_run: true,
                ..Default::default()
            };
            let preview = prepare_profile(&args, true, dir).expect("unverified preview");
            assert!(
                !preview
                    .loaded_profile
                    .expect("profile")
                    .has_unsafe_seatbelt_rules()
            );
            let policies = preview.command_policies.expect("command policies");
            assert!(crate::command_policy::nested_unsafe_seatbelt_rules(&policies).is_empty());

            locked.provenance = Some(package::PackageProvenance {
                signer_identity: "https://github.com/acme/widget-ci".to_string(),
                repository: "acme/widget".to_string(),
                workflow: "publish".to_string(),
                git_ref: "refs/heads/main".to_string(),
                rekor_log_index: 1,
                signed_at: String::new(),
            });
            let lock = package::Lockfile {
                lockfile_version: package::LOCKFILE_VERSION,
                packages: BTreeMap::from([("acme/widget".to_owned(), locked)]),
                ..Default::default()
            };
            fs::write(
                package::lockfile_path().expect("lockfile path"),
                serde_json::to_vec(&lock).expect("lockfile"),
            )
            .expect("write lock");
            fs::write(root.join(".nono-trust.bundle"), "[]").expect("empty bundle");
            args.dry_run = false;
            let error = prepare_profile(&args, true, dir)
                .err()
                .expect("empty bundle must fail");
            assert!(
                matches!(error, nono::NonoError::PackageVerification { .. }),
                "{error}"
            );
        });
    }

    /// Construct a `SessionHook` with the given script path and optional
    /// `source_pack`.  Used to build `SessionHooks` directly in tests without
    /// going through profile loading.
    fn make_hook(script: PathBuf, source_pack: Option<&str>) -> SessionHook {
        SessionHook {
            script,
            timeout_secs: None,
            source_pack: source_pack
                .map(|s| crate::package::parse_package_ref(s).expect("valid pack ref in test")),
        }
    }

    // -------------------------------------------------------------------------
    // Test 0: source_pack is set but not present in the packs list
    //
    // This guards against a future regression where a call site of
    // resolve_store_pack_session_hooks forgets to push the pack key into
    // profile.packs.  verify_profile_packs must catch this and hard-error
    // rather than silently skipping the containment check.
    // -------------------------------------------------------------------------
    #[test]
    fn test_verify_source_pack_not_in_packs_list_is_an_error() {
        // No env/disk setup needed: the guard fires before the lockfile is read.
        let hooks = SessionHooks {
            before: Some(make_hook(
                PathBuf::from("/some/path/script.sh"),
                Some("acme/widget"), // source_pack set …
            )),
            after: None,
        };
        let p = profile::Profile {
            session_hooks: hooks,
            ..profile::Profile::default()
        };

        // … but "acme/widget" is absent from the packs list.
        let result = verify_profile_packs(&[], &p);

        assert!(
            result.is_err(),
            "source_pack not in packs list must be a hard error"
        );
        let err = result.expect_err("expected an error from verify_profile_packs");
        let msg = err.to_string();
        assert!(
            msg.contains("/some/path/script.sh"),
            "error must reference the offending hook script: {msg}"
        );
    }

    // -------------------------------------------------------------------------
    // Test 1: local profile with an absolute-path hook
    //
    // A local (non-store) profile has source_pack = None on its hooks.
    // packs_to_verify is empty so verify_profile_packs returns an empty set immediately
    // without reading the lockfile.  The hook is never checked — this is
    // intentional: local hooks are validated at execution time by
    // validate_hook_script, not here.
    // -------------------------------------------------------------------------
    #[test]
    fn test_verify_local_profile_hook_not_checked() {
        // No env/disk setup needed: packs_to_verify is empty so
        // verify_profile_packs returns an empty set before reading anything from disk.
        let hooks = SessionHooks {
            before: Some(make_hook(
                PathBuf::from("/usr/local/bin/my-setup.sh"),
                None, // source_pack = None → local hook
            )),
            after: None,
        };
        let p = profile::Profile {
            session_hooks: hooks,
            ..profile::Profile::default()
        };

        assert!(
            verify_profile_packs(&[], &p).is_ok(),
            "local profile hooks must not be checked by verify_profile_packs"
        );
    }

    // -------------------------------------------------------------------------
    // Test 2: store pack whose hook script is a declared, locked artifact
    //
    // $PACK_DIR/scripts/before.sh was expanded at load time and appears in the
    // lockfile artifacts.  The hook-containment check must pass: the only
    // remaining error is the absent trust bundle (a later, independent step).
    // -------------------------------------------------------------------------
    #[test]
    fn test_verify_store_pack_hook_in_artifacts_passes() {
        let result = with_config_env(|config_dir| {
            let (install_dir, artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "widget",
                &[("scripts/before.sh", "#!/bin/sh\necho before\n")],
            );
            write_test_lockfile(config_dir, &[("acme/widget", artifacts)]);

            let hooks = SessionHooks {
                before: Some(make_hook(
                    install_dir.join("scripts/before.sh"),
                    Some("acme/widget"),
                )),
                after: None,
            };
            let p = profile::Profile {
                session_hooks: hooks,
                ..profile::Profile::default()
            };
            verify_profile_packs(&["acme/widget".to_string()], &p)
        });

        // Artifact + hook containment passed; the only remaining blocker is the
        // missing trust bundle (tested separately in test 7).
        assert!(
            matches!(result, Err(ref e) if e.to_string().contains(".nono-trust.bundle")),
            "expected only a missing-trust-bundle error after hook containment passed, got: {result:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Test 3: store pack hook script exists on disk but is NOT in artifacts
    //
    // An attacker (or a mistaken author) places a script inside the pack
    // directory that was never declared in the lockfile.  verify_profile_packs
    // must reject this with an error.
    // -------------------------------------------------------------------------
    #[test]
    fn test_verify_store_pack_hook_not_in_artifacts_fails() {
        let result = with_config_env(|config_dir| {
            // Lockfile only declares "scripts/real.sh"; the profile hook
            // points at "scripts/non-existing.sh" which is not locked.
            let (install_dir, artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "widget",
                &[("scripts/real.sh", "#!/bin/sh\necho real\n")],
            );
            // Also write the unlocked file on disk to confirm presence alone
            // is not sufficient for the check to pass.
            let unlocked = install_dir.join("scripts/non-existing.sh");
            fs::write(&unlocked, "#!/bin/sh\necho unlocked\n").expect("write unlocked");

            write_test_lockfile(config_dir, &[("acme/widget", artifacts)]);

            let hooks = SessionHooks {
                before: Some(make_hook(
                    install_dir.join("scripts/non-existing.sh"),
                    Some("acme/widget"),
                )),
                after: None,
            };
            let p = profile::Profile {
                session_hooks: hooks,
                ..profile::Profile::default()
            };
            verify_profile_packs(&["acme/widget".to_string()], &p)
        });

        assert!(
            result.is_err(),
            "hook script not in lockfile artifacts must be rejected"
        );
    }

    // -------------------------------------------------------------------------
    // Test 4: store-extends-store — each hook from its own pack's artifacts
    //
    // acme/base provides the before hook; acme/top provides the after hook.
    // Both scripts are in their respective packs' lockfile artifacts.
    // The hook-containment check must pass for both packs: the only remaining
    // error is the absent trust bundle (a later, independent step).
    // -------------------------------------------------------------------------
    #[test]
    fn test_verify_store_extends_store_hooks_in_correct_packs_passes() {
        let result = with_config_env(|config_dir| {
            let (base_install_dir, base_artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "base",
                &[("hooks/setup.sh", "#!/bin/sh\necho setup\n")],
            );
            let (top_install_dir, top_artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "top",
                &[("hooks/teardown.sh", "#!/bin/sh\necho teardown\n")],
            );
            write_test_lockfile(
                config_dir,
                &[("acme/base", base_artifacts), ("acme/top", top_artifacts)],
            );

            let hooks = SessionHooks {
                before: Some(make_hook(
                    base_install_dir.join("hooks/setup.sh"),
                    Some("acme/base"),
                )),
                after: Some(make_hook(
                    top_install_dir.join("hooks/teardown.sh"),
                    Some("acme/top"),
                )),
            };
            let p = profile::Profile {
                session_hooks: hooks,
                ..profile::Profile::default()
            };
            verify_profile_packs(&["acme/base".to_string(), "acme/top".to_string()], &p)
        });

        // Artifact + hook containment passed for both packs; the only remaining
        // blocker is the missing trust bundle (tested separately in test 7).
        assert!(
            matches!(result, Err(ref e) if e.to_string().contains(".nono-trust.bundle")),
            "expected only a missing-trust-bundle error after hook containment passed, got: {result:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Test 5: pack confusion — hook source_pack does not match the pack that
    // owns the script on disk
    //
    // The before hook has source_pack = "acme/top" but its script path lives
    // inside acme/base's install directory (i.e. not in acme/top's artifacts).
    // verify_profile_packs must reject this.
    // -------------------------------------------------------------------------
    #[test]
    fn test_verify_store_extends_store_pack_confusion_fails() {
        let result = with_config_env(|config_dir| {
            let (base_install_dir, base_artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "base",
                &[("hooks/setup.sh", "#!/bin/sh\necho setup\n")],
            );
            let (_top_install_dir, top_artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "top",
                &[("hooks/teardown.sh", "#!/bin/sh\necho teardown\n")],
            );
            write_test_lockfile(
                config_dir,
                &[("acme/base", base_artifacts), ("acme/top", top_artifacts)],
            );

            // Confusion: the script lives in acme/base but source_pack claims
            // acme/top.  acme/top's artifacts do not include hooks/setup.sh.
            let hooks = SessionHooks {
                before: Some(make_hook(
                    base_install_dir.join("hooks/setup.sh"),
                    Some("acme/top"), // wrong pack
                )),
                after: None,
            };
            let p = profile::Profile {
                session_hooks: hooks,
                ..profile::Profile::default()
            };
            verify_profile_packs(&["acme/base".to_string(), "acme/top".to_string()], &p)
        });

        assert!(
            result.is_err(),
            "hook script not in the claimed pack's artifacts must be rejected"
        );
    }

    // -------------------------------------------------------------------------
    // Test 6: installed pack with no lockfile entry must be rejected
    //
    // If a pack directory exists on disk but there is no corresponding entry in
    // the lockfile, verify_profile_packs must return an error rather than
    // silently treating the pack as uninstalled.
    // -------------------------------------------------------------------------
    #[test]
    fn verify_profile_packs_requires_lockfile_entry_for_installed_pack() {
        let result = with_config_env(|config_dir| {
            // Create the pack directory without writing any lockfile entry.
            let (_, _empty_artifacts) = build_pack_with_scripts(config_dir, "acme", "widget", &[]);
            verify_profile_packs(&["acme/widget".to_string()], &profile::Profile::default())
        });

        let err = match result {
            Ok(_) => panic!("installed pack without lockfile entry must fail verification"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("no lockfile entry"),
            "unexpected error: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Test 7: pack with a lockfile entry but no trust bundle must be rejected
    //
    // Artifact digest verification passes (the file is on disk and its hash
    // matches the lockfile), but the absence of `.nono-trust.bundle` means the
    // Sigstore provenance chain cannot be re-verified — this must be a hard
    // error.
    // -------------------------------------------------------------------------
    #[test]
    fn verify_profile_packs_requires_trust_bundle_for_locked_pack() {
        let result = with_config_env(|config_dir| {
            let artifact_content = r#"{"meta":{"name":"widget"}}"#;
            let (_, artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "widget",
                &[("package.json", artifact_content)],
            );
            write_test_lockfile(config_dir, &[("acme/widget", artifacts)]);

            verify_profile_packs(&["acme/widget".to_string()], &profile::Profile::default())
        });

        let err = match result {
            Ok(_) => panic!("locked pack without trust bundle must fail verification"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("missing .nono-trust.bundle"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn verify_stored_bundles_rejects_entry_with_unresolvable_installed_path() {
        let result = with_config_env(|config_dir| {
            let artifact_content = r#"#!/bin/sh
echo hi
"#;
            let (install_dir, _artifacts) = build_pack_with_scripts(
                config_dir,
                "acme",
                "widget",
                &[("hooks/before.sh", artifact_content)],
            );

            let bundle_json = serde_json::json!([{
                "artifact": "hooks/before.sh",
                "installed_path": "hooks/does-not-exist.sh",
                "digest": "0000000000000000000000000000000000000000000000000000000000000000",
                "bundle": {}
            }])
            .to_string();
            let bundle_path = install_dir.join(".nono-trust.bundle");
            fs::write(&bundle_path, bundle_json).expect("write trust bundle");

            verify_stored_bundles(
                &install_dir,
                &bundle_path,
                "acme/widget",
                "https://github.com/acme/widget-ci@refs/heads/main",
            )
        });

        let err = match result {
            Ok(_) => panic!(
                "BUG: trust bundle entry with an unresolvable installed_path was silently \
                 accepted, skipping Sigstore verification for hooks/before.sh"
            ),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("points at a missing path"),
            "unexpected error: {err}"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn active_command_policy_profile() -> profile::Profile {
        profile::Profile {
            command_policies: Some(CommandPoliciesConfig {
                entrypoint: Some("git".to_string()),
                commands: BTreeMap::from([(
                    "git".to_string(),
                    CommandPolicyConfig {
                        sandbox: Some(CommandSandboxConfig::default()),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn inactive_command_policy_runtime_support_is_ok() {
        assert!(validate_command_policy_runtime_support(&profile::Profile::default()).is_ok());
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn active_command_policy_runtime_support_rejects_unsupported_platform() {
        let err = validate_command_policy_runtime_support(&active_command_policy_profile())
            .expect_err("active command-mediation runtime must fail on unsupported platforms");

        assert!(
            err.to_string().contains("Linux and macOS"),
            "error should describe supported platforms: {err}"
        );
    }

    #[test]
    fn prepare_profile_for_preflight_matches_runtime_resolution() {
        let workdir = match tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("failed to create tempdir: {err}"),
        };
        let cli_override = workdir.path().join("cli-override");
        if let Err(err) = fs::create_dir_all(&cli_override) {
            panic!("failed to create CLI override path: {err}");
        }
        let cli_ignore = workdir.path().join("cli-ignore");
        if let Err(err) = fs::create_dir_all(&cli_ignore) {
            panic!("failed to create CLI ignore path: {err}");
        }

        let profile_path = workdir.path().join("preflight-profile.json");
        if let Err(err) = fs::write(
            &profile_path,
            r#"{
                "extends": "default",
                "meta": { "name": "preflight-profile" },
                "workdir": { "access": "write" },
                "rollback": { "exclude_patterns": ["target"] },
                "network": {
                    "allow_domain": ["example.com"],
                    "no_proxy": ["redis"],
                    "upstream_bypass": ["localhost"],
                    "listen_port": [8080]
                },
                "filesystem": {
                    "bypass_protection": ["$WORKDIR/.git"],
                    "suppress_save_prompt": ["$WORKDIR/.copilot/settings.json"]
                }
            }"#,
        ) {
            panic!("failed to write profile: {err}");
        }

        let args = SandboxArgs {
            profile: Some(profile_path.to_string_lossy().into_owned()),
            bypass_protection: vec![cli_override],
            suppress_save_prompt: vec![cli_ignore],
            ..SandboxArgs::default()
        };

        let runtime = match prepare_profile(&args, true, workdir.path()) {
            Ok(profile) => profile,
            Err(err) => panic!("runtime prepare_profile failed: {err}"),
        };
        let preflight = match prepare_profile_for_preflight(&args, workdir.path()) {
            Ok(profile) => profile,
            Err(err) => panic!("preflight prepare_profile failed: {err}"),
        };

        assert_eq!(runtime.capability_elevation, preflight.capability_elevation);
        #[cfg(target_os = "linux")]
        assert_eq!(runtime.wsl2_proxy_policy, preflight.wsl2_proxy_policy);
        assert_eq!(runtime.workdir_access, preflight.workdir_access);
        assert_eq!(
            runtime.rollback_exclude_patterns,
            preflight.rollback_exclude_patterns
        );
        assert_eq!(
            runtime.rollback_exclude_globs,
            preflight.rollback_exclude_globs
        );
        assert_eq!(runtime.network_profile, preflight.network_profile);
        assert_eq!(runtime.allow_domain, preflight.allow_domain);
        assert_eq!(runtime.credentials, preflight.credentials);
        assert_eq!(runtime.custom_credentials, preflight.custom_credentials);
        assert_eq!(runtime.no_proxy, preflight.no_proxy);
        assert_eq!(runtime.upstream_proxy, preflight.upstream_proxy);
        assert_eq!(runtime.upstream_bypass, preflight.upstream_bypass);
        assert_eq!(runtime.listen_ports, preflight.listen_ports);
        assert_eq!(runtime.open_url_origins, preflight.open_url_origins);
        assert_eq!(
            runtime.open_url_allow_localhost,
            preflight.open_url_allow_localhost
        );
        assert_eq!(
            runtime.allow_launch_services,
            preflight.allow_launch_services
        );
        assert_eq!(runtime.allow_gpu, preflight.allow_gpu);
        assert_eq!(runtime.ignored_denial_paths, preflight.ignored_denial_paths);
        assert!(
            runtime
                .ignored_denial_paths
                .contains(&nono::try_canonicalize(
                    &workdir.path().join(".copilot/settings.json")
                ))
        );
        assert!(
            runtime
                .ignored_denial_paths
                .contains(&nono::try_canonicalize(&workdir.path().join("cli-ignore")))
        );
        assert_eq!(runtime.allowed_env_vars, preflight.allowed_env_vars);
        assert_eq!(runtime.denied_env_vars, preflight.denied_env_vars);
        assert_eq!(
            runtime.loaded_profile.as_ref().map(|profile| {
                (
                    profile.meta.name.clone(),
                    profile.extends.clone(),
                    profile.groups.include.clone(),
                    profile.workdir.access.clone(),
                    profile.filesystem.allow.clone(),
                )
            }),
            preflight.loaded_profile.as_ref().map(|profile| {
                (
                    profile.meta.name.clone(),
                    profile.extends.clone(),
                    profile.groups.include.clone(),
                    profile.workdir.access.clone(),
                    profile.filesystem.allow.clone(),
                )
            })
        );
    }

    #[test]
    fn environment_deny_only_does_not_activate_allow_filter() {
        // allow_vars absent (None) — no filter should be active
        let mut profile = profile::Profile::default();
        profile.environment = Some(profile::EnvironmentConfig {
            allow_vars: None,
            deny_vars: vec!["GH_TOKEN".to_string()],
            case_insensitive_vars: false,
            set_vars: Default::default(),
        });
        assert_eq!(
            profile
                .environment
                .as_ref()
                .and_then(|e| e.allow_vars.as_ref()),
            None,
            "absent allow_vars should produce no filter"
        );
    }

    #[test]
    fn environment_explicit_empty_allow_vars_blocks_all() {
        // allow_vars explicitly [] — filter active, nothing passes
        let mut profile = profile::Profile::default();
        profile.environment = Some(profile::EnvironmentConfig {
            allow_vars: Some(vec![]),
            deny_vars: vec![],
            case_insensitive_vars: false,
            set_vars: Default::default(),
        });
        assert_eq!(
            profile
                .environment
                .as_ref()
                .and_then(|e| e.allow_vars.as_ref()),
            Some(&vec![]),
            "explicit empty allow_vars should produce Some([]) (block all)"
        );
    }

    #[test]
    fn environment_set_vars_only_does_not_activate_allow_filter() {
        let mut profile = profile::Profile::default();
        let mut set_vars = std::collections::HashMap::new();
        set_vars.insert("MY_VAR".to_string(), "hello".to_string());
        profile.environment = Some(profile::EnvironmentConfig {
            allow_vars: None,
            deny_vars: vec![],
            case_insensitive_vars: false,
            set_vars,
        });
        assert_eq!(
            profile
                .environment
                .as_ref()
                .and_then(|e| e.allow_vars.as_ref()),
            None,
            "set_vars-only environment should not activate the allow filter"
        );
    }
}

#[cfg(test)]
mod derived_redaction_tests {
    use super::*;

    fn profile_from(json: &str) -> profile::Profile {
        serde_json::from_str(json).expect("test profile parses")
    }

    /// A credential's destination variable is redacted because the profile
    /// declares the credential, with no entry under
    /// `diagnostics.redaction.extra_env_vars`. That omission is the footgun
    /// this derivation removes.
    #[test]
    fn declaring_a_credential_redacts_its_destination_variable() {
        let profile = profile_from(
            r#"{
                "env_credentials": { "openai_api_key": "OPENAI_API_KEY" },
                "command_policies": {
                    "credentials": {
                        "gitlab": {
                            "type": "proxy",
                            "env_var": "ACME_GITLAB_TOKEN",
                            "upstream": "https://gitlab.example.com",
                            "credential_key": "gitlab_token",
                            "base_url_env_var": "ACME_GITLAB_BASE_URL"
                        }
                    }
                }
            }"#,
        );

        let derived = collect_derived_redaction_env_vars(&profile);

        assert!(derived.contains(&"OPENAI_API_KEY".to_string()));
        assert!(derived.contains(&"ACME_GITLAB_TOKEN".to_string()));
        // A loopback URL is not a secret and stays readable in the ledger.
        assert!(!derived.contains(&"ACME_GITLAB_BASE_URL".to_string()));
    }

    /// A `local-socket` credential's `env_var` holds a socket path, not a
    /// secret. Redacting it would cost diagnostic value for no gain.
    #[test]
    fn a_local_socket_path_is_not_treated_as_a_credential_value() {
        let profile = profile_from(
            r#"{
                "command_policies": {
                    "credentials": {
                        "ssh-agent": { "type": "local-socket", "env_var": "SSH_AUTH_SOCK" }
                    }
                }
            }"#,
        );

        assert!(collect_derived_redaction_env_vars(&profile).is_empty());
    }

    /// The proxy derives the phantom's env var from a bare keystore account
    /// name by uppercasing it. Derivation has to agree, or the phantom's
    /// destination is left unredacted.
    #[test]
    fn a_bare_keystore_account_name_derives_the_same_name_the_proxy_uses() {
        let profile = profile_from(
            r#"{
                "network": {
                    "custom_credentials": {
                        "telegram": {
                            "upstream": "https://api.telegram.org",
                            "credential_key": "telegram_bot_token"
                        },
                        "explicit": {
                            "upstream": "https://api.example.com",
                            "credential_key": "op://vault/item/field",
                            "env_var": "EXAMPLE_API_KEY"
                        }
                    }
                }
            }"#,
        );

        let derived = collect_derived_redaction_env_vars(&profile);

        assert!(derived.contains(&"TELEGRAM_BOT_TOKEN".to_string()));
        assert!(derived.contains(&"EXAMPLE_API_KEY".to_string()));
    }

    /// Derived entries are exact names. A credential named `ACME_TOKEN` must
    /// not widen redaction to everything that looks like it.
    #[test]
    fn derived_entries_are_exact_names_not_globs() {
        let profile = profile_from(
            r#"{
                "command_policies": {
                    "credentials": {
                        "acme": {
                            "type": "proxy",
                            "env_var": "ACME_TOKEN",
                            "upstream": "https://api.acme.example",
                            "credential_key": "acme_token"
                        }
                    }
                }
            }"#,
        );
        let derived = collect_derived_redaction_env_vars(&profile);
        assert_eq!(derived, vec!["ACME_TOKEN".to_string()]);

        let mut redactions = nono::ScrubPolicy::secure_default();
        for name in &derived {
            redactions.add_env_var(name);
        }
        assert_ne!(
            nono::scrub_env_name_with_policy("ACME_TOKEN", &redactions),
            "ACME_TOKEN"
        );
        assert_eq!(
            nono::scrub_env_name_with_policy("ACME_TOKEN_ID", &redactions),
            "ACME_TOKEN_ID"
        );
    }

    /// A profile that declares no credential must not widen redaction at all.
    #[test]
    fn a_profile_without_credentials_derives_nothing() {
        assert!(collect_derived_redaction_env_vars(&profile_from("{}")).is_empty());
    }

    /// Stripping a variable from the child says its value is a credential.
    /// The supervisor still sees the host environment when it writes a
    /// ledger, so a denied name is redacted without being listed anywhere.
    #[test]
    fn an_exact_deny_var_is_redacted_without_being_listed() {
        let profile = profile_from(
            r#"{
                "environment": { "deny_vars": ["PGPASSWORD", "VAULT_TOKEN"] }
            }"#,
        );

        let derived = collect_derived_redaction_env_vars(&profile);

        assert!(derived.contains(&"PGPASSWORD".to_string()));
        assert!(derived.contains(&"VAULT_TOKEN".to_string()));
    }

    /// A glob in `deny_vars` is a blast radius for stripping, not a claim
    /// that every member of the family holds a secret. Honouring it here
    /// would redact the non-secret context that makes a ledger readable, so
    /// only the exact entries alongside it are taken.
    #[test]
    fn a_deny_var_glob_does_not_widen_redaction() {
        let profile = profile_from(
            r#"{
                "environment": {
                    "deny_vars": ["DD_*", "DATADOG_*", "DD_API_KEY", "DD_APP_KEY"]
                }
            }"#,
        );

        let derived = collect_derived_redaction_env_vars(&profile);

        assert_eq!(
            derived,
            vec!["DD_API_KEY".to_string(), "DD_APP_KEY".to_string()]
        );

        let mut redactions = nono::ScrubPolicy::secure_default();
        for name in &derived {
            redactions.add_env_var(name);
        }
        // Configuration, not a secret, and denied only for family uniformity.
        for readable in ["DD_SITE", "DD_ENV", "DD_SERVICE", "DD_VERSION"] {
            assert_eq!(
                nono::scrub_env_name_with_policy(readable, &redactions),
                readable
            );
        }
    }

    /// A credential route binds a provider's token to a sandbox-visible
    /// variable, so that variable is a credential destination exactly like a
    /// `command_policies.credentials` `env_var`. Its `base_url_env_var` holds
    /// a loopback URL and stays readable.
    #[test]
    fn a_credential_route_redacts_its_destination_variable() {
        let profile = profile_from(
            r#"{
                "credential_providers": {
                    "claude_code": {
                        "type": "oauth_capture",
                        "token_endpoints": [
                            {
                                "host": "https://platform.claude.com",
                                "path": "/v1/oauth/token",
                                "response_fields": [
                                    { "path": "access_token", "kind": "opaque" }
                                ]
                            }
                        ],
                        "api_hosts": ["https://api.anthropic.com"]
                    }
                },
                "credential_routes": [
                    {
                        "name": "anthropic_oauth",
                        "provider": "claude_code",
                        "env_var": "ANTHROPIC_AUTH_TOKEN",
                        "base_url_env_var": "ANTHROPIC_BASE_URL"
                    }
                ]
            }"#,
        );

        let derived = collect_derived_redaction_env_vars(&profile);

        assert_eq!(derived, vec!["ANTHROPIC_AUTH_TOKEN".to_string()]);
        assert!(!derived.contains(&"ANTHROPIC_BASE_URL".to_string()));
    }

    /// The two kinds of declaration overlap in practice: a variable can be
    /// both denied to the child and named as a credential destination. It
    /// must appear once, not twice.
    #[test]
    fn a_name_that_is_both_denied_and_injected_is_derived_once() {
        let profile = profile_from(
            r#"{
                "environment": { "deny_vars": ["GITLAB_TOKEN"] },
                "command_policies": {
                    "credentials": {
                        "gitlab": {
                            "type": "proxy",
                            "env_var": "GITLAB_TOKEN",
                            "upstream": "https://gitlab.example.com",
                            "credential_key": "gitlab_token"
                        }
                    }
                }
            }"#,
        );

        assert_eq!(
            collect_derived_redaction_env_vars(&profile),
            vec!["GITLAB_TOKEN".to_string()]
        );
    }
}
