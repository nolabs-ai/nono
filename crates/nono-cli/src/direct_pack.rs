mod activation;
mod source;

use crate::cli::{DirectPullArgs, PackArgs, PackCommands};
use crate::package::{ArtifactType, PackageManifest};
use crate::package_cmd::{
    install_manifest_artifact, installed_artifact_relative_path, validate_manifest,
};
use crate::profile::Profile;
use nono::trust::{self, SignerIdentity};
use nono::{NonoError, Result};
use serde::{Deserialize, Serialize};
use source::Source;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

const PREFIX: &str = "@pack/";
const MANIFEST: &str = "package.json";
const BUNDLE: &str = ".nono-pack.bundle";
pub(crate) const PREDICATE: &str = "https://nono.sh/attestation/pack/v1";
const RECORD: &str = ".nono-direct-pack.json";
const RECORD_LIMIT: u64 = 64 * 1024;

fn invalid(reason: impl Into<String>) -> NonoError {
    NonoError::PackageInstall(reason.into())
}

pub(crate) fn is_selector(name: &str) -> bool {
    name.starts_with(PREFIX)
}

fn component(value: &str) -> Result<&str> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(invalid(format!("invalid direct pack name {value:?}")));
    }
    Ok(value)
}

fn alias(selector: &str) -> Result<&str> {
    component(
        selector
            .strip_prefix(PREFIX)
            .ok_or_else(|| invalid("use @pack/<alias>"))?,
    )
}

pub(crate) fn validate_profile_reference(selector: &str) -> Result<()> {
    if is_selector(selector) {
        alias(selector)?;
    }
    Ok(())
}

pub(crate) fn public_reference(key: &str) -> &str {
    let Some(value) = key.strip_prefix(PREFIX) else {
        return key;
    };
    value
        .split_once('/')
        .map_or(key, |(name, _)| &key[..PREFIX.len() + name.len()])
}

fn store() -> Result<PathBuf> {
    Ok(nono::path::try_canonicalize(
        &crate::state_paths::user_state_dir()?.join("direct-packs"),
    ))
}

fn assets_root() -> Result<PathBuf> {
    Ok(nono::path::try_canonicalize(
        &crate::package::nono_config_dir()?.join("direct-pack-assets"),
    ))
}

pub(super) fn safe_path(path: &str) -> Result<()> {
    if path.len() > 1024
        || path.split('/').count() > 64
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part.ends_with(['.', ' ']))
    {
        return Err(invalid(format!("unsafe pack path {path:?}")));
    }
    Ok(())
}

fn unique_paths(paths: impl IntoIterator<Item = String>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for path in paths {
        safe_path(&path)?;
        if !seen.insert(path.to_lowercase()) {
            return Err(invalid(format!("duplicate pack path {path:?}")));
        }
    }
    for path in &seen {
        for (index, _) in path.match_indices('/') {
            if seen.contains(&path[..index]) {
                return Err(invalid(format!("pack path {path:?} crosses a file")));
            }
        }
    }
    Ok(())
}

fn manifest(bytes: &[u8]) -> Result<PackageManifest> {
    let parsed: PackageManifest = serde_json::from_slice(bytes)
        .map_err(|error| invalid(format!("invalid package.json: {error}")))?;
    component(&parsed.name)?;
    if parsed.schema_version != 1
        || parsed.artifacts.is_empty()
        || parsed.artifacts.len() >= trust::MAX_MULTI_SUBJECT_FILES
    {
        return Err(invalid(format!(
            "expected a schema version 1 pack with 1 to {} artifacts",
            trust::MAX_MULTI_SUBJECT_FILES - 1
        )));
    }
    if let Some(version) = &parsed.version {
        semver::Version::parse(version)
            .map_err(|error| invalid(format!("invalid pack version: {error}")))?;
    }
    validate_manifest(&parsed)?;
    let reserved = [MANIFEST.to_owned(), BUNDLE.to_owned(), RECORD.to_owned()];
    unique_paths(
        reserved
            .clone()
            .into_iter()
            .chain(parsed.artifacts.iter().map(|entry| entry.path.clone())),
    )?;
    let installed = parsed
        .artifacts
        .iter()
        .map(installed_artifact_relative_path)
        .collect::<Result<Vec<_>>>()?;
    unique_paths(reserved.into_iter().chain(installed))?;
    Ok(parsed)
}

struct Pack {
    manifest: Vec<u8>,
    parsed: PackageManifest,
    files: BTreeMap<String, Vec<u8>>,
    bundle: Option<Vec<u8>>,
    revision: Option<String>,
}

impl Pack {
    fn inventory(&self) -> BTreeMap<String, String> {
        std::iter::once((MANIFEST.to_owned(), trust::bytes_digest(&self.manifest)))
            .chain(
                self.files
                    .iter()
                    .map(|(name, bytes)| (name.clone(), trust::bytes_digest(bytes))),
            )
            .collect()
    }

    fn digest(&self) -> Result<String> {
        Ok(trust::bytes_digest(
            &serde_json::to_vec(&self.inventory()).map_err(json_error)?,
        ))
    }

    fn validate_profiles(&self, unsigned: bool) -> Result<BTreeSet<String>> {
        let mut hooks = BTreeSet::new();
        for entry in &self.parsed.artifacts {
            let bytes = &self.files[&entry.path];
            if unsigned && entry.artifact_type != ArtifactType::Profile {
                return Err(invalid("unsigned local packs may contain only profiles"));
            }
            if entry.artifact_type == ArtifactType::Profile {
                let profile = crate::profile::parse_profile_bytes(bytes)
                    .map_err(|error| invalid(format!("{}: {error}", entry.path)))?;
                if unsigned {
                    let fields: BTreeMap<String, serde_json::Value> = crate::jsonc::parse(
                        std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?,
                    )
                    .map_err(invalid)?;
                    if fields
                        .keys()
                        .any(|name| !matches!(name.as_str(), "$schema" | "meta" | "filesystem"))
                    {
                        return Err(invalid(
                            "unsigned profiles support only meta and filesystem",
                        ));
                    }
                }
                validate_profile(&profile, &self.parsed, &mut hooks)?;
            }
        }
        if unsigned && !self.parsed.wiring.is_empty() {
            return Err(invalid("unsigned local packs cannot declare wiring"));
        }
        activation::validate_sources(&self.parsed)?;
        Ok(hooks)
    }

    fn verify(&self, pin: &Publisher) -> Result<BTreeSet<String>> {
        if matches!(pin, Publisher::Unsigned) {
            if self.bundle.is_some() {
                return Err(invalid(
                    "unsigned approval cannot authorize a signed bundle",
                ));
            }
            return self.validate_profiles(true);
        }
        let bytes = self
            .bundle
            .as_deref()
            .ok_or_else(|| invalid("pack is missing .nono-pack.bundle"))?;
        let path = Path::new(BUNDLE);
        let text = std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?;
        let bundle = trust::load_bundle_from_str(text, path)?;
        if trust::extract_predicate_type(&bundle, path)? != PREDICATE {
            return Err(invalid(
                "pack bundle must use the nono direct pack predicate",
            ));
        }
        let subjects = trust::extract_all_subjects(&bundle, path)?;
        let inventory = self.inventory();
        if subjects.len() != inventory.len()
            || subjects.into_iter().collect::<BTreeMap<_, _>>() != inventory
        {
            return Err(invalid(
                "pack files do not match the signed path and digest inventory",
            ));
        }
        match pin {
            Publisher::Key { pem } => {
                let key = trust::DerPublicKey::from_pem(pem)
                    .map_err(|error| invalid(error.to_string()))?;
                if !matches!(
                    trust::extract_signer_identity(&bundle, path)?,
                    SignerIdentity::Keyed { .. }
                ) {
                    return Err(invalid("expected a bundle signed with the pinned key"));
                }
                trust::verify_keyed_signature(&bundle, key.as_bytes(), path)?;
            }
            Publisher::Keyless {
                issuer,
                signer,
                repository,
                reference,
            } => {
                trust::verify_bundle_with_digest(
                    &inventory[MANIFEST],
                    &bundle,
                    &trust::load_production_trusted_root()?,
                    &trust::VerificationPolicy::any_identity(),
                    path,
                )?;
                let actual = keyless_identity(&bundle, path)?;
                let Publisher::Keyless {
                    issuer: actual_issuer,
                    signer: actual_signer,
                    repository: actual_repository,
                    reference: actual_reference,
                } = actual
                else {
                    return Err(invalid("expected a keyless workflow signature"));
                };
                if actual_issuer != *issuer
                    || !matches_pin(signer, &actual_signer)
                    || actual_repository != *repository
                    || !matches_pin(reference, &actual_reference)
                {
                    return Err(invalid(format!(
                        "pack signer is {actual_signer:?}, issuer {actual_issuer:?}, source {actual_repository:?}@{actual_reference:?}; expected {signer:?} via {issuer:?} from {repository:?}@{reference:?}"
                    )));
                }
            }
            Publisher::Unsigned => return Err(invalid("expected a signed pack publisher")),
        }
        self.validate_profiles(false)
    }

    fn install(&self, root: &Path, hooks: &BTreeSet<String>) -> Result<()> {
        fs::write(root.join(MANIFEST), &self.manifest).map_err(NonoError::Io)?;
        if let Some(bundle) = &self.bundle {
            fs::write(root.join(BUNDLE), bundle).map_err(NonoError::Io)?;
        }
        let mut input = tempfile::NamedTempFile::new_in(root).map_err(NonoError::Io)?;
        for entry in &self.parsed.artifacts {
            input.as_file_mut().set_len(0).map_err(NonoError::Io)?;
            use io::Seek as _;
            input.as_file_mut().rewind().map_err(NonoError::Io)?;
            input
                .write_all(&self.files[&entry.path])
                .map_err(NonoError::Io)?;
            install_manifest_artifact(root, entry, input.path())?;
            if hooks.contains(&entry.path) {
                crate::package_cmd::ensure_executable(&root.join(&entry.path))?;
            }
        }
        crate::wiring::validate_pack_inputs(root, &self.parsed.wiring)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Publisher {
    Key {
        pem: String,
    },
    Keyless {
        issuer: String,
        signer: String,
        repository: String,
        reference: String,
    },
    Unsigned,
}

impl Publisher {
    fn summary(&self) -> Result<String> {
        Ok(match self {
            Self::Key { pem } => {
                let key = trust::DerPublicKey::from_pem(pem)
                    .map_err(|error| invalid(error.to_string()))?;
                format!("key sha256:{}", trust::bytes_digest(key.as_bytes()))
            }
            Self::Keyless {
                issuer,
                signer,
                repository,
                reference,
            } => format!("{signer:?} via {issuer:?} from {repository:?}@{reference:?}"),
            Self::Unsigned => "unsigned local development snapshot".into(),
        })
    }
}

fn keyless_identity(bundle: &trust::Bundle, path: &Path) -> Result<Publisher> {
    match trust::extract_signer_identity(bundle, path)? {
        SignerIdentity::Keyless {
            issuer,
            repository,
            git_ref,
            build_signer_uri,
            ..
        } if [&issuer, &repository, &git_ref, &build_signer_uri]
            .iter()
            .all(|value| !value.is_empty() && !value.contains('*')) =>
        {
            Ok(Publisher::Keyless {
                issuer,
                signer: build_signer_uri,
                repository,
                reference: git_ref,
            })
        }
        _ => Err(invalid("expected a keyless workflow signature")),
    }
}

fn matches_pin(expected: &str, actual: &str) -> bool {
    expected
        .strip_suffix('*')
        .map_or_else(|| expected == actual, |prefix| actual.starts_with(prefix))
}

fn github_pin(issuer: String, signer: String) -> Result<Publisher> {
    let (workflow, reference) = signer
        .rsplit_once('@')
        .ok_or_else(|| invalid("signer must include a workflow and its ref"))?;
    let (repository, name) = workflow
        .strip_prefix("https://github.com/")
        .and_then(|path| path.split_once("/.github/workflows/"))
        .ok_or_else(|| invalid("an explicit signer pin requires a GitHub Actions workflow URL"))?;
    let valid_ref = reference.starts_with("refs/heads/") || reference.starts_with("refs/tags/");
    let prefix = reference.strip_suffix('*').unwrap_or(reference);
    if issuer != "https://token.actions.githubusercontent.com"
        || !valid_ref
        || prefix.contains('*')
        || prefix.ends_with('/')
        || name.is_empty()
        || workflow.contains('*')
        || repository.split('/').count() != 2
    {
        return Err(invalid(
            "use an exact GitHub workflow and ref, or a ref with a trailing '*' after a specific prefix",
        ));
    }
    Ok(Publisher::Keyless {
        issuer,
        repository: repository.to_owned(),
        reference: reference.to_owned(),
        signer,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    source: String,
    generation: String,
    digest: String,
    version: Option<String>,
    publisher: Publisher,
    #[serde(default)]
    hooks: bool,
    #[serde(default)]
    pinned: bool,
    has_profile: bool,
    #[serde(default)]
    revision: Option<String>,
}

fn json_error(error: serde_json::Error) -> NonoError {
    invalid(format!("invalid direct pack data: {error}"))
}

fn read_record(path: &Path) -> Result<Option<Record>> {
    let root = path
        .parent()
        .ok_or_else(|| invalid("invalid pack record path"))?;
    let name = path
        .file_name()
        .and_then(|part| part.to_str())
        .ok_or_else(|| invalid("invalid pack record name"))?;
    source::read_local_bounded(root, name, RECORD_LIMIT)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(json_error))
        .transpose()
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("pack path has no parent"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(NonoError::Io)?;
    temp.write_all(bytes).map_err(NonoError::Io)?;
    temp.as_file().sync_all().map_err(NonoError::Io)?;
    temp.persist(path)
        .map_err(|error| NonoError::Io(error.error))?;
    Ok(())
}

fn active_path(root: &Path) -> PathBuf {
    root.join("active.json")
}

fn lock(root: &Path) -> Result<File> {
    fs::create_dir_all(root).map_err(NonoError::Io)?;
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("lock"))
        .map_err(NonoError::Io)?;
    file.lock().map_err(NonoError::Io)?;
    Ok(file)
}

fn confirm(message: &str) -> Result<()> {
    eprint!("{message} [y/N] ");
    io::stderr().flush().map_err(NonoError::Io)?;
    if !io::stdin().is_terminal() {
        return Err(invalid("confirmation requires a terminal"));
    }
    let mut answer = String::new();
    io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(NonoError::Io)?;
    if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
        return Err(invalid("pack installation was declined"));
    }
    Ok(())
}

pub(crate) fn pull(args: DirectPullArgs) -> Result<()> {
    let source = Source::parse(
        args.from
            .as_deref()
            .ok_or_else(|| invalid("missing --from"))?,
    )?;
    if args.allow_unsigned && !matches!(&source, Source::Directory(_)) {
        return Err(invalid("unsigned imports require a local directory"));
    }
    let location = source.location()?;
    let pack = source.load()?;
    let name = component(args.alias.as_deref().unwrap_or(&pack.parsed.name))?;
    let root = store()?.join(name);
    let _lock = lock(&root)?;
    let previous = read_record(&active_path(&root))?;
    if previous
        .as_ref()
        .is_some_and(|record| record.source != location)
    {
        return Err(invalid(
            "alias already belongs to another source; use a different --as",
        ));
    }
    let explicit = args.public_key.is_some() || args.signer.is_some() || args.allow_unsigned;
    let publisher = match (
        args.public_key,
        args.signer,
        args.issuer,
        args.allow_unsigned,
    ) {
        (Some(path), _, _, _) => {
            let pem = fs::read_to_string(path).map_err(NonoError::Io)?;
            let key =
                trust::DerPublicKey::from_pem(&pem).map_err(|error| invalid(error.to_string()))?;
            Publisher::Key { pem: key.to_pem() }
        }
        (_, Some(signer), Some(issuer), _) => github_pin(issuer, signer)?,
        (_, _, _, true) => Publisher::Unsigned,
        _ => match &previous {
            Some(record) if !matches!(record.publisher, Publisher::Unsigned) => {
                record.publisher.clone()
            }
            Some(_) => {
                return Err(invalid(
                    "pass --allow-unsigned to approve a new local snapshot",
                ));
            }
            None => {
                let bytes = pack.bundle.as_ref().ok_or_else(|| invalid("missing pack signature; use --allow-unsigned only for local profile development"))?;
                let text =
                    std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?;
                let bundle = trust::load_bundle_from_str(text, Path::new(BUNDLE))?;
                keyless_identity(&bundle, Path::new(BUNDLE)).map_err(|_| {
                    invalid("pass --public-key with the author's PEM key for a keyed pack")
                })?
            }
        },
    };
    if previous
        .as_ref()
        .is_some_and(|record| record.publisher != publisher)
    {
        return Err(invalid(
            "publisher changed; review and import under a separate alias",
        ));
    }
    let hooks = pack.verify(&publisher)?;
    let digest = pack.digest()?;
    let old = previous.as_ref();
    let unchanged = old.is_some_and(|record| record.digest == digest);
    if unchanged
        && (!args.allow_hooks || old.is_some_and(|record| record.hooks))
        && read_active(name).is_ok()
    {
        println!("@pack/{name} sha256:{digest} is already installed");
        return Ok(());
    }
    if !unchanged && old.is_some_and(|record| record.pinned) {
        return Err(invalid(
            "direct pack is pinned; unpin it before replacing the snapshot",
        ));
    }
    activation::ensure_inactive(&root)?;
    eprintln!(
        "@pack/{name} from {location:?}\n  version: {}\n  sha256:{digest}\n  publisher: {}",
        pack.parsed.version.as_deref().unwrap_or("(unspecified)"),
        publisher.summary()?
    );
    if let Some(record) = old {
        eprintln!("  previous snapshot: sha256:{}", record.digest);
    }
    if args.allow_hooks && matches!(publisher, Publisher::Unsigned) {
        return Err(invalid("unsigned packs cannot run host hooks"));
    }
    if args.allow_hooks {
        for entry in &pack.parsed.artifacts {
            if entry.artifact_type == ArtifactType::Profile {
                let profile = crate::profile::parse_profile_bytes(&pack.files[&entry.path])?;
                print_hooks(&profile);
            }
        }
    }
    if !explicit {
        confirm("Install this pack snapshot? Pass an expected publisher for noninteractive use.")?;
    }
    let temp = tempfile::Builder::new()
        .prefix("gen-")
        .tempdir_in(&root)
        .map_err(NonoError::Io)?;
    pack.install(temp.path(), &hooks)?;
    let generation = temp
        .path()
        .file_name()
        .and_then(|part| part.to_str())
        .ok_or_else(|| invalid("invalid generation path"))?
        .to_owned();
    let record = Record {
        source: location,
        generation,
        digest,
        version: pack.parsed.version.clone(),
        publisher,
        hooks: args.allow_hooks || (unchanged && old.is_some_and(|record| record.hooks)),
        pinned: old.is_some_and(|record| record.pinned),
        has_profile: pack.parsed.has_profile_artifact(),
        revision: pack.revision,
    };
    let bytes = serde_json::to_vec(&record).map_err(json_error)?;
    fs::write(temp.path().join(RECORD), &bytes).map_err(NonoError::Io)?;
    verify_at(temp.path().to_path_buf(), record)?;
    write_atomic(&active_path(&root), &bytes)?;
    let _generation = temp.keep();
    println!("Installed @pack/{name}");
    Ok(())
}

fn print_hooks(profile: &Profile) {
    for_each_hook(profile, &mut |phase, hook| {
        eprintln!("  {phase} host hook: {:?}", hook.script);
    });
}

fn for_each_hook(profile: &Profile, callback: &mut impl FnMut(&str, &crate::profile::SessionHook)) {
    for (phase, hook) in [
        ("before", &profile.session_hooks.before),
        ("after", &profile.session_hooks.after),
    ] {
        if let Some(hook) = hook {
            callback(phase, hook);
        }
    }
    if let Some(overrides) = &profile.platform_overrides {
        for patch in [&overrides.macos, &overrides.linux, &overrides.windows]
            .into_iter()
            .flatten()
        {
            for_each_hook(&patch.0, callback);
        }
    }
}

struct Verified {
    root: PathBuf,
    record: Record,
    pack: Pack,
    hooks: BTreeSet<String>,
}

fn verify_at(root: PathBuf, record: Record) -> Result<Verified> {
    let pack = source::collect(
        |path| source::read_local(&root, path),
        installed_artifact_relative_path,
    )?;
    let mut expected = pack
        .parsed
        .artifacts
        .iter()
        .map(installed_artifact_relative_path)
        .collect::<Result<BTreeSet<_>>>()?;
    expected.insert(MANIFEST.to_owned());
    if pack.bundle.is_some() {
        expected.insert(BUNDLE.to_owned());
    }
    if root.starts_with(store()?) {
        expected.insert(RECORD.to_owned());
    }
    let directories: BTreeSet<_> = expected
        .iter()
        .flat_map(|path| {
            path.match_indices('/')
                .map(|(index, _)| path[..index].to_owned())
        })
        .collect();
    for entry in walkdir::WalkDir::new(&root).min_depth(1) {
        let entry = entry.map_err(|error| invalid(error.to_string()))?;
        let relative = entry
            .path()
            .strip_prefix(&root)
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| invalid("invalid installed pack path"))?;
        let present = if entry.file_type().is_dir() {
            directories.contains(relative)
        } else {
            entry.file_type().is_file() && expected.remove(relative)
        };
        if !present {
            return Err(invalid(format!(
                "unexpected installed pack entry {relative:?}"
            )));
        }
    }
    if !expected.is_empty() {
        return Err(invalid("installed pack files are missing"));
    }
    if pack.digest()? != record.digest {
        return Err(invalid("installed pack files changed"));
    }
    let hooks = pack.verify(&record.publisher)?;
    for hook in &hooks {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = fs::symlink_metadata(root.join(hook)).map_err(NonoError::Io)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o100 == 0 {
            return Err(invalid(format!(
                "installed session hook {hook:?} is not executable"
            )));
        }
    }
    Ok(Verified {
        root,
        record,
        pack,
        hooks,
    })
}

fn read_active(name: &str) -> Result<Verified> {
    let root = store()?.join(component(name)?);
    let record = read_record(&active_path(&root))?.ok_or_else(|| {
        invalid(format!(
            "direct pack @pack/{name} is not installed; use nono pull --from"
        ))
    })?;
    let mut snapshot = read_generation(name, &record.generation)?;
    snapshot.record.pinned = record.pinned;
    if snapshot.record != record {
        return Err(invalid(
            "active direct pack and generation records disagree",
        ));
    }
    Ok(snapshot)
}

fn read_generation(name: &str, generation: &str) -> Result<Verified> {
    let path = store()?.join(component(name)?).join(component(generation)?);
    let record = read_record(&path.join(RECORD))?
        .ok_or_else(|| invalid("direct pack generation is missing"))?;
    if record.generation != generation {
        return Err(invalid("invalid direct pack generation"));
    }
    verify_at(path, record)
}

impl Verified {
    fn profile(
        &self,
        name: &str,
        entry: &crate::package::ArtifactEntry,
    ) -> Result<(Profile, PathBuf)> {
        let mut profile = crate::profile::parse_profile_bytes(&self.pack.files[&entry.path])?;
        prepare_profile(&mut profile, self)?;
        profile
            .packs
            .push(format!("{PREFIX}{name}/{}", self.record.generation));
        Ok((
            profile,
            self.root.join(installed_artifact_relative_path(entry)?),
        ))
    }
}

fn validate_profile(
    profile: &Profile,
    manifest: &PackageManifest,
    hooks: &mut BTreeSet<String>,
) -> Result<()> {
    if !profile.hooks.hooks.is_empty() {
        return Err(invalid(
            "direct pack profiles must use explicit agent wiring",
        ));
    }
    if !profile.unsafe_macos_seatbelt_rules.is_empty() {
        return Err(invalid(
            "direct pack profiles cannot contain raw Seatbelt rules",
        ));
    }
    for hook in [&profile.session_hooks.before, &profile.session_hooks.after]
        .into_iter()
        .flatten()
    {
        let path = hook
            .script
            .strip_prefix("$PACK_DIR")
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| invalid("direct pack hook must use a declared $PACK_DIR script"))?;
        if !manifest
            .artifacts
            .iter()
            .any(|entry| entry.artifact_type == ArtifactType::Plugin && entry.path == path)
        {
            return Err(invalid(format!(
                "session hook {path:?} is not a declared plugin artifact"
            )));
        }
        hooks.insert(path.to_owned());
    }
    if let Some(overrides) = &profile.platform_overrides {
        for patch in [&overrides.macos, &overrides.linux, &overrides.windows]
            .into_iter()
            .flatten()
        {
            validate_profile(&patch.0, manifest, hooks)?;
        }
    }
    Ok(())
}

fn prepare_profile(profile: &mut Profile, verified: &Verified) -> Result<()> {
    for hook in [
        &mut profile.session_hooks.before,
        &mut profile.session_hooks.after,
    ]
    .into_iter()
    .flatten()
    {
        let relative = hook
            .script
            .strip_prefix("$PACK_DIR")
            .map_err(|_| invalid("invalid direct pack session hook path"))?;
        hook.script = verified.root.join(relative);
    }
    if let Some(overrides) = &mut profile.platform_overrides {
        for patch in [
            &mut overrides.macos,
            &mut overrides.linux,
            &mut overrides.windows,
        ]
        .into_iter()
        .flatten()
        {
            prepare_profile(&mut patch.0, verified)?;
        }
    }
    Ok(())
}

pub(crate) fn profile(selector: &str) -> Result<(Profile, PathBuf)> {
    let name = alias(selector)?;
    let verified = read_active(name)?;
    let entry = verified
        .pack
        .parsed
        .public_profile_artifact()
        .ok_or_else(|| invalid(format!("{selector:?} has no public profile")))?;
    verified.profile(name, entry)
}

pub(crate) fn sibling(
    context: &Path,
    name: &str,
    source: Option<&Path>,
) -> Result<Option<(Profile, PathBuf)>> {
    let store = store()?;
    let Ok(relative) = context.strip_prefix(&store) else {
        return Ok(None);
    };
    let parts: Vec<_> = relative.iter().filter_map(|part| part.to_str()).collect();
    let [alias, generation, "profiles"] = parts.as_slice() else {
        return Ok(None);
    };
    let verified = read_generation(alias, generation)?;
    for item in &verified.pack.parsed.artifacts {
        if item.artifact_type == ArtifactType::Profile && item.install_as.as_deref() == Some(name) {
            let found = verified.profile(alias, item)?;
            return Ok((source != Some(&found.1)).then_some(found));
        }
    }
    Ok(None)
}

pub(crate) fn generation_context(context: &Path) -> Result<bool> {
    Ok(context.starts_with(store()?) || context.starts_with(assets_root()?))
}

fn pinned_generation(key: &str) -> Result<Verified> {
    let (name, generation) = split_generation(key)?;
    read_generation(name, generation)
}

fn split_generation(key: &str) -> Result<(&str, &str)> {
    key.strip_prefix(PREFIX)
        .and_then(|value| value.split_once('/'))
        .ok_or_else(|| invalid("invalid direct pack generation reference"))
}

pub(crate) fn pin_profile_packs(packs: &mut [String]) -> Result<()> {
    let mut selected = BTreeMap::new();
    for key in packs.iter_mut().filter(|key| is_selector(key)) {
        let name = key
            .strip_prefix(PREFIX)
            .ok_or_else(|| invalid("invalid direct pack reference"))?;
        if !name.contains('/') {
            let snapshot = read_active(name)?;
            *key = format!("{key}/{}", snapshot.record.generation);
        }
        let (name, generation) = key[PREFIX.len()..]
            .split_once('/')
            .ok_or_else(|| invalid("invalid direct pack reference"))?;
        if selected
            .insert(name, generation)
            .is_some_and(|prior| prior != generation)
        {
            return Err(invalid(format!(
                "direct pack @pack/{name} changed during profile resolution; retry the command"
            )));
        }
    }
    Ok(())
}

pub(crate) fn check_generation(key: &str, profile: &Profile) -> Result<()> {
    let verified = pinned_generation(key)?;
    if !verified.record.hooks
        && [&profile.session_hooks.before, &profile.session_hooks.after]
            .into_iter()
            .flatten()
            .any(|hook| hook.script.starts_with(&verified.root))
    {
        return Err(invalid(
            "direct pack session hooks need separate approval with pull --allow-hooks",
        ));
    }
    Ok(())
}

pub(crate) fn assets(key: &str) -> Result<Option<PathBuf>> {
    let (name, generation) = split_generation(key)?;
    if !activation::uses_assets(&store()?.join(component(name)?), generation)? {
        return Ok(None);
    }
    let verified = read_generation(name, generation)?;
    let root = assets_root()?.join(name).join(&verified.record.generation);
    verify_at(root.clone(), verified.record)?;
    Ok(Some(root))
}

pub(crate) fn groups(key: &str) -> Result<BTreeMap<String, serde_json::Value>> {
    let verified = pinned_generation(key)?;
    match verified
        .pack
        .parsed
        .artifacts
        .iter()
        .find(|entry| entry.artifact_type == ArtifactType::Groups)
    {
        Some(entry) => {
            serde_json::from_slice(&verified.pack.files[&entry.path]).map_err(json_error)
        }
        None => Ok(BTreeMap::new()),
    }
}

pub(crate) fn run(args: PackArgs) -> Result<()> {
    match args.command {
        PackCommands::Sign {
            directory,
            key,
            keyref,
            keyless,
        } => {
            let directory = directory.canonicalize().map_err(NonoError::Io)?;
            let pack = Source::Directory(directory.clone()).load()?;
            let hooks = pack.validate_profiles(false)?;
            let stage = tempfile::tempdir().map_err(NonoError::Io)?;
            pack.install(stage.path(), &hooks)?;
            let subjects = pack.inventory().into_iter().collect::<Vec<_>>();
            let bundle = crate::trust_cmd::sign_pack_subjects(
                &subjects,
                key.as_deref(),
                keyref.as_deref(),
                keyless,
            )?;
            let path = directory.join(BUNDLE);
            write_atomic(&path, bundle.as_bytes())?;
            println!(
                "Signed {} pack files into {}",
                subjects.len(),
                path.display()
            );
        }
        PackCommands::Verify { selector } => {
            let verified = read_active(alias(&selector)?)?;
            let record = verified.record;
            println!(
                "{selector} sha256:{} ({}) from {:?}",
                record.digest,
                record.publisher.summary()?,
                record.source
            );
            if let Some(revision) = record.revision {
                println!("  resolved GitHub commit: {revision}");
            }
        }
        PackCommands::Activate {
            selector,
            wiring,
            init,
        } => activation::activate(&selector, wiring, init)?,
        PackCommands::Deactivate { selector } => activation::deactivate(&selector)?,
    }
    Ok(())
}

pub(crate) fn update(selector: &str, dry_run: bool) -> Result<()> {
    let name = alias(selector)?;
    let existing = read_record(&active_path(&store()?.join(name)))?
        .ok_or_else(|| invalid("direct pack is not installed"))?;
    if dry_run {
        let candidate = Source::parse(&existing.source)?.load()?;
        candidate.verify(&existing.publisher)?;
        let digest = candidate.digest()?;
        if digest == existing.digest {
            println!("{selector} is current at sha256:{digest}");
        } else {
            println!(
                "{selector} sha256:{} → sha256:{digest}{}",
                existing.digest,
                if existing.pinned { " (pinned)" } else { "" }
            );
        }
        return Ok(());
    }
    pull(DirectPullArgs {
        from: Some(existing.source),
        alias: Some(name.into()),
        ..Default::default()
    })
}

pub(crate) fn remove(selector: &str) -> Result<()> {
    let path = store()?.join(alias(selector)?);
    let _lock = lock(&path)?;
    activation::reverse(&path)?;
    fs::remove_file(active_path(&path)).map_err(NonoError::Io)?;
    println!("Removed {selector}");
    Ok(())
}

pub(crate) fn pin(selector: &str, value: bool) -> Result<()> {
    let path = active_path(&store()?.join(alias(selector)?));
    let _lock = lock(
        path.parent()
            .ok_or_else(|| invalid("invalid direct pack path"))?,
    )?;
    let mut record = read_record(&path)?.ok_or_else(|| invalid("direct pack is not installed"))?;
    record.pinned = value;
    write_atomic(&path, &serde_json::to_vec(&record).map_err(json_error)?)?;
    println!("{selector} {}", if value { "pinned" } else { "unpinned" });
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct InstalledPack {
    pub selector: String,
    pub version: Option<String>,
    pub source: String,
    pub digest: String,
    pub publisher: String,
    pub pinned: bool,
    pub has_profile: bool,
    pub revision: Option<String>,
}

pub(crate) fn list() -> Result<Vec<InstalledPack>> {
    let entries = match fs::read_dir(store()?) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(NonoError::Io(error)),
    };
    let mut installed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(NonoError::Io)?;
        if entry.file_type().map_err(NonoError::Io)?.is_dir()
            && let Some(record) = read_record(&active_path(&entry.path()))?
        {
            installed.push(InstalledPack {
                selector: format!("{PREFIX}{}", entry.file_name().to_string_lossy()),
                version: record.version,
                source: record.source,
                digest: format!("sha256:{}", record.digest),
                publisher: record.publisher.summary()?,
                pinned: record.pinned,
                has_profile: record.has_profile,
                revision: record.revision,
            });
        }
    }
    installed.sort_by(|left, right| left.selector.cmp(&right.selector));
    Ok(installed)
}
