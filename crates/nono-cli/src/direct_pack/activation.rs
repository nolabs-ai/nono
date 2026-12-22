use super::{
    Publisher, Verified, active_path, alias, assets_root, confirm, invalid, json_error, lock,
    read_active, read_record, safe_path, store, verify_at, write_atomic,
};
use crate::package::ArtifactType;
use crate::package_cmd::installed_artifact_relative_path;
use crate::wiring::{self, WiringContext, WiringDirective, WiringRecord};
use nono::{NonoError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Default, Serialize, Deserialize)]
struct Activation {
    #[serde(default)]
    generation: Option<String>,
    records: Vec<WiringRecord>,
    in_progress: Option<PathBuf>,
    #[serde(default)]
    links: BTreeMap<PathBuf, PathBuf>,
}

fn journal(root: &Path) -> PathBuf {
    root.join("activation.json")
}

fn load(root: &Path) -> Result<Option<Activation>> {
    match fs::read(journal(root)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(json_error),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(NonoError::Io(error)),
    }
}

fn save(root: &Path, activation: &Activation) -> Result<()> {
    write_atomic(
        &journal(root),
        &serde_json::to_vec(activation).map_err(json_error)?,
    )
}

pub(super) fn ensure_inactive(root: &Path) -> Result<()> {
    if load(root)?.is_some() {
        return Err(invalid(
            "deactivate the current pack with nono pack deactivate before updating it",
        ));
    }
    Ok(())
}

pub(super) fn uses_assets(root: &Path, generation: &str) -> Result<bool> {
    let Some(activation) = load(root)? else {
        return Ok(false);
    };
    let selected = match activation.generation {
        Some(selected) => selected,
        None => {
            read_record(&active_path(root))?
                .ok_or_else(|| invalid("active pack wiring has no current generation"))?
                .generation
        }
    };
    if selected != generation {
        return Ok(false);
    }
    if let Some(destination) = activation.in_progress {
        return Err(invalid(format!(
            "pack activation was interrupted at {destination:?}; review its wiring before running it"
        )));
    }
    Ok(true)
}

pub(super) fn activate(selector: &str, apply_wiring: bool, init: bool) -> Result<()> {
    let name = alias(selector)?;
    let root = store()?.join(name);
    let _lock = lock(&root)?;
    ensure_inactive(&root)?;
    let verified = read_active(name)?;
    if matches!(verified.record.publisher, Publisher::Unsigned) {
        return Err(invalid("activation requires a signed pack"));
    }
    let ctx = WiringContext {
        pack_dir: assets_root()?.join(name).join(&verified.record.generation),
        namespace: "direct".into(),
        pack_name: name.into(),
    };
    let directives = selected_directives(&verified, apply_wiring, init)?;
    let paths = validate_directives(&verified, &ctx, &directives)?;
    if paths.is_empty() {
        return Err(invalid(
            "the pack has no selected wiring or project instructions",
        ));
    }
    eprintln!(
        "Activate {selector} from snapshot sha256:{}:",
        verified.record.digest
    );
    for (_, destination) in &paths {
        eprintln!("  {destination:?}");
    }
    confirm("Apply these changes to your host files?")?;
    materialize(&verified, &ctx.pack_dir)?;
    let mut activation = Activation {
        generation: Some(verified.record.generation.clone()),
        ..Default::default()
    };
    for (directive, destination) in paths {
        if let Err(error) = validate_destination(&destination) {
            reverse(&root)?;
            return Err(error);
        }
        let target = match directive {
            WiringDirective::Symlink { target, .. } => Some(wiring::expand_to_path(target, &ctx)?),
            _ => None,
        };
        let link = target.map(|target| (destination.clone(), target));
        activation.in_progress = Some(destination);
        save(&root, &activation)?;
        let result = wiring::execute_from(
            std::slice::from_ref(directive),
            &ctx,
            &verified.root,
            &HashMap::new(),
        );
        activation.in_progress = None;
        let error = match result {
            Ok(report) => {
                if !report.records.is_empty()
                    && let Some((link, target)) = link
                {
                    activation.links.insert(link, target);
                }
                activation.records.extend(report.records);
                (!report.conflicts.is_empty()).then(|| invalid(report.conflicts.join("; ")))
            }
            Err(error) => Some(error),
        };
        save(&root, &activation)?;
        if let Some(error) = error {
            reverse(&root)?;
            return Err(error);
        }
    }
    println!("Activated {selector}");
    Ok(())
}

fn materialize(verified: &Verified, destination: &Path) -> Result<()> {
    if destination.exists() {
        return verify_at(destination.to_path_buf(), verified.record.clone()).map(|_| ());
    }
    let parent = destination
        .parent()
        .ok_or_else(|| invalid("invalid pack assets path"))?;
    fs::create_dir_all(parent).map_err(NonoError::Io)?;
    let stage = tempfile::tempdir_in(parent).map_err(NonoError::Io)?;
    verified.pack.install(stage.path(), &verified.hooks)?;
    verify_at(stage.path().to_path_buf(), verified.record.clone())?;
    fs::rename(stage.path(), destination).map_err(NonoError::Io)
}

fn selected_directives(
    verified: &Verified,
    apply_wiring: bool,
    init: bool,
) -> Result<Vec<WiringDirective>> {
    let mut directives = if apply_wiring {
        verified.pack.parsed.wiring.clone()
    } else {
        Vec::new()
    };
    if init {
        let cwd = std::env::current_dir().map_err(NonoError::Io)?;
        for entry in &verified.pack.parsed.artifacts {
            if entry.artifact_type == ArtifactType::Instruction
                && entry.placement.as_deref() == Some("project")
            {
                let source = installed_artifact_relative_path(entry)?;
                let name = Path::new(&source)
                    .file_name()
                    .ok_or_else(|| invalid("invalid project instruction path"))?;
                let dest = cwd.join(name);
                let dest = dest
                    .to_str()
                    .filter(|path| !path.contains('$'))
                    .ok_or_else(|| invalid("unsupported project instruction destination"))?;
                directives.push(WiringDirective::WriteFile {
                    source,
                    dest: dest.to_owned(),
                });
            }
        }
    }
    Ok(directives)
}

enum Input<'a> {
    File(&'a str),
    Link(&'a str),
}

fn directive_paths(directive: &WiringDirective) -> Option<(&str, Input<'_>)> {
    use WiringDirective::*;
    match directive {
        Skipped => None,
        Symlink { link, target } => Some((link, Input::Link(target))),
        WriteFile { source, dest } => Some((dest, Input::File(source))),
        JsonMerge { file, patch } | YamlMerge { file, patch } => Some((file, Input::File(patch))),
        JsonArrayAppend {
            file,
            patch_entries,
            ..
        } => Some((file, Input::File(patch_entries))),
        TomlBlock { file, content, .. } => Some((file, Input::File(content))),
    }
}

fn validate_input(input: Input<'_>, files: &BTreeSet<String>) -> Result<()> {
    match input {
        Input::File(source) => {
            safe_path(source)?;
            if !files.contains(source) {
                return Err(invalid(format!(
                    "wiring source {source:?} is not a declared artifact"
                )));
            }
        }
        Input::Link(target) => {
            if matches!(target, "$PACK_DIR" | "${PACK_DIR}") {
                return Ok(());
            }
            let path = target
                .strip_prefix("$PACK_DIR/")
                .or_else(|| target.strip_prefix("${PACK_DIR}/"))
                .ok_or_else(|| invalid("direct pack symlink targets must use $PACK_DIR"))?;
            safe_path(path)?;
            if !files.iter().any(|file| Path::new(file).starts_with(path)) {
                return Err(invalid(format!(
                    "wiring target {path:?} is not in the pack inventory"
                )));
            }
        }
    }
    Ok(())
}

fn installed_paths(manifest: &crate::package::PackageManifest) -> Result<BTreeSet<String>> {
    manifest
        .artifacts
        .iter()
        .map(installed_artifact_relative_path)
        .collect()
}

pub(super) fn validate_sources(manifest: &crate::package::PackageManifest) -> Result<()> {
    let files = installed_paths(manifest)?;
    for (_, input) in manifest.wiring.iter().filter_map(directive_paths) {
        validate_input(input, &files)?;
    }
    Ok(())
}

fn validate_directives<'a>(
    verified: &Verified,
    ctx: &WiringContext,
    directives: &'a [WiringDirective],
) -> Result<Vec<(&'a WiringDirective, PathBuf)>> {
    let files = installed_paths(&verified.pack.parsed)?;
    let mut result = Vec::new();
    for directive in directives {
        if let Some((destination, input)) = directive_paths(directive) {
            validate_input(input, &files)?;
            let destination = wiring::expand_to_path(destination, ctx)?;
            validate_destination(&destination)?;
            result.push((directive, destination));
        }
    }
    Ok(result)
}

fn validate_destination(destination: &Path) -> Result<()> {
    if !destination.is_absolute() {
        return Err(invalid("direct pack wiring destinations must be absolute"));
    }
    if let Ok(metadata) = destination.symlink_metadata()
        && !metadata.is_file()
    {
        return Err(invalid(format!(
            "wiring destination {destination:?} is already occupied"
        )));
    }
    let canonical = nono::path::try_canonicalize(destination);
    let config = crate::package::nono_config_dir()?;
    let forbidden = crate::state_paths::protected_state_roots()?
        .into_iter()
        .chain([
            config.join("packages"),
            config.join("profiles"),
            config.join("trust-policy.json"),
            assets_root()?,
        ]);
    if forbidden
        .map(|path| nono::path::try_canonicalize(&path))
        .any(|path| canonical.starts_with(&path) || path.starts_with(&canonical))
    {
        return Err(invalid(format!(
            "wiring destination {destination:?} overlaps protected nono configuration"
        )));
    }
    Ok(())
}

pub(super) fn deactivate(selector: &str) -> Result<()> {
    let root = store()?.join(alias(selector)?);
    let _lock = lock(&root)?;
    reverse(&root)?;
    println!("Deactivated {selector}");
    Ok(())
}

pub(super) fn reverse(root: &Path) -> Result<()> {
    let Some(activation) = load(root)? else {
        return Ok(());
    };
    if let Some(destination) = activation.in_progress {
        return Err(invalid(format!(
            "activation was interrupted while changing {destination:?}; inspect the destination and {}",
            journal(root).display()
        )));
    }
    for (link, target) in activation.links {
        match fs::read_link(&link) {
            Ok(actual) if actual == target => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(invalid(format!(
                    "wiring link {link:?} changed after activation"
                )));
            }
        }
    }
    let failures = wiring::reverse(&activation.records);
    if !failures.is_empty() {
        for failure in failures {
            eprintln!("  {}: {}", failure.record_summary, failure.error);
        }
        return Err(invalid(
            "direct pack wiring could not be reversed; fix the listed conflicts and retry",
        ));
    }
    fs::remove_file(journal(root)).map_err(NonoError::Io)
}
