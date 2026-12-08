use std::{cell::RefCell, collections::BTreeMap, path::Path};

use nono::{NonoError, Result};

use super::{
    Profile, ResolvedBase, bundle::ManagedProfile, finalize_platform_layer, finalize_profile,
    parse_file_backed_profile, platform_base_loader, record_platform_base, resolve_named_profile,
    resolve_profile_source, with_missing_package_prompt,
};
use crate::policy::Policy;

/// Resolve at most one fresh assignment per reserved platform base across all
/// profiles in a command. `@platform` and each `@platform/<selector>` an
/// inspected profile reaches is refreshed once and then reused, so inspecting
/// several profiles never multiplies refreshes for the same base.
#[derive(Default)]
pub(crate) struct Inspection {
    assignments: RefCell<BTreeMap<Option<String>, std::result::Result<ManagedProfile, String>>>,
}

impl Inspection {
    pub(crate) fn named(
        &self,
        name: &str,
        extends: &[String],
    ) -> Result<(Profile, Option<Policy>)> {
        self.resolve(|loader| {
            resolve_named_profile(name, extends, loader)?
                .ok_or_else(|| NonoError::ProfileNotFound(name.to_string()))
        })
    }

    pub(crate) fn path(&self, path: &Path) -> Result<(Profile, Option<Policy>)> {
        let (profile, path) = parse_file_backed_profile(path)?;
        self.source(ResolvedBase::Sibling(profile, path))
    }

    pub(crate) fn draft(&self, profile: Profile) -> Result<(Profile, Option<Policy>)> {
        self.source(ResolvedBase::Global(profile))
    }

    fn source(&self, source: ResolvedBase) -> Result<(Profile, Option<Policy>)> {
        self.resolve(|loader| resolve_profile_source(source, &[], loader))
    }

    /// The verified advisory assignment behind one reserved base. The first
    /// failure for a base is remembered, so a command neither retries a refusal
    /// nor reports it differently on a later profile.
    fn assignment(&self, selector: Option<&str>) -> Result<ManagedProfile> {
        self.assignments
            .borrow_mut()
            .entry(selector.map(str::to_owned))
            .or_insert_with(|| {
                crate::platform_policy::load_advisory_base(selector).map_err(|error| match error {
                    NonoError::ProfileInheritance(reason) | NonoError::ActionRequired(reason) => {
                        reason
                    }
                    error => error.to_string(),
                })
            })
            .clone()
            .map_err(NonoError::ProfileInheritance)
    }

    fn resolve(
        &self,
        resolve: impl FnOnce(&mut BaseLoader<'_>) -> Result<Profile>,
    ) -> Result<(Profile, Option<Policy>)> {
        let mut used = None;
        let profile = with_missing_package_prompt(false, || {
            let mut load = platform_base_loader(|selector| {
                let ManagedProfile { profile, policy } = self.assignment(selector)?;
                record_platform_base(&mut used, selector, &policy)?;
                Ok(profile)
            });
            resolve(&mut load)
        })?;
        match used {
            Some((_, policy)) => {
                let layered = finalize_platform_layer(profile, &policy)?;
                Ok((layered.profile, Some(layered.policy)))
            }
            None => Ok((finalize_profile(profile)?, None)),
        }
    }
}

type BaseLoader<'a> = dyn FnMut(&str, Option<&Path>, Option<&Path>) -> Result<ResolvedBase> + 'a;
