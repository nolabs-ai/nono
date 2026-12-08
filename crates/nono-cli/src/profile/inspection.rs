use std::{cell::OnceCell, path::Path};

use nono::{NonoError, Result};

use super::{
    Profile, ResolvedBase, bundle::ManagedProfile, finalize_platform_layer, finalize_profile,
    parse_file_backed_profile, platform_base_loader, resolve_named_profile, resolve_profile_source,
    with_missing_package_prompt,
};
use crate::policy::Policy;

/// Resolve at most one fresh assignment across all profiles in a command.
#[derive(Default)]
pub(crate) struct Inspection {
    assignment: OnceCell<std::result::Result<ManagedProfile, String>>,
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

    fn resolve(
        &self,
        resolve: impl FnOnce(&mut BaseLoader<'_>) -> Result<Profile>,
    ) -> Result<(Profile, Option<Policy>)> {
        let mut policy = None;
        let profile = with_missing_package_prompt(false, || {
            let mut load = platform_base_loader(|| {
                let assignment = self
                    .assignment
                    .get_or_init(|| {
                        crate::platform_policy::load_advisory_base().map_err(|error| match error {
                            NonoError::ProfileInheritance(reason)
                            | NonoError::ActionRequired(reason) => reason,
                            error => error.to_string(),
                        })
                    })
                    .as_ref()
                    .map_err(|error| NonoError::ProfileInheritance(error.clone()))?;
                policy = Some(&assignment.policy);
                Ok(assignment.profile.clone())
            });
            resolve(&mut load)
        })?;
        match policy {
            Some(policy) => {
                let layered = finalize_platform_layer(profile, policy)?;
                Ok((layered.profile, Some(layered.policy)))
            }
            None => Ok((finalize_profile(profile)?, None)),
        }
    }
}

type BaseLoader<'a> = dyn FnMut(&str, Option<&Path>, Option<&Path>) -> Result<ResolvedBase> + 'a;
