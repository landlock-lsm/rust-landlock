// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::access::{Requested, RulesetMasks};
use crate::compat::private::OptionCompatLevelMut;
use crate::flags::{RestrictSelfFlag, SyscallFlagExt};
use crate::prctl::try_set_no_new_privs;
use crate::restrict_self::private::RestrictSelfFlagsState;
use crate::{
    uapi, AccessFs, AccessNet, AddRuleError, AddRulesError, BitFlags, CompatLevel, CompatState,
    Compatibility, Compatible, CreateRulesetError, HandledAccess, LandlockStatus, Permission,
    PrivateHandledAccess, PrivateQuietAccess, QuietAccess, RestrictSelfAttr, RestrictSelfError,
    RulesetError, Scope, ScopeError, TryCompat, ABI,
};
use std::io::Error;
use std::mem::size_of_val;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

#[cfg(test)]
use crate::*;

/// A rule that can be added to a Landlock ruleset.
///
/// This trait is sealed and cannot be implemented outside of this crate.
pub trait Rule<T>: PrivateRule<T>
where
    T: HandledAccess,
{
    /// Configures whether denials related to this rule should be omitted from audit logs.
    ///
    /// Quiet rules require a non-empty quiet access mask for the corresponding rule category,
    /// configured with [`RulesetAttr::quiet_access()`].  This is supported since Landlock ABI v10.
    /// If compatibility handling removes every quiet access in the category, quieting has no
    /// effect and a rule without allowed accesses is ignored.
    fn quiet(mut self, quiet: bool) -> Self
    where
        T: QuietAccess,
    {
        self.set_quiet(quiet);
        self
    }
}

/// Kernel support and ruleset effectiveness for quiet rules.
#[derive(Clone, Copy, Debug)]
pub enum QuietRuleCompatibility {
    Unsupported,
    SupportedIneffective,
    SupportedEffective,
}

// PrivateRule is not public outside this crate.
pub trait PrivateRule<T>
where
    Self: TryCompat<T> + Compatible,
    T: HandledAccess,
{
    const TYPE_ID: uapi::landlock_rule_type;

    /// Returns a raw pointer to the rule's inner attribute.
    ///
    /// The caller must ensure that the rule outlives the pointer this function returns, or else it
    /// will end up pointing to garbage.
    fn as_ptr(&mut self) -> *const libc::c_void;

    fn check_consistency(&self, ruleset: &RulesetCreated) -> Result<(), AddRulesError>;

    fn set_quiet(&mut self, quiet: bool);

    fn set_quiet_compatibility(&mut self, compatibility: QuietRuleCompatibility);

    fn add_rule_flags(&self) -> u32;
}

/// Enforcement status of a ruleset.
#[derive(Debug, PartialEq, Eq)]
pub enum RulesetStatus {
    /// All requested restrictions are enforced.
    FullyEnforced,
    /// Some requested restrictions are enforced,
    /// following a best-effort approach.
    PartiallyEnforced,
    /// The running system doesn't support Landlock
    /// or a subset of the requested Landlock features.
    NotEnforced,
}

impl From<CompatState> for RulesetStatus {
    fn from(state: CompatState) -> Self {
        match state {
            CompatState::Init | CompatState::No | CompatState::Dummy => RulesetStatus::NotEnforced,
            CompatState::Full => RulesetStatus::FullyEnforced,
            CompatState::Partial => RulesetStatus::PartiallyEnforced,
        }
    }
}

// The Debug, PartialEq and Eq implementations are useful for crate users to debug and check the
// result of a Landlock ruleset enforcement.
/// Status of a [`RulesetCreated`]
/// after calling [`restrict_self()`](RulesetCreated::restrict_self).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestrictionStatus {
    /// Status of the Landlock ruleset enforcement.
    pub ruleset: RulesetStatus,
    /// `no_new_privs` was set by [`restrict_self()`](RulesetCreated::restrict_self), even if there
    /// was no ruleset to enforce (see [`RulesetCreatedAttr::no_new_privs()`]).
    pub no_new_privs: bool,
    /// Status of Landlock for the running kernel.
    pub landlock: LandlockStatus,
    /// Same-exec logging is enabled (default: true).
    pub log_same_exec: bool,
    /// New-exec logging is enabled (default: false).
    pub log_new_exec: bool,
    /// Subdomain logging is enabled (default: true).
    pub log_subdomains: bool,
    /// The ruleset was applied to all threads of the process (default: false).
    pub all_threads: bool,
}

/// Landlock ruleset builder.
///
/// `Ruleset` enables to create a Landlock ruleset in a flexible way
/// following the builder pattern.
/// Most build steps return a [`Result`] with [`RulesetError`].
///
/// You should probably not create more than one ruleset per application.
/// Creating multiple rulesets is only useful when gradually restricting an application
/// (e.g., a first set of generic restrictions before reading any file,
/// then a second set of tailored restrictions after reading the configuration).
///
/// # Simple example
///
/// Simple helper handling only Landlock-related errors.
///
/// ```
/// use landlock::{
///     Access, AccessFs, PathBeneath, PathFd, RestrictionStatus, Ruleset, RulesetAttr,
///     RulesetCreatedAttr, RulesetError, ABI,
/// };
/// use std::os::unix::io::AsFd;
///
/// fn restrict_fd<T>(hierarchy: T) -> Result<RestrictionStatus, RulesetError>
/// where
///     T: AsFd,
/// {
///     // The Landlock ABI should be incremented (and tested) regularly.
///     let abi = ABI::V1;
///     let access_all = AccessFs::from_all(abi);
///     let access_read = AccessFs::from_read(abi);
///     Ok(Ruleset::default()
///         .handle_access(access_all)?
///         .create()?
///         .add_rule(PathBeneath::new(hierarchy, access_read))?
///         .restrict_self()?)
/// }
///
/// let fd = PathFd::new("/home").expect("failed to open /home");
/// let status = restrict_fd(fd).expect("failed to build the ruleset");
/// ```
///
/// # Generic example
///
/// More generic helper handling a set of file hierarchies
/// and multiple types of error (i.e. [`RulesetError`](crate::RulesetError)
/// and [`PathFdError`](crate::PathFdError).
///
/// ```
/// use landlock::{
///     Access, AccessFs, PathBeneath, PathFd, PathFdError, RestrictionStatus, Ruleset,
///     RulesetAttr, RulesetCreatedAttr, RulesetError, ABI,
/// };
/// use thiserror::Error;
///
/// #[derive(Debug, Error)]
/// enum MyRestrictError {
///     #[error(transparent)]
///     Ruleset(#[from] RulesetError),
///     #[error(transparent)]
///     AddRule(#[from] PathFdError),
/// }
///
/// fn restrict_paths(hierarchies: &[&str]) -> Result<RestrictionStatus, MyRestrictError> {
///     // The Landlock ABI should be incremented (and tested) regularly.
///     let abi = ABI::V1;
///     let access_all = AccessFs::from_all(abi);
///     let access_read = AccessFs::from_read(abi);
///     Ok(Ruleset::default()
///         .handle_access(access_all)?
///         .create()?
///         .add_rules(
///             hierarchies
///                 .iter()
///                 .map::<Result<_, MyRestrictError>, _>(|p| {
///                     Ok(PathBeneath::new(PathFd::new(p)?, access_read))
///                 }),
///         )?
///         .restrict_self()?)
/// }
///
/// let status = restrict_paths(&["/usr", "/home"]).expect("failed to build the ruleset");
/// ```
#[derive(Debug)]
pub struct Ruleset {
    pub(crate) fs: RulesetMasks<AccessFs, Requested>,
    pub(crate) net: RulesetMasks<AccessNet, Requested>,
    pub(crate) scoped: RulesetMasks<Scope, Requested>,
    pub(crate) permissions: RulesetMasks<Permission, Requested>,
    pub(crate) compat: Compatibility,
}

impl From<Compatibility> for Ruleset {
    fn from(compat: Compatibility) -> Self {
        Ruleset {
            // Empty requests force users to explicitly configure handled accesses.
            fs: Default::default(),
            net: Default::default(),
            scoped: Default::default(),
            permissions: Default::default(),
            compat,
        }
    }
}

#[cfg(test)]
impl From<ABI> for Ruleset {
    fn from(abi: ABI) -> Self {
        Ruleset::from(Compatibility::from(abi))
    }
}

#[test]
fn ruleset_add_rule_iter() {
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .add_rule(PathBeneath::new(
                PathFd::new("/").unwrap(),
                AccessFs::ReadFile
            ))
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Fs(AddRuleError::UnhandledAccess { .. }))
    ));
}

#[test]
fn quiet_rule_requires_category_mask() {
    let ruleset = Ruleset::from(ABI::V10)
        .handle_access(AccessFs::ReadFile)
        .unwrap();
    assert!(matches!(
        RulesetCreated::new(ruleset, None)
            .add_rule(
                PathBeneath::new(PathFd::new("/").unwrap(), BitFlags::<AccessFs>::EMPTY)
                    .quiet(true)
            )
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Fs(AddRuleError::MissingQuietAccess))
    ));

    let ruleset = Ruleset::from(ABI::V10)
        .handle_access(AccessNet::BindUdp)
        .unwrap();
    assert!(matches!(
        RulesetCreated::new(ruleset, None)
            .add_rule(NetPort::new(0, BitFlags::<AccessNet>::EMPTY).quiet(true))
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Net(AddRuleError::MissingQuietAccess))
    ));
}

#[test]
fn quiet_rule_uses_effective_mask() {
    let mut ruleset = Ruleset::from(ABI::V10)
        .handle_access(AccessFs::ReadFile)
        .unwrap()
        .quiet_access(AccessFs::ReadFile)
        .unwrap();
    // Exercise effective quiet-rule compatibility without issuing a syscall.
    ruleset.compat.state = CompatState::Dummy;
    let ruleset_created = RulesetCreated::new(ruleset, None)
        .add_rule(
            PathBeneath::new(PathFd::new("/").unwrap(), BitFlags::<AccessFs>::EMPTY).quiet(true),
        )
        .unwrap();
    assert_eq!(ruleset_created.compat.state, CompatState::Dummy);

    let ruleset = Ruleset::from(ABI::V9)
        .handle_access(AccessFs::ReadFile)
        .unwrap()
        .quiet_access(AccessFs::ReadFile)
        .unwrap();
    let ruleset_created = RulesetCreated::new(ruleset, None)
        .add_rule(
            PathBeneath::new(PathFd::new("/").unwrap(), BitFlags::<AccessFs>::EMPTY).quiet(true),
        )
        .unwrap();
    assert_eq!(ruleset_created.compat.state, CompatState::Partial);

    let ruleset = Ruleset::from(ABI::V9)
        .handle_access(AccessFs::ReadFile)
        .unwrap()
        .quiet_access(AccessFs::ReadFile)
        .unwrap();
    assert!(matches!(
        RulesetCreated::new(ruleset, None)
            .set_compatibility(CompatLevel::HardRequirement)
            .add_rule(
                PathBeneath::new(PathFd::new("/").unwrap(), BitFlags::<AccessFs>::EMPTY)
                    .quiet(true)
            )
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Fs(AddRuleError::Compat(
            CompatError::QuietNotSupported
        )))
    ));

    // Models a future access right that degrades away on an ABI-v10 kernel,
    // which still supports quiet rules.  The unknown bit stands in for a
    // future enum variant while bypassing today's public compatibility check.
    let future_fs = unsafe { BitFlags::<AccessFs>::from_bits_unchecked(1 << 63) };
    let mut ruleset = Ruleset::from(ABI::V10);
    ruleset.fs.access = future_fs;
    ruleset.fs.quiet = future_fs;
    ruleset.compat.state = CompatState::Partial;
    let ruleset_created = RulesetCreated::new(ruleset, None)
        .set_compatibility(CompatLevel::HardRequirement)
        .add_rule(
            PathBeneath::new(PathFd::new("/").unwrap(), BitFlags::<AccessFs>::EMPTY).quiet(true),
        )
        .unwrap();
    assert_eq!(ruleset_created.compat.state, CompatState::Partial);

    let future_net = unsafe { BitFlags::<AccessNet>::from_bits_unchecked(1 << 63) };
    let mut ruleset = Ruleset::from(ABI::V10);
    ruleset.net.access = future_net;
    ruleset.net.quiet = future_net;
    ruleset.compat.state = CompatState::Partial;
    let ruleset_created = RulesetCreated::new(ruleset, None)
        .set_compatibility(CompatLevel::HardRequirement)
        .add_rule(NetPort::new(0, BitFlags::<AccessNet>::EMPTY).quiet(true))
        .unwrap();
    assert_eq!(ruleset_created.compat.state, CompatState::Partial);
}

impl Default for Ruleset {
    /// Returns a new `Ruleset`.
    /// This call automatically probes the running kernel to know if it supports Landlock.
    ///
    /// To be able to successfully call [`create()`](Ruleset::create),
    /// it is required to set the handled accesses with
    /// [`handle_access()`](Ruleset::handle_access).
    fn default() -> Self {
        // The API should be future-proof: one Rust program or library should have the same
        // behavior if built with an old or a newer crate (e.g. with an extended ruleset_attr
        // enum).  It should then not be possible to give an "all-possible-handled-accesses" to the
        // Ruleset builder because this value would be relative to the running kernel.
        Compatibility::new().into()
    }
}

impl Ruleset {
    fn validate_quiet_masks(&self) -> Result<(), CreateRulesetError> {
        let incompatible_fs = self.fs.incompatible_quiet();
        if !incompatible_fs.is_empty() {
            return Err(CreateRulesetError::UnhandledQuietAccessFs {
                access: self.fs.quiet,
                incompatible: incompatible_fs,
            });
        }

        let incompatible_net = self.net.incompatible_quiet();
        if !incompatible_net.is_empty() {
            return Err(CreateRulesetError::UnhandledQuietAccessNet {
                access: self.net.quiet,
                incompatible: incompatible_net,
            });
        }

        let incompatible_scoped = self.scoped.incompatible_quiet();
        if !incompatible_scoped.is_empty() {
            return Err(CreateRulesetError::UnhandledQuietScope {
                access: self.scoped.quiet,
                incompatible: incompatible_scoped,
            });
        }
        Ok(())
    }

    #[allow(clippy::new_without_default)]
    #[deprecated(note = "Use Ruleset::default() instead")]
    pub fn new() -> Self {
        Ruleset::default()
    }

    /// Attempts to create a real Landlock ruleset (if supported by the running kernel).
    /// The returned [`RulesetCreated`] is also a builder.
    ///
    /// On error, returns a wrapped [`CreateRulesetError`].
    pub fn create(mut self) -> Result<RulesetCreated, RulesetError> {
        let body = || -> Result<RulesetCreated, CreateRulesetError> {
            self.validate_quiet_masks()?;
            match self.compat.state {
                CompatState::Init => {
                    // Checks that there is at least one requested access: one
                    // call to handle_access() or scope().
                    Err(CreateRulesetError::MissingHandledAccess)
                }
                CompatState::No | CompatState::Dummy => {
                    // There is at least one requested access.
                    #[cfg(test)]
                    assert!(
                        !self.fs.access.is_empty()
                            || !self.net.access.is_empty()
                            || !self.scoped.access.is_empty()
                            || !self.permissions.access.is_empty()
                    );

                    // CompatState::No should be handled as CompatState::Dummy because it is not
                    // possible to create an actual ruleset.
                    self.compat.update(CompatState::Dummy);
                    match self.compat.level.into() {
                        CompatLevel::HardRequirement => {
                            Err(CreateRulesetError::MissingHandledAccess)
                        }
                        _ => Ok(RulesetCreated::new(self, None)),
                    }
                }
                CompatState::Full | CompatState::Partial => {
                    let abi = self.compat.abi();
                    let effective_fs = self.fs.resolve(abi);
                    let effective_net = self.net.resolve(abi);
                    let effective_scoped = self.scoped.resolve(abi);
                    let effective_permissions = self.permissions.resolve(abi);
                    // There is at least one effective handled access.
                    #[cfg(test)]
                    assert!(
                        !effective_fs.access.is_empty()
                            || !effective_net.access.is_empty()
                            || !effective_scoped.access.is_empty()
                            || !effective_permissions.access.is_empty()
                    );

                    let attr = uapi::landlock_ruleset_attr {
                        handled_access_fs: effective_fs.access.bits(),
                        handled_access_net: effective_net.access.bits(),
                        scoped: effective_scoped.access.bits(),
                        quiet_access_fs: effective_fs.quiet.bits(),
                        quiet_access_net: effective_net.quiet.bits(),
                        quiet_scoped: effective_scoped.quiet.bits(),
                        handled_permissions: effective_permissions.access.bits(),
                    };
                    match unsafe { uapi::landlock_create_ruleset(&attr, size_of_val(&attr), 0) } {
                        fd if fd >= 0 => Ok(RulesetCreated::new(
                            self,
                            Some(unsafe { OwnedFd::from_raw_fd(fd) }),
                        )),
                        _ => Err(CreateRulesetError::CreateRulesetCall {
                            source: Error::last_os_error(),
                        }),
                    }
                }
            }
        };
        Ok(body()?)
    }
}

impl OptionCompatLevelMut for Ruleset {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat.level
    }
}

impl OptionCompatLevelMut for &mut Ruleset {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat.level
    }
}

impl Compatible for Ruleset {}

impl Compatible for &mut Ruleset {}

impl AsMut<Ruleset> for Ruleset {
    fn as_mut(&mut self) -> &mut Ruleset {
        self
    }
}

// Tests unambiguous type.
#[test]
fn ruleset_as_mut() {
    let mut ruleset = Ruleset::from(ABI::Unsupported);
    let _ = ruleset.as_mut();

    let mut ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap();
    let _ = ruleset_created.as_mut();
}

pub trait RulesetAttr: Sized + AsMut<Ruleset> + Compatible {
    /// Attempts to add a set of access rights that will be supported by this ruleset.
    /// By default, all actions requiring these access rights will be denied.
    /// Consecutive calls to `handle_access()` will be interpreted as logical ORs
    /// with the previous handled accesses.
    ///
    /// On error, returns a wrapped [`HandleAccessesError`](crate::HandleAccessesError).
    /// E.g., `RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError<AccessFs>))`
    fn handle_access<T, U>(mut self, access: T) -> Result<Self, RulesetError>
    where
        T: Into<BitFlags<U>>,
        U: HandledAccess + PrivateHandledAccess,
    {
        U::ruleset_handle_access(self.as_mut(), access.into())?;
        Ok(self)
    }

    /// Selects handled access rights whose denials may be omitted from audit logs.
    ///
    /// The selected rights must also be configured with [`handle_access()`](Self::handle_access),
    /// but the two methods may be called in either order.  Filesystem and network quieting apply
    /// only to objects marked with [`Rule::quiet()`].  This is supported since Landlock ABI v10.
    ///
    /// Consecutive calls are interpreted as logical ORs.  On error, returns a wrapped
    /// [`HandleAccessesError`](crate::HandleAccessesError).
    fn quiet_access<T, U>(mut self, access: T) -> Result<Self, RulesetError>
    where
        T: Into<BitFlags<U>>,
        U: QuietAccess + PrivateQuietAccess,
    {
        U::ruleset_quiet_access(self.as_mut(), access.into())?;
        Ok(self)
    }

    /// Attempts to add a set of scopes that will be supported by this ruleset.
    /// Consecutive calls to `scope()` will be interpreted as logical ORs
    /// with the previous scopes.
    ///
    /// On error, returns a wrapped [`ScopeError`](crate::ScopeError).
    /// E.g., `RulesetError::Scope(ScopeError)`
    fn scope<T>(mut self, scope: T) -> Result<Self, RulesetError>
    where
        T: Into<BitFlags<Scope>>,
    {
        let scope = scope.into();
        let ruleset = self.as_mut();
        ruleset
            .scoped
            .request(scope, &mut ruleset.compat)
            .map_err(ScopeError::Compat)?;
        Ok(self)
    }

    /// Selects scoped accesses whose denials should be omitted from audit logs.
    ///
    /// The selected scopes must also be configured with [`scope()`](Self::scope), but the two
    /// methods may be called in either order.  Unlike filesystem and network quiet accesses,
    /// scopes do not use per-object rules.  This is supported since Landlock ABI v10.
    ///
    /// Consecutive calls are interpreted as logical ORs.  On error, returns a wrapped
    /// [`ScopeError`](crate::ScopeError).
    fn quiet_scope<T>(mut self, scope: T) -> Result<Self, RulesetError>
    where
        T: Into<BitFlags<Scope>>,
    {
        let scope = scope.into();
        let ruleset = self.as_mut();
        ruleset
            .scoped
            .request_quiet(scope, &mut ruleset.compat)
            .map_err(ScopeError::Compat)?;
        Ok(self)
    }
}

impl RulesetAttr for Ruleset {}

impl RulesetAttr for &mut Ruleset {}

#[test]
fn ruleset_attr() {
    let mut ruleset = Ruleset::from(ABI::Unsupported);
    let ruleset_ref = &mut ruleset;

    // Can pass this reference to prepare the ruleset...
    ruleset_ref
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .handle_access(AccessFs::ReadFile)
        .unwrap();

    // ...and finally create the ruleset (thanks to non-lexical lifetimes).
    ruleset
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .handle_access(AccessFs::WriteFile)
        .unwrap()
        .create()
        .unwrap();
}

#[test]
fn ruleset_created_handle_access_fs() {
    let access = make_bitflags!(AccessFs::{Execute | ReadDir});

    // Tests AccessFs::ruleset_handle_access()
    let ruleset = Ruleset::from(ABI::V1).handle_access(access).unwrap();
    assert_eq!(ruleset.fs.access, access);
    assert_eq!(ruleset.fs.resolve(ruleset.compat.abi()).access, access);

    // Tests composition (binary OR) of handled accesses.
    let ruleset = Ruleset::from(ABI::V1)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .handle_access(AccessFs::ReadDir)
        .unwrap()
        .handle_access(AccessFs::Execute)
        .unwrap();
    assert_eq!(ruleset.fs.access, access);
    assert_eq!(ruleset.fs.resolve(ruleset.compat.abi()).access, access);

    // Tests that only the required handled accesses are reported as incompatible:
    // access should not contains AccessFs::Execute.
    assert!(matches!(Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::ReadDir)
        .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError::Compat(
            CompatError::Access(AccessError::Incompatible { access })
        ))) if access == AccessFs::ReadDir
    ));
}

#[test]
fn ruleset_created_handle_access_net_tcp() {
    let access = make_bitflags!(AccessNet::{BindTcp | ConnectTcp});

    // Tests AccessNet::ruleset_handle_access() with ABI that doesn't support TCP rights.
    let ruleset = Ruleset::from(ABI::V3).handle_access(access).unwrap();
    assert_eq!(ruleset.net.access, access);
    assert_eq!(
        ruleset.net.resolve(ruleset.compat.abi()).access,
        BitFlags::<AccessNet>::EMPTY
    );

    // Tests AccessNet::ruleset_handle_access() with ABI that supports TCP rights.
    let ruleset = Ruleset::from(ABI::V4).handle_access(access).unwrap();
    assert_eq!(ruleset.net.access, access);
    assert_eq!(ruleset.net.resolve(ruleset.compat.abi()).access, access);

    // Tests composition (binary OR) of handled accesses.
    let ruleset = Ruleset::from(ABI::V4)
        .handle_access(AccessNet::BindTcp)
        .unwrap()
        .handle_access(AccessNet::ConnectTcp)
        .unwrap()
        .handle_access(AccessNet::BindTcp)
        .unwrap();
    assert_eq!(ruleset.net.access, access);
    assert_eq!(ruleset.net.resolve(ruleset.compat.abi()).access, access);

    // Tests that only the required handled accesses are reported as incompatible:
    // access should not contains AccessNet::BindTcp.
    assert!(matches!(Ruleset::from(ABI::Unsupported)
        .handle_access(AccessNet::BindTcp)
        .unwrap()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessNet::ConnectTcp)
        .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Net(HandleAccessError::Compat(
            CompatError::Access(AccessError::Incompatible { access })
        ))) if access == AccessNet::ConnectTcp
    ));
}

#[test]
fn ruleset_created_handle_access_permission() {
    let access = make_bitflags!(Permission::{NamespaceUse | CapabilityUse});

    // Tests Permission::ruleset_handle_access() with ABI that doesn't support permissions.
    let ruleset = Ruleset::from(ABI::V11).handle_access(access).unwrap();
    assert_eq!(ruleset.permissions.access, access);
    assert_eq!(
        ruleset.permissions.resolve(ruleset.compat.abi()).access,
        BitFlags::<Permission>::EMPTY
    );

    // Tests composition (binary OR) of handled permissions, with ABI that supports them.
    let ruleset = Ruleset::from(ABI::V12)
        .handle_access(Permission::NamespaceUse)
        .unwrap()
        .handle_access(Permission::CapabilityUse)
        .unwrap()
        .handle_access(Permission::NamespaceUse)
        .unwrap();
    assert_eq!(ruleset.permissions.access, access);
    assert_eq!(
        ruleset.permissions.resolve(ruleset.compat.abi()).access,
        access
    );

    // Tests that only the required handled permissions are reported as incompatible.
    assert!(matches!(Ruleset::from(ABI::V11)
        .handle_access(Permission::NamespaceUse)
        .unwrap()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(Permission::CapabilityUse)
        .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Permission(HandleAccessError::Compat(
            CompatError::Access(AccessError::Incompatible { access })
        ))) if access == Permission::CapabilityUse
    ));
}

#[test]
fn ruleset_created_scope() {
    let scopes = make_bitflags!(Scope::{AbstractUnixSocket | Signal});

    // Tests Ruleset::scope() with ABI that doesn't support scopes.
    let ruleset = Ruleset::from(ABI::V5).scope(scopes).unwrap();
    assert_eq!(ruleset.scoped.access, scopes);
    assert_eq!(
        ruleset.scoped.resolve(ruleset.compat.abi()).access,
        BitFlags::<Scope>::EMPTY
    );

    // Tests Ruleset::scope() with ABI that supports scopes.
    let ruleset = Ruleset::from(ABI::V6).scope(scopes).unwrap();
    assert_eq!(ruleset.scoped.access, scopes);
    assert_eq!(ruleset.scoped.resolve(ruleset.compat.abi()).access, scopes);

    // Tests composition (binary OR) of scopes.
    let ruleset = Ruleset::from(ABI::V6)
        .scope(Scope::AbstractUnixSocket)
        .unwrap()
        .scope(Scope::Signal)
        .unwrap()
        .scope(Scope::AbstractUnixSocket)
        .unwrap();
    assert_eq!(ruleset.scoped.access, scopes);
    assert_eq!(ruleset.scoped.resolve(ruleset.compat.abi()).access, scopes);

    // Tests that only the required scopes are reported as incompatible:
    // scope should not contain Scope::AbstractUnixSocket.
    assert!(matches!(Ruleset::from(ABI::Unsupported)
        .scope(Scope::AbstractUnixSocket)
        .unwrap()
        .set_compatibility(CompatLevel::HardRequirement)
        .scope(Scope::Signal)
        .unwrap_err(),
        RulesetError::Scope(ScopeError::Compat(
            CompatError::Access(AccessError::Incompatible { access })
        )) if access == Scope::Signal
    ));
}

#[test]
fn ruleset_quiet_masks() {
    let ruleset = Ruleset::from(ABI::V10)
        .quiet_access(AccessFs::ReadFile)
        .unwrap()
        .handle_access(AccessFs::ReadFile | AccessFs::WriteFile)
        .unwrap()
        .quiet_access(AccessNet::BindUdp)
        .unwrap()
        .handle_access(AccessNet::BindUdp)
        .unwrap()
        .quiet_scope(Scope::Signal)
        .unwrap()
        .scope(Scope::Signal)
        .unwrap();
    assert_eq!(ruleset.fs.quiet, AccessFs::ReadFile);
    assert_eq!(ruleset.fs.resolve(ABI::V10).quiet, AccessFs::ReadFile);
    assert_eq!(ruleset.net.quiet, AccessNet::BindUdp);
    assert_eq!(ruleset.net.resolve(ABI::V10).quiet, AccessNet::BindUdp);
    assert_eq!(ruleset.scoped.quiet, Scope::Signal);
    assert_eq!(ruleset.scoped.resolve(ABI::V10).quiet, Scope::Signal);
    ruleset.validate_quiet_masks().unwrap();
    let ruleset_created = RulesetCreated::new(ruleset, None).try_clone().unwrap();
    assert_eq!(ruleset_created.fs.quiet, AccessFs::ReadFile);
    assert_eq!(
        ruleset_created.fs.resolve(ABI::V10).quiet,
        AccessFs::ReadFile
    );
    assert_eq!(ruleset_created.net.quiet, AccessNet::BindUdp);
    assert_eq!(
        ruleset_created.net.resolve(ABI::V10).quiet,
        AccessNet::BindUdp
    );

    let ruleset = Ruleset::from(ABI::V9)
        .handle_access(AccessFs::ReadFile)
        .unwrap()
        .quiet_access(AccessFs::ReadFile)
        .unwrap();
    assert_eq!(ruleset.fs.quiet, AccessFs::ReadFile);
    assert_eq!(ruleset.fs.resolve(ABI::V9).quiet, BitFlags::EMPTY);
    assert_eq!(ruleset.compat.state, CompatState::Partial);

    let ruleset = Ruleset::from(ABI::V9)
        .handle_access(AccessFs::ReadFile)
        .unwrap()
        .set_compatibility(CompatLevel::SoftRequirement)
        .quiet_access(AccessFs::ReadFile)
        .unwrap();
    assert_eq!(ruleset.compat.state, CompatState::Dummy);

    assert!(matches!(
        Ruleset::from(ABI::V9)
            .handle_access(AccessFs::ReadFile)
            .unwrap()
            .set_compatibility(CompatLevel::HardRequirement)
            .quiet_access(AccessFs::ReadFile)
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError::Compat(
            CompatError::QuietNotSupported
        )))
    ));

    assert!(matches!(
        Ruleset::from(ABI::V9)
            .handle_access(AccessNet::BindTcp)
            .unwrap()
            .set_compatibility(CompatLevel::HardRequirement)
            .quiet_access(AccessNet::BindTcp)
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Net(HandleAccessError::Compat(
            CompatError::QuietNotSupported
        )))
    ));

    assert!(matches!(
        Ruleset::from(ABI::V9)
            .scope(Scope::Signal)
            .unwrap()
            .set_compatibility(CompatLevel::HardRequirement)
            .quiet_scope(Scope::Signal)
            .unwrap_err(),
        RulesetError::Scope(ScopeError::Compat(CompatError::QuietNotSupported))
    ));

    assert!(matches!(
        Ruleset::from(ABI::V10)
            .quiet_access(BitFlags::<AccessFs>::EMPTY)
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError::Compat(
            CompatError::Access(AccessError::Empty)
        )))
    ));
    assert!(matches!(
        Ruleset::from(ABI::V10)
            .quiet_scope(BitFlags::<Scope>::EMPTY)
            .unwrap_err(),
        RulesetError::Scope(ScopeError::Compat(CompatError::Access(AccessError::Empty)))
    ));
}

#[test]
fn quiet_mask_validation() {
    let access_fs = AccessFs::ReadFile | AccessFs::WriteFile;
    assert!(matches!(
        Ruleset::from(ABI::V10)
            .handle_access(AccessFs::ReadFile)
            .unwrap()
            .quiet_access(access_fs)
            .unwrap()
            .create()
            .unwrap_err(),
        RulesetError::CreateRuleset(CreateRulesetError::UnhandledQuietAccessFs {
            access,
            incompatible,
        }) if access == access_fs && incompatible == AccessFs::WriteFile
    ));

    let access_net = AccessNet::BindTcp | AccessNet::BindUdp;
    assert!(matches!(
        Ruleset::from(ABI::V10)
            .handle_access(AccessNet::BindTcp)
            .unwrap()
            .quiet_access(access_net)
            .unwrap()
            .create()
            .unwrap_err(),
        RulesetError::CreateRuleset(CreateRulesetError::UnhandledQuietAccessNet {
            access,
            incompatible,
        }) if access == access_net && incompatible == AccessNet::BindUdp
    ));

    let scopes = Scope::AbstractUnixSocket | Scope::Signal;
    assert!(matches!(
        Ruleset::from(ABI::V10)
            .scope(Scope::Signal)
            .unwrap()
            .quiet_scope(scopes)
            .unwrap()
            .create()
            .unwrap_err(),
        RulesetError::CreateRuleset(CreateRulesetError::UnhandledQuietScope {
            access,
            incompatible,
        }) if access == scopes && incompatible == Scope::AbstractUnixSocket
    ));
}

#[test]
fn ruleset_created_fs_net_scope() {
    let access_fs = make_bitflags!(AccessFs::{Execute | ReadDir});
    let access_net = make_bitflags!(AccessNet::{BindTcp | ConnectTcp});
    let scopes = make_bitflags!(Scope::{AbstractUnixSocket | Signal});

    // Tests composition (binary OR) of handled accesses.
    let ruleset = Ruleset::from(ABI::V5)
        .handle_access(access_fs)
        .unwrap()
        .scope(scopes)
        .unwrap()
        .handle_access(access_net)
        .unwrap();
    assert_eq!(ruleset.fs.access, access_fs);
    assert_eq!(ruleset.fs.resolve(ruleset.compat.abi()).access, access_fs);
    assert_eq!(ruleset.net.access, access_net);
    assert_eq!(ruleset.net.resolve(ruleset.compat.abi()).access, access_net);
    assert_eq!(ruleset.scoped.access, scopes);
    assert_eq!(
        ruleset.scoped.resolve(ruleset.compat.abi()).access,
        BitFlags::<Scope>::EMPTY
    );

    // Tests composition (binary OR) of handled accesses and scopes.
    let ruleset = Ruleset::from(ABI::V6)
        .handle_access(access_fs)
        .unwrap()
        .scope(scopes)
        .unwrap()
        .handle_access(access_net)
        .unwrap();
    assert_eq!(ruleset.fs.access, access_fs);
    assert_eq!(ruleset.fs.resolve(ruleset.compat.abi()).access, access_fs);
    assert_eq!(ruleset.net.access, access_net);
    assert_eq!(ruleset.net.resolve(ruleset.compat.abi()).access, access_net);
    assert_eq!(ruleset.scoped.access, scopes);
    assert_eq!(ruleset.scoped.resolve(ruleset.compat.abi()).access, scopes);
}

#[test]
fn ruleset_created_log_flags() {
    let all_raw = uapi::LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
        | uapi::LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
        | uapi::LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF;

    // Tests log flags with BestEffort on unsupported ABI: flags are requested but not applied.
    let ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap()
        .log_same_exec(false)
        .unwrap()
        .log_new_exec(true)
        .unwrap()
        .log_subdomains(false)
        .unwrap();
    assert_eq!(ruleset_created.requested_restrict_self_flags, all_raw);
    assert_eq!(ruleset_created.actual_restrict_self_flags, 0);

    // Tests that calling with default values is a no-op.
    let ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap()
        .log_same_exec(true)
        .unwrap()
        .log_new_exec(false)
        .unwrap()
        .log_subdomains(true)
        .unwrap();
    assert_eq!(ruleset_created.requested_restrict_self_flags, 0);
    assert_eq!(ruleset_created.actual_restrict_self_flags, 0);

    // Tests SoftRequirement on unsupported ABI: flag silently dropped, state becomes Dummy.
    let ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap()
        .set_compatibility(CompatLevel::SoftRequirement)
        .log_same_exec(false)
        .unwrap();
    assert_eq!(
        ruleset_created.requested_restrict_self_flags,
        uapi::LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
    );
    assert_eq!(ruleset_created.actual_restrict_self_flags, 0);

    // Default values with HardRequirement on unsupported ABI: no-ops bypass compat entirely.
    Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap()
        .set_compatibility(CompatLevel::HardRequirement)
        .log_same_exec(true)
        .unwrap()
        .log_new_exec(false)
        .unwrap()
        .log_subdomains(true)
        .unwrap();

    // Tests HardRequirement error for unsupported log flags.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .set_compatibility(CompatLevel::HardRequirement)
            .log_same_exec(false)
            .unwrap_err(),
        RulesetError::RestrictSelfFlags(SyscallFlagError::NotSupported {
            flag: RestrictSelfFlag::LogSameExec,
            set: false,
        })
    ));
}

#[test]
fn ruleset_created_all_threads() {
    // Uses ABI::Unsupported throughout so create() does not call the real
    // landlock_create_ruleset() syscall.  The "flag applied" path on a
    // supported ABI is covered by the RestrictSelf mock test and the forked
    // integration test.

    // all_threads(true) requested but dropped by BestEffort on an unsupported
    // ABI: only the calling thread would be restricted.
    let ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap()
        .all_threads(true)
        .unwrap();
    assert_eq!(
        ruleset_created.requested_restrict_self_flags,
        uapi::LANDLOCK_RESTRICT_SELF_TSYNC
    );
    assert_eq!(ruleset_created.actual_restrict_self_flags, 0);

    // all_threads(false) is the default: a no-op that bypasses the compat
    // check, so it never errors even under HardRequirement on an unsupported
    // ABI.
    let ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap()
        .set_compatibility(CompatLevel::HardRequirement)
        .all_threads(false)
        .unwrap();
    assert_eq!(ruleset_created.requested_restrict_self_flags, 0);
    assert_eq!(ruleset_created.actual_restrict_self_flags, 0);

    // HardRequirement errors when all_threads(true) is unsupported.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .set_compatibility(CompatLevel::HardRequirement)
            .all_threads(true)
            .unwrap_err(),
        RulesetError::RestrictSelfFlags(SyscallFlagError::NotSupported {
            flag: RestrictSelfFlag::AllThreads,
            set: true,
        })
    ));
}

impl OptionCompatLevelMut for RulesetCreated {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat.level
    }
}

impl OptionCompatLevelMut for &mut RulesetCreated {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat.level
    }
}

impl Compatible for RulesetCreated {}

impl Compatible for &mut RulesetCreated {}

impl RestrictSelfFlagsState for RulesetCreated {
    fn try_set_flag(&mut self, flag: RestrictSelfFlag, set: bool) -> Result<(), RulesetError> {
        let raw_bit = flag.raw_bit();
        // Last-call-wins: requested tracks non-default user intent, actual
        // tracks the bit that will be passed to the kernel.
        //
        // requested_restrict_self_flags is updated unconditionally; the
        // actual bitmask is updated only if try_compat succeeds.  On
        // HardRequirement + unsupported, try_compat returns Err and
        // requested_restrict_self_flags is left in a "user requested this"
        // state; the builder is consumed by `?` on error so this
        // inconsistency is not observable.
        if set == flag.default_value() {
            self.requested_restrict_self_flags &= !raw_bit;
        } else {
            self.requested_restrict_self_flags |= raw_bit;
        }
        if flag.try_compat(set, &mut self.compat)? {
            self.actual_restrict_self_flags |= raw_bit;
        } else {
            self.actual_restrict_self_flags &= !raw_bit;
        }
        Ok(())
    }
}

impl RestrictSelfFlagsState for &mut RulesetCreated {
    fn try_set_flag(&mut self, flag: RestrictSelfFlag, set: bool) -> Result<(), RulesetError> {
        (**self).try_set_flag(flag, set)
    }
}

impl RestrictSelfAttr for RulesetCreated {}
impl RestrictSelfAttr for &mut RulesetCreated {}

pub trait RulesetCreatedAttr:
    Sized + AsMut<RulesetCreated> + Compatible + RestrictSelfAttr
{
    /// Attempts to add a new rule to the ruleset.
    ///
    /// On error, returns a wrapped [`AddRulesError`].
    fn add_rule<T, U>(mut self, mut rule: T) -> Result<Self, RulesetError>
    where
        T: Rule<U>,
        U: HandledAccess + PrivateHandledAccess,
    {
        let body = || -> Result<Self, AddRulesError> {
            let self_ref = self.as_mut();
            rule.check_consistency(self_ref)?;
            let abi = self_ref.compat.abi();
            let quiet_compatibility = if RulesetMasks::<U, Requested>::supports_quiet(abi) {
                if U::ruleset_has_effective_quiet_access(self_ref, abi) {
                    QuietRuleCompatibility::SupportedEffective
                } else {
                    QuietRuleCompatibility::SupportedIneffective
                }
            } else {
                QuietRuleCompatibility::Unsupported
            };
            rule.set_quiet_compatibility(quiet_compatibility);
            let mut compat_rule = match rule
                .try_compat(abi, self_ref.compat.level, &mut self_ref.compat.state)
                .map_err(AddRuleError::Compat)?
            {
                Some(r) => r,
                None => return Ok(self),
            };
            match self_ref.compat.state {
                CompatState::Init | CompatState::No | CompatState::Dummy => Ok(self),
                CompatState::Full | CompatState::Partial => {
                    #[cfg(test)]
                    assert!(self_ref.fd.is_some());
                    let fd = self_ref.fd.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
                    match unsafe {
                        uapi::landlock_add_rule(
                            fd,
                            T::TYPE_ID,
                            compat_rule.as_ptr(),
                            compat_rule.add_rule_flags(),
                        )
                    } {
                        0 => Ok(self),
                        _ => Err(AddRuleError::<U>::AddRuleCall {
                            source: Error::last_os_error(),
                        }
                        .into()),
                    }
                }
            }
        };
        Ok(body()?)
    }

    /// Attempts to add a set of new rules to the ruleset.
    ///
    /// On error, returns a (double) wrapped [`AddRulesError`].
    ///
    /// # Example
    ///
    /// Create a custom iterator to read paths from environment variable.
    ///
    /// ```
    /// use landlock::{
    ///     Access, AccessFs, BitFlags, PathBeneath, PathFd, PathFdError, RestrictionStatus, Ruleset,
    ///     RulesetAttr, RulesetCreatedAttr, RulesetError, ABI,
    /// };
    /// use std::env;
    /// use std::ffi::OsStr;
    /// use std::os::unix::ffi::{OsStrExt, OsStringExt};
    /// use thiserror::Error;
    ///
    /// #[derive(Debug, Error)]
    /// enum PathEnvError<'a> {
    ///     #[error(transparent)]
    ///     Ruleset(#[from] RulesetError),
    ///     #[error(transparent)]
    ///     AddRuleIter(#[from] PathFdError),
    ///     #[error("missing environment variable {0}")]
    ///     MissingVar(&'a str),
    /// }
    ///
    /// struct PathEnv {
    ///     paths: Vec<u8>,
    ///     access: BitFlags<AccessFs>,
    /// }
    ///
    /// impl PathEnv {
    ///     // env_var is the name of an environment variable
    ///     // containing paths requested to be allowed.
    ///     // Paths are separated with ":", e.g. "/bin:/lib:/usr:/proc".
    ///     // In case an empty string is provided,
    ///     // no restrictions are applied.
    ///     // `access` is the set of access rights allowed for each of the parsed paths.
    ///     fn new<'a>(
    ///         env_var: &'a str, access: BitFlags<AccessFs>
    ///     ) -> Result<Self, PathEnvError<'a>> {
    ///         Ok(Self {
    ///             paths: env::var_os(env_var)
    ///                 .ok_or(PathEnvError::MissingVar(env_var))?
    ///                 .into_vec(),
    ///             access,
    ///         })
    ///     }
    ///
    ///     fn iter(
    ///         &self,
    ///     ) -> impl Iterator<Item = Result<PathBeneath<PathFd>, PathEnvError<'static>>> + '_ {
    ///         let is_empty = self.paths.is_empty();
    ///         self.paths
    ///             .split(|b| *b == b':')
    ///             // Skips the first empty element from of an empty string.
    ///             .skip_while(move |_| is_empty)
    ///             .map(OsStr::from_bytes)
    ///             .map(move |path|
    ///                 Ok(PathBeneath::new(PathFd::new(path)?, self.access)))
    ///     }
    /// }
    ///
    /// fn restrict_env() -> Result<RestrictionStatus, PathEnvError<'static>> {
    ///     Ok(Ruleset::default()
    ///         .handle_access(AccessFs::from_all(ABI::V1))?
    ///         .create()?
    ///         // In the shell: export EXECUTABLE_PATH="/usr:/bin:/sbin"
    ///         .add_rules(PathEnv::new("EXECUTABLE_PATH", AccessFs::Execute.into())?.iter())?
    ///         .restrict_self()?)
    /// }
    /// ```
    fn add_rules<I, T, U, E>(mut self, rules: I) -> Result<Self, E>
    where
        I: IntoIterator<Item = Result<T, E>>,
        T: Rule<U>,
        U: HandledAccess + PrivateHandledAccess,
        E: From<RulesetError>,
    {
        for rule in rules {
            self = self.add_rule(rule?)?;
        }
        Ok(self)
    }

    /// Configures the ruleset to set the `no_new_privs` attribute of the calling thread
    /// in [`restrict_self()`](RulesetCreated::restrict_self).  Enabled by default.
    ///
    /// With Landlock [ABI v11](crate::ABI::V11) or later and a ruleset to enforce, the kernel sets
    /// `no_new_privs` as part of the enforcement (`LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS`), and
    /// leaves it unchanged if the enforcement fails.  Otherwise, `prctl(2)` is called with the
    /// `PR_SET_NO_NEW_PRIVS` command before the enforcement, if any.
    ///
    /// This request is never ignored, even if an error was encountered on a [`Ruleset`] or
    /// [`RulesetCreated`] method call while [`CompatLevel::SoftRequirement`] was set.
    fn no_new_privs(mut self, yes: bool) -> Self {
        <Self as AsMut<RulesetCreated>>::as_mut(&mut self).no_new_privs = yes;
        self
    }

    /// Alias for [`no_new_privs()`](Self::no_new_privs).
    #[deprecated(note = "Use no_new_privs() instead.")]
    fn set_no_new_privs(self, yes: bool) -> Self {
        self.no_new_privs(yes)
    }

    /// Controls logging of denied accesses for the creating thread and its children
    /// running the same executable (before `execve(2)`).
    /// Logging is **enabled** by default.  See
    /// [kernel documentation](https://docs.kernel.org/userspace-api/landlock.html#enforcing-a-ruleset).
    ///
    /// Calling with `false` sets the `LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF` flag.
    /// Calling with `true` is a no-op (the default behavior).
    ///
    /// This setter only applies when restricting with a domain.
    ///
    /// On error, returns a wrapped
    /// [`SyscallFlagError<RestrictSelfFlag>`](crate::SyscallFlagError).
    fn log_same_exec(mut self, set: bool) -> Result<Self, RulesetError> {
        self.try_set_flag(RestrictSelfFlag::LogSameExec, set)?;
        Ok(self)
    }

    /// Controls logging of denied accesses after an `execve(2)` call.
    /// Logging is **disabled** by default.  See
    /// [kernel documentation](https://docs.kernel.org/userspace-api/landlock.html#enforcing-a-ruleset).
    ///
    /// Calling with `true` sets the `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` flag.
    /// Calling with `false` is a no-op (the default behavior).
    ///
    /// This setter only applies when restricting with a domain.
    ///
    /// On error, returns a wrapped
    /// [`SyscallFlagError<RestrictSelfFlag>`](crate::SyscallFlagError).
    fn log_new_exec(mut self, set: bool) -> Result<Self, RulesetError> {
        self.try_set_flag(RestrictSelfFlag::LogNewExec, set)?;
        Ok(self)
    }
}

/// Ruleset created with [`Ruleset::create()`].
#[derive(Debug)]
pub struct RulesetCreated {
    fd: Option<OwnedFd>,
    no_new_privs: bool,
    pub(crate) fs: RulesetMasks<AccessFs, Requested>,
    pub(crate) net: RulesetMasks<AccessNet, Requested>,
    pub(crate) permissions: RulesetMasks<Permission, Requested>,
    requested_restrict_self_flags: u32,
    actual_restrict_self_flags: u32,
    compat: Compatibility,
}

impl RulesetCreated {
    pub(crate) fn new(ruleset: Ruleset, fd: Option<OwnedFd>) -> Self {
        // The compatibility state is initialized by Ruleset::create().
        #[cfg(test)]
        {
            assert!(!matches!(ruleset.compat.state, CompatState::Init));
            assert!(ruleset.fs.access.contains(ruleset.fs.quiet));
            assert!(ruleset.net.access.contains(ruleset.net.quiet));
        }

        RulesetCreated {
            fd,
            no_new_privs: true,
            fs: ruleset.fs,
            net: ruleset.net,
            permissions: ruleset.permissions,
            requested_restrict_self_flags: 0,
            actual_restrict_self_flags: 0,
            compat: ruleset.compat,
        }
    }

    /// Checks if `landlock_restrict_self()` can set `no_new_privs` by itself.
    ///
    /// The kernel only accepts this flag with a ruleset, so it cannot replace `prctl(2)` when
    /// there is nothing to enforce.
    fn use_no_new_privs_flag(&self) -> bool {
        self.no_new_privs
            && self.compat.abi() >= ABI::V11
            && matches!(self.compat.state, CompatState::Full | CompatState::Partial)
    }

    /// Attempts to restrict the calling thread with the ruleset
    /// according to the best-effort configuration
    /// (see [`RulesetCreated::set_compatibility()`] and [`CompatLevel::BestEffort`]).
    /// Also sets `no_new_privs` according to the ruleset configuration
    /// (see [`RulesetCreatedAttr::no_new_privs()`]).
    ///
    /// On error, returns a wrapped [`RestrictSelfError`].  `no_new_privs` may then be set or not,
    /// according to the running kernel: a caller that continues without a sandbox but still
    /// needs this attribute must set it.
    pub fn restrict_self(mut self) -> Result<RestrictionStatus, RulesetError> {
        let mut body = || -> Result<RestrictionStatus, RestrictSelfError> {
            // Enforce no_new_privs even if something failed with SoftRequirement. The rationale is
            // that no_new_privs should not be an issue on its own if it is not explicitly
            // deactivated.
            let mut flags = self.actual_restrict_self_flags;
            let enforced_nnp = if self.use_no_new_privs_flag() {
                flags |= uapi::LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS;
                true
            } else if self.no_new_privs {
                try_set_no_new_privs(&mut self.compat)?
            } else {
                false
            };

            let raw = self.actual_restrict_self_flags;
            let log_same_exec = RestrictSelfFlag::LogSameExec.is_set(raw);
            let log_new_exec = RestrictSelfFlag::LogNewExec.is_set(raw);
            let log_subdomains = RestrictSelfFlag::LogSubdomains.is_set(raw);
            let all_threads = RestrictSelfFlag::AllThreads.is_set(raw);

            match self.compat.state {
                CompatState::Init | CompatState::No | CompatState::Dummy => Ok(RestrictionStatus {
                    ruleset: self.compat.state.into(),
                    landlock: self.compat.status(),
                    no_new_privs: enforced_nnp,
                    log_same_exec,
                    log_new_exec,
                    log_subdomains,
                    all_threads,
                }),
                CompatState::Full | CompatState::Partial => {
                    #[cfg(test)]
                    assert!(self.fd.is_some());
                    // Does not consume ruleset FD, which will be automatically closed after this block.
                    let fd = self.fd.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
                    match unsafe { uapi::landlock_restrict_self(fd, flags) } {
                        0 => {
                            self.compat.update(CompatState::Full);
                            Ok(RestrictionStatus {
                                ruleset: self.compat.state.into(),
                                landlock: self.compat.status(),
                                no_new_privs: enforced_nnp,
                                log_same_exec,
                                log_new_exec,
                                log_subdomains,
                                all_threads,
                            })
                        }
                        // TODO: match specific Landlock restrict self errors
                        _ => Err(RestrictSelfError::RestrictSelfCall {
                            source: Error::last_os_error(),
                        }),
                    }
                }
            }
        };
        Ok(body()?)
    }

    /// Creates a new `RulesetCreated` instance by duplicating the underlying file descriptor.
    /// Rule modification will affect both `RulesetCreated` instances simultaneously.
    ///
    /// On error, returns [`std::io::Error`].
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(RulesetCreated {
            fd: self.fd.as_ref().map(|f| f.try_clone()).transpose()?,
            no_new_privs: self.no_new_privs,
            fs: self.fs,
            net: self.net,
            permissions: self.permissions,
            requested_restrict_self_flags: self.requested_restrict_self_flags,
            actual_restrict_self_flags: self.actual_restrict_self_flags,
            compat: self.compat,
        })
    }
}

impl From<RulesetCreated> for Option<OwnedFd> {
    fn from(ruleset: RulesetCreated) -> Self {
        ruleset.fd
    }
}

#[test]
fn ruleset_created_no_new_privs_flag() {
    fn use_flag(abi: ABI, state: CompatState, no_new_privs: bool) -> bool {
        let ruleset = Ruleset::from(abi).handle_access(AccessFs::Execute).unwrap();
        let mut ruleset_created = RulesetCreated::new(ruleset, None).no_new_privs(no_new_privs);
        ruleset_created.compat.state = state;
        ruleset_created.use_no_new_privs_flag()
    }

    // Only since ABI v11, with a ruleset to enforce, and if no_new_privs is requested.
    assert!(!use_flag(ABI::V10, CompatState::Full, true));
    assert!(use_flag(ABI::V11, CompatState::Full, true));
    assert!(use_flag(ABI::V11, CompatState::Partial, true));
    assert!(!use_flag(ABI::V11, CompatState::No, true));
    assert!(!use_flag(ABI::V11, CompatState::Dummy, true));
    assert!(!use_flag(ABI::V11, CompatState::Full, false));
}

#[test]
fn ruleset_created_no_new_privs() {
    use crate::compat::TEST_ABI;

    fn get_no_new_privs() -> bool {
        match unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } {
            0 => false,
            1 => true,
            _ => panic!("{}", Error::last_os_error()),
        }
    }

    // no_new_privs is a thread attribute that cannot be unset, hence the dedicated threads.
    fn on_new_thread<F>(check: F)
    where
        F: FnOnce() + Send + 'static,
    {
        std::thread::spawn(check).join().unwrap();
    }

    // Fails to enforce a file descriptor that is not a ruleset.
    fn enforce_not_a_ruleset(ruleset: Ruleset, state: CompatState) {
        let ruleset = ruleset.handle_access(AccessFs::Execute).unwrap();
        let not_a_ruleset = std::fs::File::open("/dev/null").unwrap().into();
        let mut ruleset_created = RulesetCreated::new(ruleset, Some(not_a_ruleset));
        ruleset_created.compat.state = state;
        assert!(matches!(
            ruleset_created.restrict_self().unwrap_err(),
            RulesetError::RestrictSelf(RestrictSelfError::RestrictSelfCall { source })
                if source.raw_os_error() == Some(libc::EBADFD)
        ));
    }

    // A new thread inherits no_new_privs.  If the test runner already has it (e.g. in a
    // container), only the returned statuses and errors tell what restrict_self() did.
    let inherited = get_no_new_privs();
    if inherited {
        eprintln!(
            "ruleset_created_no_new_privs: no_new_privs already set, only checking returned values"
        );
    }

    // Successful enforcement, or nothing to enforce if Landlock is not supported.
    on_new_thread(|| {
        let status = Ruleset::default()
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .restrict_self()
            .unwrap();
        assert!(status.no_new_privs);
        assert!(get_no_new_privs());
    });

    // Nothing to enforce, whatever the running kernel supports.
    on_new_thread(|| {
        let status = Ruleset::default()
            .handle_access(AccessFs::Execute)
            .unwrap()
            .set_compatibility(CompatLevel::SoftRequirement)
            .create()
            .map(|mut ruleset| {
                ruleset.compat.update(CompatState::Dummy);
                ruleset
            })
            .unwrap()
            .restrict_self()
            .unwrap();
        assert_eq!(status.ruleset, RulesetStatus::NotEnforced);
        assert!(status.no_new_privs);
        assert!(get_no_new_privs());
    });

    // Opt-out: the enforcement then depends on CAP_SYS_ADMIN, or on an inherited no_new_privs.
    on_new_thread(move || {
        let ret = Ruleset::default()
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .no_new_privs(false)
            .restrict_self();
        match ret {
            Ok(status) => assert!(!status.no_new_privs),
            Err(error) => {
                assert!(!inherited);
                assert_eq!(*Errno::from(error), libc::EPERM);
            }
        }
        assert_eq!(get_no_new_privs(), inherited);
    });

    // Failed enforcement: no_new_privs is only left unset if the kernel handles it.
    if *TEST_ABI != ABI::Unsupported {
        for state in [CompatState::Full, CompatState::Partial] {
            on_new_thread(move || {
                enforce_not_a_ruleset(Ruleset::default(), state);
                assert_eq!(get_no_new_privs(), inherited || *TEST_ABI < ABI::V11);
            });

            // The kernel cannot handle it for an ABI without LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS,
            // whatever the running kernel supports.
            on_new_thread(move || {
                enforce_not_a_ruleset(Ruleset::from(ABI::V10), state);
                assert!(get_no_new_privs());
            });
        }
    }
}

#[test]
fn ruleset_created_ownedfd_none() {
    let ruleset = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap();
    let fd: Option<OwnedFd> = ruleset.into();
    assert!(fd.is_none());
}

impl AsMut<RulesetCreated> for RulesetCreated {
    fn as_mut(&mut self) -> &mut RulesetCreated {
        self
    }
}

impl RulesetCreatedAttr for RulesetCreated {}

impl RulesetCreatedAttr for &mut RulesetCreated {}

#[test]
fn ruleset_created_attr() {
    let mut ruleset_created = Ruleset::from(ABI::Unsupported)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .create()
        .unwrap();
    let ruleset_created_ref = &mut ruleset_created;

    // Can pass this reference to populate the ruleset...
    ruleset_created_ref
        .set_compatibility(CompatLevel::BestEffort)
        .add_rule(PathBeneath::new(
            PathFd::new("/usr").unwrap(),
            AccessFs::Execute,
        ))
        .unwrap()
        .add_rule(PathBeneath::new(
            PathFd::new("/etc").unwrap(),
            AccessFs::Execute,
        ))
        .unwrap();

    // ...and finally restrict with the last rules (thanks to non-lexical lifetimes).
    assert_eq!(
        ruleset_created
            .set_compatibility(CompatLevel::BestEffort)
            .add_rule(PathBeneath::new(
                PathFd::new("/tmp").unwrap(),
                AccessFs::Execute,
            ))
            .unwrap()
            .add_rule(PathBeneath::new(
                PathFd::new("/var").unwrap(),
                AccessFs::Execute,
            ))
            .unwrap()
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::NotImplemented,
            no_new_privs: true,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );
}

#[test]
fn ruleset_compat_dummy() {
    for level in [CompatLevel::BestEffort, CompatLevel::SoftRequirement] {
        println!("level: {:?}", level);

        // ABI:Unsupported does not support AccessFs::Execute.
        let ruleset = Ruleset::from(ABI::Unsupported);
        assert_eq!(ruleset.compat.state, CompatState::Init);

        let ruleset = ruleset.set_compatibility(level);
        assert_eq!(ruleset.compat.state, CompatState::Init);

        let ruleset = ruleset.handle_access(AccessFs::Execute).unwrap();
        assert_eq!(
            ruleset.compat.state,
            match level {
                CompatLevel::BestEffort => CompatState::No,
                CompatLevel::SoftRequirement => CompatState::Dummy,
                _ => unreachable!(),
            }
        );

        let ruleset_created = ruleset.create().unwrap();
        // Because the compatibility state was either No or Dummy, calling create() updates it to
        // Dummy.
        assert_eq!(ruleset_created.compat.state, CompatState::Dummy);

        let ruleset_created = ruleset_created
            .add_rule(PathBeneath::new(
                PathFd::new("/usr").unwrap(),
                AccessFs::Execute,
            ))
            .unwrap();
        assert_eq!(ruleset_created.compat.state, CompatState::Dummy);
    }
}

#[test]
fn ruleset_compat_partial() {
    // CompatLevel::BestEffort
    let ruleset = Ruleset::from(ABI::V1);
    assert_eq!(ruleset.compat.state, CompatState::Init);

    // ABI::V1 does not support AccessFs::Refer.
    let ruleset = ruleset.handle_access(AccessFs::Refer).unwrap();
    assert_eq!(ruleset.compat.state, CompatState::No);

    let ruleset = ruleset.handle_access(AccessFs::Execute).unwrap();
    assert_eq!(ruleset.compat.state, CompatState::Partial);

    // Requesting to handle another unsupported handled access does not change anything.
    let ruleset = ruleset.handle_access(AccessFs::Refer).unwrap();
    assert_eq!(ruleset.compat.state, CompatState::Partial);
}

#[test]
fn ruleset_unsupported() {
    assert_eq!(
        Ruleset::from(ABI::Unsupported)
            // BestEffort for Ruleset.
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::NotImplemented,
            // With BestEffort, no_new_privs is still enabled.
            no_new_privs: true,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );

    assert_eq!(
        Ruleset::from(ABI::Unsupported)
            // SoftRequirement for Ruleset.
            .set_compatibility(CompatLevel::SoftRequirement)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::NotImplemented,
            // With SoftRequirement, no_new_privs is still enabled.
            no_new_privs: true,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );

    // Incompatible handled access because of the compatibility level.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            // HardRequirement for Ruleset.
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::Execute)
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError::Compat(
            CompatError::Access(AccessError::Incompatible { .. })
        )))
    ));

    // Incompatible scope because of the compatibility level.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            // HardRequirement for Ruleset.
            .set_compatibility(CompatLevel::HardRequirement)
            .scope(Scope::Signal)
            .unwrap_err(),
        RulesetError::Scope(ScopeError::Compat(CompatError::Access(
            AccessError::Incompatible { .. }
        )))
    ));

    assert_eq!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            // SoftRequirement for RulesetCreated without any rule.
            .set_compatibility(CompatLevel::SoftRequirement)
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::NotImplemented,
            // With SoftRequirement, no_new_privs is untouched if there is no error (e.g. no rule).
            no_new_privs: true,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );

    // Don't explicitly call create() on a CI that doesn't support Landlock.
    if compat::can_emulate(ABI::V1, ABI::V1, Some(ABI::V2)) {
        assert_eq!(
            Ruleset::from(ABI::V1)
                .handle_access(make_bitflags!(AccessFs::{Execute | Refer}))
                .unwrap()
                .create()
                .unwrap()
                // SoftRequirement for RulesetCreated with a rule.
                .set_compatibility(CompatLevel::SoftRequirement)
                .add_rule(PathBeneath::new(PathFd::new("/").unwrap(), AccessFs::Refer))
                .unwrap()
                .restrict_self()
                .unwrap(),
            RestrictionStatus {
                ruleset: RulesetStatus::NotEnforced,
                landlock: LandlockStatus::Available {
                    effective_abi: ABI::V1,
                    kernel_abi: None,
                },
                // With SoftRequirement, no_new_privs is still enabled, even if there is an error
                // (e.g. unsupported access right).
                no_new_privs: true,
                log_same_exec: true,
                log_new_exec: false,
                log_subdomains: true,
                all_threads: false,
            }
        );
    }

    assert_eq!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .no_new_privs(false)
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::NotImplemented,
            no_new_privs: false,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );

    // Checks empty handled access with moot ruleset.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            // Empty access-rights
            .handle_access(AccessFs::from_all(ABI::Unsupported))
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError::Compat(
            CompatError::Access(AccessError::Empty)
        )))
    ));

    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            // No handle_access() nor scope() call.
            .create()
            .unwrap_err(),
        RulesetError::CreateRuleset(CreateRulesetError::MissingHandledAccess)
    ));

    // Checks empty handled access with minimal ruleset.
    assert!(matches!(
        Ruleset::from(ABI::V1)
            // Empty access-rights
            .handle_access(AccessFs::from_all(ABI::Unsupported))
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Fs(HandleAccessError::Compat(
            CompatError::Access(AccessError::Empty)
        )))
    ));

    // Checks empty scope with moot ruleset.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            .scope(Scope::from_all(ABI::Unsupported))
            .unwrap_err(),
        RulesetError::Scope(ScopeError::Compat(CompatError::Access(AccessError::Empty)))
    ));

    // Checks empty scope with minimal ruleset.
    assert!(matches!(
        Ruleset::from(ABI::V1)
            .scope(Scope::from_all(ABI::Unsupported))
            .unwrap_err(),
        RulesetError::Scope(ScopeError::Compat(CompatError::Access(AccessError::Empty)))
    ));

    // Scope with SoftRequirement on unsupported ABI: silently dropped, state becomes Dummy.
    let ruleset = Ruleset::from(ABI::V1)
        .handle_access(AccessFs::Execute)
        .unwrap()
        .set_compatibility(CompatLevel::SoftRequirement)
        .scope(Scope::Signal)
        .unwrap();
    assert_eq!(ruleset.scoped.access, BitFlags::from(Scope::Signal));
    assert_eq!(
        ruleset.scoped.resolve(ruleset.compat.abi()).access,
        BitFlags::<Scope>::EMPTY
    );

    // Log flags with BestEffort on unsupported ABI are silently ignored.
    assert_eq!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .log_same_exec(false)
            .unwrap()
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::NotImplemented,
            no_new_privs: true,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );

    // Log flags with HardRequirement on unsupported ABI return an error.
    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(AccessFs::Execute)
            .unwrap()
            .create()
            .unwrap()
            .set_compatibility(CompatLevel::HardRequirement)
            .log_new_exec(true)
            .unwrap_err(),
        RulesetError::RestrictSelfFlags(SyscallFlagError::NotSupported {
            flag: RestrictSelfFlag::LogNewExec,
            set: true,
        })
    ));

    // Tests inconsistency between the ruleset handled access-rights and the rule access-rights.
    for handled_access in &[
        make_bitflags!(AccessFs::{Execute | WriteFile}),
        AccessFs::Execute.into(),
    ] {
        let ruleset = Ruleset::from(ABI::V1)
            .handle_access(*handled_access)
            .unwrap();
        // Fakes a call to create() to test without involving the kernel (i.e. no
        // landlock_ruleset_create() call).
        let ruleset_created = RulesetCreated::new(ruleset, None);
        assert!(matches!(
            ruleset_created
                .add_rule(PathBeneath::new(
                    PathFd::new("/").unwrap(),
                    AccessFs::ReadFile
                ))
                .unwrap_err(),
            RulesetError::AddRules(AddRulesError::Fs(AddRuleError::UnhandledAccess { .. }))
        ));
    }
}

#[test]
fn ignore_abi_v2_with_abi_v1() {
    // We don't need kernel/CI support for Landlock because no related syscalls should actually be
    // performed.
    assert_eq!(
        Ruleset::from(ABI::V1)
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V1))
            .unwrap()
            .set_compatibility(CompatLevel::SoftRequirement)
            // Because Ruleset only supports V1, Refer will be ignored.
            .handle_access(AccessFs::Refer)
            .unwrap()
            .create()
            .unwrap()
            .add_rule(PathBeneath::new(
                PathFd::new("/tmp").unwrap(),
                AccessFs::from_all(ABI::V2)
            ))
            .unwrap()
            .add_rule(PathBeneath::new(
                PathFd::new("/usr").unwrap(),
                make_bitflags!(AccessFs::{ReadFile | ReadDir})
            ))
            .unwrap()
            .restrict_self()
            .unwrap(),
        RestrictionStatus {
            ruleset: RulesetStatus::NotEnforced,
            landlock: LandlockStatus::Available {
                effective_abi: ABI::V1,
                kernel_abi: None,
            },
            no_new_privs: true,
            log_same_exec: true,
            log_new_exec: false,
            log_subdomains: true,
            all_threads: false,
        }
    );
}

#[test]
fn unsupported_handled_access() {
    assert!(matches!(
        Ruleset::from(ABI::V3)
            .handle_access(AccessNet::from_all(ABI::V3))
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Net(HandleAccessError::Compat(
            CompatError::Access(AccessError::Empty)
        )))
    ));
}

#[test]
fn unsupported_handled_access_errno() {
    assert_eq!(
        Errno::from(
            Ruleset::from(ABI::V3)
                .handle_access(AccessNet::from_all(ABI::V3))
                .unwrap_err()
        ),
        Errno::new(libc::EINVAL)
    );
}
