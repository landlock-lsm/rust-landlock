// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::compat::private::OptionCompatLevelMut;
use crate::ruleset::QuietRuleCompatibility;
use crate::{
    uapi, Access, AccessError, AddRuleError, AddRulesError, CompatError, CompatLevel, CompatResult,
    Compatible, HandleAccessError, HandleAccessesError, HandledAccess, PrivateHandledAccess,
    PrivateRule, Rule, Ruleset, RulesetCreated, TryCompat, ABI,
};
use enumflags2::{bitflags, BitFlags};
use std::mem::zeroed;

/// Permission to use the members of a kernel-defined category.
///
/// Each variant of `Permission` is a
/// [permission flag](https://docs.kernel.org/userspace-api/landlock.html#permission-flags).
/// A set of permissions can be created with [`BitFlags<Permission>`](BitFlags).
/// Contrary to [`AccessFs`](crate::AccessFs) and [`AccessNet`](crate::AccessNet), which are about
/// actions on an object, a permission is about what the sandboxed process can use:
/// types of namespace, or capabilities.
///
/// A permission is handled with [`RulesetAttr::handle_access()`](crate::RulesetAttr::handle_access),
/// which denies the use of every member of its category, except those allowed by a
/// [`NamespaceRule`] or a [`CapabilityRule`].
///
/// This is supported since Landlock ABI v12.
///
/// # Example
///
/// Only allow the use of user namespaces and of `CAP_SYS_CHROOT`.  An unprivileged process can then
/// create a user namespace, and call `chroot(2)` in it.
///
/// ```
/// use landlock::{
///     Capability, CapabilityRule, Namespace, NamespaceRule, Permission, RestrictionStatus,
///     Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
/// };
///
/// fn restrict_privileges() -> Result<RestrictionStatus, RulesetError> {
///     Ruleset::default()
///         .handle_access(Permission::NamespaceUse | Permission::CapabilityUse)?
///         .create()?
///         .add_rule(NamespaceRule::new(Namespace::User))?
///         .add_rule(CapabilityRule::new(Capability::SysChroot))?
///         .restrict_self()
/// }
/// # restrict_privileges().unwrap();
/// ```
///
/// # Warning
///
/// To avoid unknown restrictions **don't use `BitFlags::<Permission>::all()` nor `BitFlags::ALL`**,
/// but use a version you tested and vetted instead,
/// for instance [`Permission::from_all(ABI::V12)`](Access::from_all).
/// Direct use of **the [`BitFlags`] API is deprecated**.
/// See [`ABI`] for the rationale and help to test it.
#[bitflags]
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Permission {
    /// Create a namespace (`unshare(2)`, `clone(2)`, `clone3(2)`), join one (`setns(2)`), or get a
    /// file descriptor to a new mount namespace (`open_tree(2)` with `OPEN_TREE_CLONE` or
    /// `OPEN_TREE_NAMESPACE`, `fsmount(2)`), including the anonymous one of a detached mount tree.
    ///
    /// The process stays in its current namespaces, but it cannot call `setns(2)` with a type that
    /// is not allowed, even to join one of these.
    ///
    /// Creating a user namespace requires no capability and gives all of them in this namespace.
    /// Consider handling [`Permission::CapabilityUse`] as well.  A rule must then also allow the
    /// capabilities that the operation needs: [`Capability::SysAdmin`] for any operation but
    /// creating a user namespace, and also [`Capability::SysChroot`] to join a mount namespace.
    NamespaceUse = uapi::LANDLOCK_PERMISSION_NAMESPACE_USE as u64,
    /// Use a capability, however the process got it, and whatever the user namespace it applies to.
    ///
    /// Landlock never gives a capability: an allowed one can only be used by a process that has it.
    CapabilityUse = uapi::LANDLOCK_PERMISSION_CAPABILITY_USE as u64,
}

/// # Warning
///
/// If `ABI <= ABI::V11`, `Permission::from_all()` returns an empty `BitFlags<Permission>`, which
/// makes `Ruleset::handle_access(Permission::from_all(ABI::V11))` return an error.
impl Access for Permission {
    fn from_all(abi: ABI) -> BitFlags<Self> {
        match abi {
            ABI::Unsupported
            | ABI::V1
            | ABI::V2
            | ABI::V3
            | ABI::V4
            | ABI::V5
            | ABI::V6
            | ABI::V7
            | ABI::V8
            | ABI::V9
            | ABI::V10
            | ABI::V11 => BitFlags::EMPTY,
            ABI::V12 => Permission::NamespaceUse | Permission::CapabilityUse,
        }
    }
}

#[test]
fn permission_from_all() {
    assert_eq!(Permission::from_all(ABI::V11), BitFlags::EMPTY);
    assert_eq!(
        Permission::from_all(ABI::V12),
        Permission::NamespaceUse | Permission::CapabilityUse
    );
}

impl HandledAccess for Permission {}

impl PrivateHandledAccess for Permission {
    fn ruleset_handle_access(
        ruleset: &mut Ruleset,
        access: BitFlags<Self>,
    ) -> Result<(), HandleAccessesError> {
        ruleset
            .permissions
            .request(access, &mut ruleset.compat)
            .map_err(HandleAccessError::Compat)?;
        Ok(())
    }

    fn ruleset_has_effective_quiet_access(_ruleset: &RulesetCreated, _abi: ABI) -> bool {
        false
    }

    fn into_add_rules_error(error: AddRuleError<Self>) -> AddRulesError {
        AddRulesError::Permission(error)
    }

    fn into_handle_accesses_error(error: HandleAccessError<Self>) -> HandleAccessesError {
        HandleAccessesError::Permission(error)
    }
}

/// Type of namespace, see `namespaces(7)`.
///
/// The set of types may grow with the kernel.  A type that is not allowed by a rule is denied when
/// [`Permission::NamespaceUse`] is handled, even if it is unknown to this crate.
///
/// # Warning
///
/// To avoid allowing unknown types with a future version of this crate, **don't use
/// `BitFlags::<Namespace>::all()`, `BitFlags::ALL`, nor a negation (`!`)**, but list the required
/// types instead.
#[bitflags]
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Namespace {
    /// Time namespace (`CLONE_NEWTIME`).
    Time = 0x0000_0080,
    /// Mount namespace (`CLONE_NEWNS`).
    Mount = 0x0002_0000,
    /// Cgroup namespace (`CLONE_NEWCGROUP`).
    Cgroup = 0x0200_0000,
    /// UTS namespace (`CLONE_NEWUTS`).
    Uts = 0x0400_0000,
    /// IPC namespace (`CLONE_NEWIPC`).
    Ipc = 0x0800_0000,
    /// User namespace (`CLONE_NEWUSER`).
    User = 0x1000_0000,
    /// PID namespace (`CLONE_NEWPID`).
    Pid = 0x2000_0000,
    /// Network namespace (`CLONE_NEWNET`).
    Net = 0x4000_0000,
}

#[test]
fn namespace_values() {
    for (namespace, flag) in [
        (Namespace::Mount, libc::CLONE_NEWNS),
        (Namespace::Cgroup, libc::CLONE_NEWCGROUP),
        (Namespace::Uts, libc::CLONE_NEWUTS),
        (Namespace::Ipc, libc::CLONE_NEWIPC),
        (Namespace::User, libc::CLONE_NEWUSER),
        (Namespace::Pid, libc::CLONE_NEWPID),
        (Namespace::Net, libc::CLONE_NEWNET),
    ] {
        assert_eq!(namespace as u64, flag as u64);
    }
    assert_eq!(BitFlags::<Namespace>::all().bits(), 0x7e02_0080);
}

/// Linux capability, see `capabilities(7)`.
///
/// The value of a variant is a mask (`1 << CAP_*`), not the capability number.
///
/// The set of capabilities may grow with the kernel.  A capability that is not allowed by a rule is
/// denied when [`Permission::CapabilityUse`] is handled, even if it is unknown to this crate.
///
/// # Warning
///
/// To avoid allowing unknown capabilities with a future version of this crate, **don't use
/// `BitFlags::<Capability>::all()`, `BitFlags::ALL`, nor a negation (`!`)**, but list the required
/// capabilities instead.
#[bitflags]
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability {
    /// `CAP_CHOWN`
    Chown = 1 << 0,
    /// `CAP_DAC_OVERRIDE`
    DacOverride = 1 << 1,
    /// `CAP_DAC_READ_SEARCH`
    DacReadSearch = 1 << 2,
    /// `CAP_FOWNER`
    Fowner = 1 << 3,
    /// `CAP_FSETID`
    Fsetid = 1 << 4,
    /// `CAP_KILL`
    Kill = 1 << 5,
    /// `CAP_SETGID`
    Setgid = 1 << 6,
    /// `CAP_SETUID`
    Setuid = 1 << 7,
    /// `CAP_SETPCAP`
    Setpcap = 1 << 8,
    /// `CAP_LINUX_IMMUTABLE`
    LinuxImmutable = 1 << 9,
    /// `CAP_NET_BIND_SERVICE`
    NetBindService = 1 << 10,
    /// `CAP_NET_BROADCAST`
    NetBroadcast = 1 << 11,
    /// `CAP_NET_ADMIN`
    NetAdmin = 1 << 12,
    /// `CAP_NET_RAW`
    NetRaw = 1 << 13,
    /// `CAP_IPC_LOCK`
    IpcLock = 1 << 14,
    /// `CAP_IPC_OWNER`
    IpcOwner = 1 << 15,
    /// `CAP_SYS_MODULE`
    SysModule = 1 << 16,
    /// `CAP_SYS_RAWIO`
    SysRawio = 1 << 17,
    /// `CAP_SYS_CHROOT`
    SysChroot = 1 << 18,
    /// `CAP_SYS_PTRACE`
    SysPtrace = 1 << 19,
    /// `CAP_SYS_PACCT`
    SysPacct = 1 << 20,
    /// `CAP_SYS_ADMIN`
    SysAdmin = 1 << 21,
    /// `CAP_SYS_BOOT`
    SysBoot = 1 << 22,
    /// `CAP_SYS_NICE`
    SysNice = 1 << 23,
    /// `CAP_SYS_RESOURCE`
    SysResource = 1 << 24,
    /// `CAP_SYS_TIME`
    SysTime = 1 << 25,
    /// `CAP_SYS_TTY_CONFIG`
    SysTtyConfig = 1 << 26,
    /// `CAP_MKNOD`
    Mknod = 1 << 27,
    /// `CAP_LEASE`
    Lease = 1 << 28,
    /// `CAP_AUDIT_WRITE`
    AuditWrite = 1 << 29,
    /// `CAP_AUDIT_CONTROL`
    AuditControl = 1 << 30,
    /// `CAP_SETFCAP`
    Setfcap = 1 << 31,
    /// `CAP_MAC_OVERRIDE`
    MacOverride = 1 << 32,
    /// `CAP_MAC_ADMIN`
    MacAdmin = 1 << 33,
    /// `CAP_SYSLOG`
    Syslog = 1 << 34,
    /// `CAP_WAKE_ALARM`
    WakeAlarm = 1 << 35,
    /// `CAP_BLOCK_SUSPEND`
    BlockSuspend = 1 << 36,
    /// `CAP_AUDIT_READ`
    AuditRead = 1 << 37,
    /// `CAP_PERFMON`
    Perfmon = 1 << 38,
    /// `CAP_BPF`
    Bpf = 1 << 39,
    /// `CAP_CHECKPOINT_RESTORE`
    CheckpointRestore = 1 << 40,
}

#[test]
fn capability_values() {
    // Same order as in linux/capability.h, from CAP_CHOWN (0) to CAP_CHECKPOINT_RESTORE (40).
    let capabilities = [
        Capability::Chown,
        Capability::DacOverride,
        Capability::DacReadSearch,
        Capability::Fowner,
        Capability::Fsetid,
        Capability::Kill,
        Capability::Setgid,
        Capability::Setuid,
        Capability::Setpcap,
        Capability::LinuxImmutable,
        Capability::NetBindService,
        Capability::NetBroadcast,
        Capability::NetAdmin,
        Capability::NetRaw,
        Capability::IpcLock,
        Capability::IpcOwner,
        Capability::SysModule,
        Capability::SysRawio,
        Capability::SysChroot,
        Capability::SysPtrace,
        Capability::SysPacct,
        Capability::SysAdmin,
        Capability::SysBoot,
        Capability::SysNice,
        Capability::SysResource,
        Capability::SysTime,
        Capability::SysTtyConfig,
        Capability::Mknod,
        Capability::Lease,
        Capability::AuditWrite,
        Capability::AuditControl,
        Capability::Setfcap,
        Capability::MacOverride,
        Capability::MacAdmin,
        Capability::Syslog,
        Capability::WakeAlarm,
        Capability::BlockSuspend,
        Capability::AuditRead,
        Capability::Perfmon,
        Capability::Bpf,
        Capability::CheckpointRestore,
    ];
    for (number, capability) in capabilities.into_iter().enumerate() {
        assert_eq!(capability as u64, 1 << number, "{capability:?}");
    }
    assert_eq!(BitFlags::<Capability>::all().len(), capabilities.len());
}

fn check_permission(
    permission: Permission,
    is_empty: bool,
    ruleset: &RulesetCreated,
) -> Result<(), AddRulesError> {
    // This check is about requested but not ABI-resolved permissions, to get a behavior that does
    // not depend on the running kernel.
    if !ruleset.permissions.access.contains(permission) {
        return Err(AddRuleError::UnhandledAccess {
            access: permission.into(),
            incompatible: permission.into(),
        }
        .into());
    }
    // The kernel returns ENOMSG for a rule without effect.
    if is_empty {
        return Err(
            AddRuleError::<Permission>::Compat(CompatError::Access(AccessError::Empty)).into(),
        );
    }
    Ok(())
}

/// Landlock rule for namespaces.
///
/// Requires a ruleset handling [`Permission::NamespaceUse`].
/// Several rules added to the same ruleset are interpreted as logical ORs.
///
/// This is supported since Landlock ABI v12.
///
/// # Example
///
/// ```
/// use landlock::{Namespace, NamespaceRule};
///
/// fn allow_user_and_mount() -> NamespaceRule {
///     NamespaceRule::new(Namespace::User | Namespace::Mount)
/// }
/// ```
#[derive(Debug)]
pub struct NamespaceRule {
    attr: uapi::landlock_namespace_attr,
    allowed: BitFlags<Namespace>,
    quiet: BitFlags<Namespace>,
    compat_level: Option<CompatLevel>,
}

impl NamespaceRule {
    /// Creates a new rule allowing to use a set of namespace types.
    ///
    /// The set may only be empty if [`quiet_namespace()`](Self::quiet_namespace) is called with a
    /// set that is not.  Otherwise, adding the rule returns an error.
    pub fn new<N>(allowed: N) -> Self
    where
        N: Into<BitFlags<Namespace>>,
    {
        NamespaceRule {
            // Invalid attribute until as_ptr() is called.
            attr: unsafe { zeroed() },
            allowed: allowed.into(),
            quiet: BitFlags::EMPTY,
            compat_level: None,
        }
    }

    /// Selects namespace types whose denials should be omitted from audit logs.
    ///
    /// This does not allow them.  It has no effect on types that are also allowed.
    /// Consecutive calls are interpreted as logical ORs.
    ///
    /// Only select types that are known to be requested and expected to be denied, to not hide
    /// other denials.
    pub fn quiet_namespace<N>(mut self, quiet: N) -> Self
    where
        N: Into<BitFlags<Namespace>>,
    {
        self.quiet |= quiet.into();
        self
    }
}

impl Rule<Permission> for NamespaceRule {}

impl PrivateRule<Permission> for NamespaceRule {
    const TYPE_ID: uapi::landlock_rule_type = uapi::landlock_rule_type_LANDLOCK_RULE_NAMESPACE;

    fn as_ptr(&mut self) -> *const libc::c_void {
        self.attr.permissions = Permission::NamespaceUse as u64;
        self.attr.allowed_namespace_types = self.allowed.bits();
        self.attr.quiet_namespace_types = self.quiet.bits();
        &self.attr as *const _ as _
    }

    fn check_consistency(&self, ruleset: &RulesetCreated) -> Result<(), AddRulesError> {
        let is_empty = (self.allowed | self.quiet).is_empty();
        check_permission(Permission::NamespaceUse, is_empty, ruleset)
    }

    // The kernel rejects LANDLOCK_ADD_RULE_QUIET for this type of rule.  Rule::quiet() cannot be
    // called because it requires QuietAccess.
    fn set_quiet(&mut self, _quiet: bool) {}

    fn set_quiet_compatibility(&mut self, _compatibility: QuietRuleCompatibility) {}

    fn add_rule_flags(&self) -> u32 {
        0
    }
}

impl TryCompat<Permission> for NamespaceRule {
    fn try_compat_inner(
        &mut self,
        abi: ABI,
    ) -> Result<CompatResult<Permission>, CompatError<Permission>> {
        BitFlags::from(Permission::NamespaceUse).try_compat_inner(abi)
    }
}

impl OptionCompatLevelMut for NamespaceRule {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat_level
    }
}

impl OptionCompatLevelMut for &mut NamespaceRule {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat_level
    }
}

impl Compatible for NamespaceRule {}

impl Compatible for &mut NamespaceRule {}

/// Landlock rule for capabilities.
///
/// Requires a ruleset handling [`Permission::CapabilityUse`].
/// Several rules added to the same ruleset are interpreted as logical ORs.
///
/// This is supported since Landlock ABI v12.
///
/// # Example
///
/// ```
/// use landlock::{Capability, CapabilityRule};
///
/// fn allow_low_ports() -> CapabilityRule {
///     CapabilityRule::new(Capability::NetBindService)
/// }
/// ```
#[derive(Debug)]
pub struct CapabilityRule {
    attr: uapi::landlock_capability_attr,
    allowed: BitFlags<Capability>,
    quiet: BitFlags<Capability>,
    compat_level: Option<CompatLevel>,
}

impl CapabilityRule {
    /// Creates a new rule allowing to use a set of capabilities.
    ///
    /// The set may only be empty if [`quiet_capability()`](Self::quiet_capability) is called with a
    /// set that is not.  Otherwise, adding the rule returns an error.
    pub fn new<C>(allowed: C) -> Self
    where
        C: Into<BitFlags<Capability>>,
    {
        CapabilityRule {
            // Invalid attribute until as_ptr() is called.
            attr: unsafe { zeroed() },
            allowed: allowed.into(),
            quiet: BitFlags::EMPTY,
            compat_level: None,
        }
    }

    /// Selects capabilities whose denials should be omitted from audit logs.
    ///
    /// This does not allow them.  It has no effect on capabilities that are also allowed.
    /// Consecutive calls are interpreted as logical ORs.
    ///
    /// Only select capabilities that are known to be requested and expected to be denied, to not
    /// hide other denials.
    pub fn quiet_capability<C>(mut self, quiet: C) -> Self
    where
        C: Into<BitFlags<Capability>>,
    {
        self.quiet |= quiet.into();
        self
    }
}

impl Rule<Permission> for CapabilityRule {}

impl PrivateRule<Permission> for CapabilityRule {
    const TYPE_ID: uapi::landlock_rule_type = uapi::landlock_rule_type_LANDLOCK_RULE_CAPABILITY;

    fn as_ptr(&mut self) -> *const libc::c_void {
        self.attr.permissions = Permission::CapabilityUse as u64;
        self.attr.allowed_capabilities = self.allowed.bits();
        self.attr.quiet_capabilities = self.quiet.bits();
        &self.attr as *const _ as _
    }

    fn check_consistency(&self, ruleset: &RulesetCreated) -> Result<(), AddRulesError> {
        let is_empty = (self.allowed | self.quiet).is_empty();
        check_permission(Permission::CapabilityUse, is_empty, ruleset)
    }

    // See NamespaceRule.
    fn set_quiet(&mut self, _quiet: bool) {}

    fn set_quiet_compatibility(&mut self, _compatibility: QuietRuleCompatibility) {}

    fn add_rule_flags(&self) -> u32 {
        0
    }
}

impl TryCompat<Permission> for CapabilityRule {
    fn try_compat_inner(
        &mut self,
        abi: ABI,
    ) -> Result<CompatResult<Permission>, CompatError<Permission>> {
        BitFlags::from(Permission::CapabilityUse).try_compat_inner(abi)
    }
}

impl OptionCompatLevelMut for CapabilityRule {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat_level
    }
}

impl OptionCompatLevelMut for &mut CapabilityRule {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat_level
    }
}

impl Compatible for CapabilityRule {}

impl Compatible for &mut CapabilityRule {}

#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn permission_rule_attr() {
        let mut rule = NamespaceRule::new(Namespace::User | Namespace::Net)
            .quiet_namespace(Namespace::Pid)
            .quiet_namespace(Namespace::Time);
        let attr = unsafe { &*rule.as_ptr().cast::<uapi::landlock_namespace_attr>() };
        assert_eq!(
            { attr.permissions },
            uapi::LANDLOCK_PERMISSION_NAMESPACE_USE as u64
        );
        assert_eq!(
            { attr.allowed_namespace_types },
            (libc::CLONE_NEWUSER | libc::CLONE_NEWNET) as u64
        );
        assert_eq!(
            { attr.quiet_namespace_types },
            (libc::CLONE_NEWPID | libc::CLONE_NEWTIME) as u64
        );
        assert_eq!(rule.add_rule_flags(), 0);

        // CAP_CHOWN is 0, CAP_KILL is 5, CAP_SYS_ADMIN is 21, and CAP_CHECKPOINT_RESTORE is 40.
        let mut rule = CapabilityRule::new(Capability::Chown | Capability::CheckpointRestore)
            .quiet_capability(Capability::SysAdmin)
            .quiet_capability(Capability::Kill);
        let attr = unsafe { &*rule.as_ptr().cast::<uapi::landlock_capability_attr>() };
        assert_eq!(
            { attr.permissions },
            uapi::LANDLOCK_PERMISSION_CAPABILITY_USE as u64
        );
        assert_eq!({ attr.allowed_capabilities }, 1 << 0 | 1 << 40);
        assert_eq!({ attr.quiet_capabilities }, 1 << 21 | 1 << 5);
        assert_eq!(rule.add_rule_flags(), 0);
    }

    #[test]
    fn permission_rule_consistency() {
        let ruleset = |permission: Permission| {
            Ruleset::from(ABI::Unsupported)
                .handle_access(permission)
                .unwrap()
                .create()
                .unwrap()
                // A clone handles the same permissions.
                .try_clone()
                .unwrap()
        };

        // Each rule type requires its own permission.
        assert!(matches!(
            ruleset(Permission::CapabilityUse)
                .add_rule(NamespaceRule::new(Namespace::User))
                .unwrap_err(),
            RulesetError::AddRules(AddRulesError::Permission(AddRuleError::UnhandledAccess {
                access,
                incompatible,
            })) if access == Permission::NamespaceUse && incompatible == access
        ));
        assert!(matches!(
            ruleset(Permission::NamespaceUse)
                .add_rule(CapabilityRule::new(Capability::Kill))
                .unwrap_err(),
            RulesetError::AddRules(AddRulesError::Permission(AddRuleError::UnhandledAccess {
                access,
                incompatible,
            })) if access == Permission::CapabilityUse && incompatible == access
        ));

        // A rule must allow or quiet something, whatever the running kernel supports.
        assert!(matches!(
            ruleset(Permission::NamespaceUse)
                .add_rule(NamespaceRule::new(BitFlags::EMPTY))
                .unwrap_err(),
            RulesetError::AddRules(AddRulesError::Permission(AddRuleError::Compat(
                CompatError::Access(AccessError::Empty)
            )))
        ));
        assert!(matches!(
            ruleset(Permission::CapabilityUse)
                .add_rule(CapabilityRule::new(BitFlags::EMPTY))
                .unwrap_err(),
            RulesetError::AddRules(AddRulesError::Permission(AddRuleError::Compat(
                CompatError::Access(AccessError::Empty)
            )))
        ));
        ruleset(Permission::NamespaceUse)
            .add_rule(NamespaceRule::new(BitFlags::EMPTY).quiet_namespace(Namespace::User))
            .unwrap();
        ruleset(Permission::CapabilityUse)
            .add_rule(CapabilityRule::new(BitFlags::EMPTY).quiet_capability(Capability::Kill))
            .unwrap();
    }

    #[test]
    fn permission_rule_compatibility() {
        fn check<R>(new_rule: fn() -> R, permission: Permission)
        where
            R: Rule<Permission>,
        {
            let mut state = CompatState::Init;
            assert!(new_rule()
                .try_compat(ABI::V12, CompatLevel::HardRequirement, &mut state)
                .unwrap()
                .is_some());
            assert_eq!(state, CompatState::Full);

            let mut state = CompatState::Init;
            assert!(new_rule()
                .try_compat(ABI::V11, CompatLevel::BestEffort, &mut state)
                .unwrap()
                .is_none());
            assert_eq!(state, CompatState::No);

            let mut state = CompatState::Init;
            assert!(new_rule()
                .try_compat(ABI::V11, CompatLevel::SoftRequirement, &mut state)
                .unwrap()
                .is_none());
            assert_eq!(state, CompatState::Dummy);

            // The rule's own compatibility level takes precedence.
            let mut state = CompatState::Init;
            assert!(matches!(
                new_rule()
                    .set_compatibility(CompatLevel::HardRequirement)
                    .try_compat(ABI::V11, CompatLevel::BestEffort, &mut state),
                Err(CompatError::Access(AccessError::Incompatible { access })) if access == permission
            ));
        }

        check(
            || NamespaceRule::new(Namespace::User),
            Permission::NamespaceUse,
        );
        check(
            || CapabilityRule::new(Capability::Kill),
            Permission::CapabilityUse,
        );
    }
}
