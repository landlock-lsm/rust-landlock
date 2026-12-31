// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::compat::private::OptionCompatLevelMut;
use crate::{
    uapi, Access, AccessError, AddRuleError, AddRulesError, CompatError, CompatLevel, CompatResult,
    Compatible, HandleAccessError, HandleAccessesError, HandledAccess, PrivateHandledAccess,
    PrivateRule, Rule, Ruleset, RulesetCreated, TryCompat, ABI,
};
use enumflags2::{bitflags, BitFlags};
use std::mem::zeroed;

/// Permission category handled by a Landlock ruleset.
///
/// Each variant of `Permission` is a
/// [permission flag](https://www.kernel.org/doc/html/latest/userspace-api/landlock.html#permission-flags)
/// that restricts members of a kernel category.  Members not allowed by a rule
/// are denied.  Available since Landlock [ABI v12](ABI::V12).
///
/// Unlike [`AccessFs`](crate::AccessFs) and [`AccessNet`](crate::AccessNet), permission categories
/// do not have a ruleset-level quiet mask; per-member audit quieting is configured directly on
/// [`NamespaceRule::quiet_namespace_types()`] and [`CapabilityRule::quiet_capabilities()`].
/// Attempting to pass `Permission` to [`RulesetAttr::quiet_access()`](crate::RulesetAttr::quiet_access)
/// is rejected at compile time:
///
/// ```compile_fail,E0277
/// use landlock::{Permission, Ruleset, RulesetAttr};
///
/// let _ = Ruleset::default().quiet_access(Permission::CapabilityUse);
/// ```
///
/// # Warning
///
/// To avoid unknown restrictions **don't use `BitFlags::<Permission>::all()` nor `BitFlags::ALL`**,
/// but use a version you tested and vetted instead,
/// for instance [`Permission::from_all(ABI::V12)`](Access::from_all).
#[bitflags]
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Permission {
    /// Restrict namespace creation, `setns(2)`, `open_tree(2)`, and `fsmount(2)`.
    NamespaceUse = uapi::LANDLOCK_PERMISSION_NAMESPACE_USE as u64,
    /// Restrict exercising Linux capabilities, including those gained through a user namespace.
    CapabilityUse = uapi::LANDLOCK_PERMISSION_CAPABILITY_USE as u64,
}

/// # Warning
///
/// If `ABI < ABI::V12`, `Permission::from_all()` returns an empty `BitFlags<Permission>`, which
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

    fn into_add_rules_error(error: AddRuleError<Self>) -> AddRulesError {
        AddRulesError::Permission(error)
    }

    fn into_handle_accesses_error(error: HandleAccessError<Self>) -> HandleAccessesError {
        HandleAccessesError::Permission(error)
    }
}

/// Landlock rule listing allowed or quieted namespace types.
///
/// `allowed_namespace_types` and `quiet_namespace_types` are bitmasks of `CLONE_NEW*` flags.
/// Unknown bits are silently ignored by the kernel for forward compatibility.
///
/// At least one of `allowed_namespace_types` or `quiet_namespace_types` must be non-zero;
/// adding an empty rule returns [`AccessError::Empty`].  Omit the rule to deny all namespace
/// types without quieting.
///
/// Per-rule boolean quieting via [`Rule::quiet()`] is not supported for `NamespaceRule`; use
/// [`quiet_namespace_types()`](Self::quiet_namespace_types) instead:
///
/// ```compile_fail,E0599
/// use landlock::{NamespaceRule, Rule};
///
/// let _ = NamespaceRule::new(1).quiet(true);
/// ```
#[derive(Debug)]
pub struct NamespaceRule {
    attr: uapi::landlock_namespace_attr,
    allowed_namespace_types: u64,
    quiet_namespace_types: u64,
    compat_level: Option<CompatLevel>,
}

impl NamespaceRule {
    /// Creates a namespace rule that allows the given `CLONE_NEW*` bitmask.
    pub fn new(allowed_namespace_types: u64) -> Self {
        NamespaceRule {
            attr: unsafe { zeroed() },
            allowed_namespace_types,
            quiet_namespace_types: 0,
            compat_level: None,
        }
    }

    /// Marks namespace types whose denial by this layer should not be submitted to audit.
    ///
    /// Consecutive calls are interpreted as logical ORs.
    pub fn quiet_namespace_types(mut self, quiet_namespace_types: u64) -> Self {
        self.quiet_namespace_types |= quiet_namespace_types;
        self
    }
}

impl Rule<Permission> for NamespaceRule {}

impl PrivateRule<Permission> for NamespaceRule {
    const TYPE_ID: uapi::landlock_rule_type = uapi::landlock_rule_type_LANDLOCK_RULE_NAMESPACE;

    fn as_ptr(&mut self) -> *const libc::c_void {
        self.attr.permissions = Permission::NamespaceUse as u64;
        self.attr.allowed_namespace_types = self.allowed_namespace_types;
        self.attr.quiet_namespace_types = self.quiet_namespace_types;
        &self.attr as *const _ as _
    }

    fn check_consistency(&self, ruleset: &RulesetCreated) -> Result<(), AddRulesError> {
        if !ruleset
            .permissions
            .access
            .contains(Permission::NamespaceUse)
        {
            return Err(AddRuleError::UnhandledAccess {
                access: Permission::NamespaceUse.into(),
                incompatible: Permission::NamespaceUse.into(),
            }
            .into());
        }
        Ok(())
    }
}

impl TryCompat<Permission> for NamespaceRule {
    fn try_compat_inner(
        &mut self,
        abi: ABI,
    ) -> Result<CompatResult<Permission>, CompatError<Permission>> {
        if self.allowed_namespace_types == 0 && self.quiet_namespace_types == 0 {
            return Err(AccessError::Empty.into());
        }
        let mut access = BitFlags::from(Permission::NamespaceUse);
        access.try_compat_inner(abi)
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

/// Landlock rule listing allowed or quieted Linux capabilities.
///
/// `allowed_capabilities` and `quiet_capabilities` are bitmasks of `1ULL << CAP_*`.
/// Bits above `CAP_LAST_CAP` are silently ignored by the kernel for forward compatibility.
///
/// At least one of `allowed_capabilities` or `quiet_capabilities` must be non-zero;
/// adding an empty rule returns [`AccessError::Empty`].  Omit the rule to deny all capabilities
/// without quieting.
///
/// Per-rule boolean quieting via [`Rule::quiet()`] is not supported for `CapabilityRule`; use
/// [`quiet_capabilities()`](Self::quiet_capabilities) instead:
///
/// ```compile_fail,E0599
/// use landlock::{CapabilityRule, Rule};
///
/// let _ = CapabilityRule::new(1).quiet(true);
/// ```
#[derive(Debug)]
pub struct CapabilityRule {
    attr: uapi::landlock_capability_attr,
    allowed_capabilities: u64,
    quiet_capabilities: u64,
    compat_level: Option<CompatLevel>,
}

impl CapabilityRule {
    /// Creates a capability rule that allows the given `1ULL << CAP_*` bitmask.
    pub fn new(allowed_capabilities: u64) -> Self {
        CapabilityRule {
            attr: unsafe { zeroed() },
            allowed_capabilities,
            quiet_capabilities: 0,
            compat_level: None,
        }
    }

    /// Marks capabilities whose denial by this layer should not be submitted to audit.
    ///
    /// Consecutive calls are interpreted as logical ORs.
    pub fn quiet_capabilities(mut self, quiet_capabilities: u64) -> Self {
        self.quiet_capabilities |= quiet_capabilities;
        self
    }
}

impl Rule<Permission> for CapabilityRule {}

impl PrivateRule<Permission> for CapabilityRule {
    const TYPE_ID: uapi::landlock_rule_type = uapi::landlock_rule_type_LANDLOCK_RULE_CAPABILITY;

    fn as_ptr(&mut self) -> *const libc::c_void {
        self.attr.permissions = Permission::CapabilityUse as u64;
        self.attr.allowed_capabilities = self.allowed_capabilities;
        self.attr.quiet_capabilities = self.quiet_capabilities;
        &self.attr as *const _ as _
    }

    fn check_consistency(&self, ruleset: &RulesetCreated) -> Result<(), AddRulesError> {
        if !ruleset
            .permissions
            .access
            .contains(Permission::CapabilityUse)
        {
            return Err(AddRuleError::UnhandledAccess {
                access: Permission::CapabilityUse.into(),
                incompatible: Permission::CapabilityUse.into(),
            }
            .into());
        }
        Ok(())
    }
}

impl TryCompat<Permission> for CapabilityRule {
    fn try_compat_inner(
        &mut self,
        abi: ABI,
    ) -> Result<CompatResult<Permission>, CompatError<Permission>> {
        if self.allowed_capabilities == 0 && self.quiet_capabilities == 0 {
            return Err(AccessError::Empty.into());
        }
        let mut access = BitFlags::from(Permission::CapabilityUse);
        access.try_compat_inner(abi)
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

#[test]
fn permission_best_effort_downgrade() {
    use crate::*;

    let ruleset = Ruleset::from(ABI::V11)
        .handle_access(Permission::from_all(ABI::V12))
        .unwrap();
    assert_eq!(
        ruleset.permissions.resolve(ruleset.compat.abi()).access,
        BitFlags::<Permission>::EMPTY
    );
    assert_eq!(ruleset.compat.state, CompatState::No);

    let ruleset = Ruleset::from(ABI::V11)
        .set_compatibility(CompatLevel::SoftRequirement)
        .handle_access(Permission::from_all(ABI::V12))
        .unwrap();
    assert_eq!(ruleset.compat.state, CompatState::Dummy);

    let ruleset = Ruleset::from(ABI::V12)
        .handle_access(Permission::from_all(ABI::V12))
        .unwrap();
    assert_eq!(
        ruleset.permissions.resolve(ruleset.compat.abi()).access,
        Permission::from_all(ABI::V12)
    );
    assert_eq!(ruleset.compat.state, CompatState::Full);

    assert!(matches!(
        Ruleset::from(ABI::V11)
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(Permission::CapabilityUse)
            .unwrap_err(),
        RulesetError::HandleAccesses(HandleAccessesError::Permission(HandleAccessError::Compat(
            CompatError::Access(AccessError::Incompatible { access })
        ))) if access == Permission::CapabilityUse
    ));
}

#[test]
fn namespace_rule_compatibility() {
    use crate::*;

    let ns_uts = libc::CLONE_NEWUTS as u64;
    let ns_net = libc::CLONE_NEWNET as u64;

    // Empty rules are rejected deterministically regardless of ABI or CompatLevel.
    for abi in [ABI::V11, ABI::V12] {
        for level in [
            CompatLevel::BestEffort,
            CompatLevel::SoftRequirement,
            CompatLevel::HardRequirement,
        ] {
            let mut state = CompatState::Init;
            assert!(matches!(
                NamespaceRule::new(0).try_compat(abi, level, &mut state),
                Err(CompatError::Access(AccessError::Empty))
            ));
            assert_eq!(state, CompatState::Dummy);
        }
    }

    // Quiet-only rule is valid on ABI::V12 and fills attr via as_ptr().
    let mut state = CompatState::Init;
    let mut rule = NamespaceRule::new(0)
        .quiet_namespace_types(ns_net)
        .try_compat(ABI::V12, CompatLevel::HardRequirement, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(state, CompatState::Full);
    assert_eq!(rule.add_rule_flags(), 0);
    let _ = rule.as_ptr();
    assert_eq!(rule.attr.permissions, Permission::NamespaceUse as u64);
    assert_eq!(rule.attr.allowed_namespace_types, 0);
    assert_eq!(rule.attr.quiet_namespace_types, ns_net);

    // Combined allowed and quiet masks (including chained OR quiet calls) fill attr via as_ptr().
    let ns_ipc = libc::CLONE_NEWIPC as u64;
    let mut state = CompatState::Init;
    let mut rule = NamespaceRule::new(ns_uts)
        .quiet_namespace_types(ns_net)
        .quiet_namespace_types(ns_ipc)
        .try_compat(ABI::V12, CompatLevel::HardRequirement, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(state, CompatState::Full);
    assert_eq!(rule.add_rule_flags(), 0);
    let _ = rule.as_ptr();
    assert_eq!(rule.attr.permissions, Permission::NamespaceUse as u64);
    assert_eq!(rule.attr.allowed_namespace_types, ns_uts);
    assert_eq!(rule.attr.quiet_namespace_types, ns_net | ns_ipc);

    // Non-empty rule degrades on ABI < V12 under BestEffort/SoftRequirement and errors under
    // HardRequirement.
    let mut state = CompatState::Init;
    assert!(NamespaceRule::new(ns_uts)
        .try_compat(ABI::V11, CompatLevel::BestEffort, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::No);

    let mut state = CompatState::Init;
    assert!(NamespaceRule::new(ns_uts)
        .try_compat(ABI::V11, CompatLevel::SoftRequirement, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::Dummy);

    let mut state = CompatState::Init;
    assert!(matches!(
        NamespaceRule::new(ns_uts).try_compat(ABI::V11, CompatLevel::HardRequirement, &mut state),
        Err(CompatError::Access(AccessError::Incompatible { access }))
            if access == Permission::NamespaceUse
    ));

    // Unhandled permission is rejected by check_consistency().
    let ruleset = Ruleset::from(ABI::V12)
        .handle_access(Permission::CapabilityUse)
        .unwrap();
    assert!(matches!(
        RulesetCreated::new(ruleset, None)
            .add_rule(NamespaceRule::new(ns_uts))
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Permission(AddRuleError::UnhandledAccess {
            access,
            incompatible,
        })) if access == Permission::NamespaceUse && incompatible == Permission::NamespaceUse
    ));
}

#[test]
fn capability_rule_compatibility() {
    use crate::*;

    let cap_chown = 1u64 << 0;
    let cap_sys_admin = 1u64 << 21;

    // Empty rules are rejected deterministically regardless of ABI or CompatLevel.
    for abi in [ABI::V11, ABI::V12] {
        for level in [
            CompatLevel::BestEffort,
            CompatLevel::SoftRequirement,
            CompatLevel::HardRequirement,
        ] {
            let mut state = CompatState::Init;
            assert!(matches!(
                CapabilityRule::new(0).try_compat(abi, level, &mut state),
                Err(CompatError::Access(AccessError::Empty))
            ));
            assert_eq!(state, CompatState::Dummy);
        }
    }

    // Quiet-only rule is valid on ABI::V12 and fills attr via as_ptr().
    let mut state = CompatState::Init;
    let mut rule = CapabilityRule::new(0)
        .quiet_capabilities(cap_sys_admin)
        .try_compat(ABI::V12, CompatLevel::HardRequirement, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(state, CompatState::Full);
    assert_eq!(rule.add_rule_flags(), 0);
    let _ = rule.as_ptr();
    assert_eq!(rule.attr.permissions, Permission::CapabilityUse as u64);
    assert_eq!(rule.attr.allowed_capabilities, 0);
    assert_eq!(rule.attr.quiet_capabilities, cap_sys_admin);

    // Combined allowed and quiet masks (including chained OR quiet calls) fill attr via as_ptr().
    let cap_net_raw = 1u64 << 13;
    let mut state = CompatState::Init;
    let mut rule = CapabilityRule::new(cap_chown)
        .quiet_capabilities(cap_sys_admin)
        .quiet_capabilities(cap_net_raw)
        .try_compat(ABI::V12, CompatLevel::HardRequirement, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(state, CompatState::Full);
    assert_eq!(rule.add_rule_flags(), 0);
    let _ = rule.as_ptr();
    assert_eq!(rule.attr.permissions, Permission::CapabilityUse as u64);
    assert_eq!(rule.attr.allowed_capabilities, cap_chown);
    assert_eq!(rule.attr.quiet_capabilities, cap_sys_admin | cap_net_raw);

    // Non-empty rule degrades on ABI < V12 under BestEffort/SoftRequirement and errors under
    // HardRequirement.
    let mut state = CompatState::Init;
    assert!(CapabilityRule::new(cap_chown)
        .try_compat(ABI::V11, CompatLevel::BestEffort, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::No);

    let mut state = CompatState::Init;
    assert!(CapabilityRule::new(cap_chown)
        .try_compat(ABI::V11, CompatLevel::SoftRequirement, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::Dummy);

    let mut state = CompatState::Init;
    assert!(matches!(
        CapabilityRule::new(cap_chown).try_compat(
            ABI::V11,
            CompatLevel::HardRequirement,
            &mut state
        ),
        Err(CompatError::Access(AccessError::Incompatible { access }))
            if access == Permission::CapabilityUse
    ));

    // Unhandled permission is rejected by check_consistency().
    let ruleset = Ruleset::from(ABI::V12)
        .handle_access(Permission::NamespaceUse)
        .unwrap();
    assert!(matches!(
        RulesetCreated::new(ruleset, None)
            .add_rule(CapabilityRule::new(cap_chown))
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Permission(AddRuleError::UnhandledAccess {
            access,
            incompatible,
        })) if access == Permission::CapabilityUse && incompatible == Permission::CapabilityUse
    ));
}

#[test]
fn ruleset_created_try_clone_permissions() {
    use crate::*;

    let ruleset = Ruleset::from(ABI::V12)
        .handle_access(Permission::from_all(ABI::V12))
        .unwrap();
    let cloned = RulesetCreated::new(ruleset, None).try_clone().unwrap();
    assert_eq!(cloned.permissions.access, Permission::from_all(ABI::V12));
    assert_eq!(
        cloned.permissions.resolve(ABI::V12).access,
        Permission::from_all(ABI::V12)
    );
}
