// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::compat::{private::OptionCompatLevelMut, try_compat_binary};
use crate::ruleset::QuietRuleCompatibility;
use crate::{
    uapi, Access, AddRuleError, AddRulesError, CompatError, CompatLevel, CompatResult, CompatState,
    Compatible, HandleAccessError, HandleAccessesError, HandledAccess, PrivateHandledAccess,
    PrivateQuietHandledAccess, PrivateQuietRule, PrivateRule, QuietHandledAccess, QuietRule, Rule,
    Ruleset, RulesetCreated, TailoredCompatLevel, TryCompat, ABI,
};
use enumflags2::{bitflags, BitFlags};
use std::mem::zeroed;

/// Network access right.
///
/// Each variant of `AccessNet` is an [access right](https://www.kernel.org/doc/html/latest/userspace-api/landlock.html#access-rights)
/// for the network.
/// A set of access rights can be created with [`BitFlags<AccessNet>`](BitFlags).
///
/// # Example
///
/// ```
/// use landlock::{ABI, Access, AccessNet, BitFlags, make_bitflags};
///
/// let bind = AccessNet::BindTcp;
///
/// let bind_set: BitFlags<AccessNet> = bind.into();
///
/// let bind_connect = make_bitflags!(AccessNet::{BindTcp | ConnectTcp});
///
/// let net_v4 = AccessNet::from_all(ABI::V4);
///
/// assert_eq!(bind_connect, net_v4);
/// ```
///
/// # Warning
///
/// To avoid unknown restrictions **don't use `BitFlags::<AccessNet>::all()` nor `BitFlags::ALL`**,
/// but use a version you tested and vetted instead,
/// for instance [`AccessNet::from_all(ABI::V4)`](Access::from_all).
/// Direct use of **the [`BitFlags`] API is deprecated**.
/// See [`ABI`] for the rationale and help to test it.
#[bitflags]
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessNet {
    /// Bind to a TCP port.
    BindTcp = uapi::LANDLOCK_ACCESS_NET_BIND_TCP as u64,
    /// Connect to a TCP port.
    ConnectTcp = uapi::LANDLOCK_ACCESS_NET_CONNECT_TCP as u64,
    /// Bind to a UDP port.
    ///
    /// This also covers the implicit bind to an ephemeral port performed by the
    /// kernel when setting the remote peer of a socket or sending a first
    /// datagram from an unbound socket.  See [`AccessNet::ConnectSendUdp`].
    BindUdp = uapi::LANDLOCK_ACCESS_NET_BIND_UDP as u64,
    /// Set the remote port of a UDP socket with `connect(2)`, or send a datagram
    /// to an explicit remote port with e.g. `sendto(2)` or `sendmsg(2)`,
    /// ignoring any destination already pre-set on the socket.
    ///
    /// Because the kernel auto-binds an unbound UDP socket to an ephemeral local
    /// port when doing so, a ruleset handling both this right and
    /// [`AccessNet::BindUdp`] must also allow that bind: either grant [`AccessNet::BindUdp`]
    /// on port 0 (i.e. any ephemeral port), or grant it on a specific port and
    /// `bind(2)` that port first, or use a socket bound before the ruleset was
    /// enforced.
    ///
    /// Note that sending a datagram to an `AF_UNSPEC` destination address family
    /// is not supported for IPv6 UDP sockets; a `NULL` address must be used
    /// instead.
    ConnectSendUdp = uapi::LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP as u64,
}

/// # Warning
///
/// If `ABI <= ABI::V3`, `AccessNet::from_all()` returns an empty `BitFlags<AccessNet>`, which
/// makes `Ruleset::handle_access(AccessNet::from_all(ABI::V3))` return an error.
impl Access for AccessNet {
    fn from_all(abi: ABI) -> BitFlags<Self> {
        match abi {
            ABI::Unsupported | ABI::V1 | ABI::V2 | ABI::V3 => BitFlags::EMPTY,
            ABI::V4 | ABI::V5 | ABI::V6 | ABI::V7 | ABI::V8 | ABI::V9 => {
                AccessNet::BindTcp | AccessNet::ConnectTcp
            }
            ABI::V10 | ABI::V11 | ABI::V12 => {
                Self::from_all(ABI::V9) | AccessNet::BindUdp | AccessNet::ConnectSendUdp
            }
        }
    }
}

#[test]
fn access_net_from_all() {
    let tcp = AccessNet::BindTcp | AccessNet::ConnectTcp;
    let udp = AccessNet::BindUdp | AccessNet::ConnectSendUdp;

    assert_eq!(AccessNet::from_all(ABI::V3), BitFlags::EMPTY);
    assert_eq!(AccessNet::from_all(ABI::V4), tcp);
    assert_eq!(AccessNet::from_all(ABI::V9), tcp);
    assert_eq!(AccessNet::from_all(ABI::V10), tcp | udp);
    assert_eq!(AccessNet::from_all(ABI::V11), tcp | udp);
    assert_eq!(AccessNet::from_all(ABI::V12), tcp | udp);
}

impl HandledAccess for AccessNet {}

impl QuietHandledAccess for AccessNet {}

impl PrivateHandledAccess for AccessNet {
    fn ruleset_handle_access(
        ruleset: &mut Ruleset,
        access: BitFlags<Self>,
    ) -> Result<(), HandleAccessesError> {
        ruleset
            .net
            .request(access, &mut ruleset.compat)
            .map_err(HandleAccessError::Compat)?;
        Ok(())
    }

    fn ruleset_has_effective_quiet_access(ruleset: &RulesetCreated, abi: ABI) -> bool {
        !ruleset.net.resolve(abi).quiet.is_empty()
    }

    fn into_add_rules_error(error: AddRuleError<Self>) -> AddRulesError {
        AddRulesError::Net(error)
    }

    fn into_handle_accesses_error(error: HandleAccessError<Self>) -> HandleAccessesError {
        HandleAccessesError::Net(error)
    }
}

impl PrivateQuietHandledAccess for AccessNet {
    fn ruleset_quiet_access(
        ruleset: &mut Ruleset,
        access: BitFlags<Self>,
    ) -> Result<(), HandleAccessesError> {
        ruleset
            .net
            .request_quiet(access, &mut ruleset.compat)
            .map_err(HandleAccessError::Compat)?;
        Ok(())
    }
}

/// Landlock rule for a network port.
///
/// # Example
///
/// ```
/// use landlock::{AccessNet, NetPort};
///
/// fn bind_http() -> NetPort {
///     NetPort::new(80, AccessNet::BindTcp)
/// }
/// ```
#[derive(Debug)]
pub struct NetPort {
    attr: uapi::landlock_net_port_attr,
    // Only 16-bit port make sense for now.
    port: u16,
    allowed_access: BitFlags<AccessNet>,
    compat_level: Option<CompatLevel>,
    quiet: bool,
    quiet_compatibility: QuietRuleCompatibility,
}

// If we need support for 32 or 64 ports, we'll add a new_32() or a new_64() method returning a
// Result with a potential overflow error.
impl NetPort {
    /// Creates a new TCP or UDP port rule.
    ///
    /// As defined by the Linux ABI, `port` with a value of `0` means that bindings will be
    /// allowed for a port range defined by `/proc/sys/net/ipv4/ip_local_port_range`.
    pub fn new<A>(port: u16, access: A) -> Self
    where
        A: Into<BitFlags<AccessNet>>,
    {
        NetPort {
            // Invalid access-rights until as_ptr() is called.
            attr: unsafe { zeroed() },
            port,
            allowed_access: access.into(),
            compat_level: None,
            quiet: false,
            quiet_compatibility: QuietRuleCompatibility::Unsupported,
        }
    }
}

impl Rule<AccessNet> for NetPort {}

impl QuietRule<AccessNet> for NetPort {}

impl PrivateQuietRule<AccessNet> for NetPort {
    fn set_quiet(&mut self, quiet: bool) {
        self.quiet = quiet;
    }
}

impl PrivateRule<AccessNet> for NetPort {
    const TYPE_ID: uapi::landlock_rule_type = uapi::landlock_rule_type_LANDLOCK_RULE_NET_PORT;

    fn as_ptr(&mut self) -> *const libc::c_void {
        self.attr.port = self.port as u64;
        self.attr.allowed_access = self.allowed_access.bits();
        &self.attr as *const _ as _
    }

    fn check_consistency(&self, ruleset: &RulesetCreated) -> Result<(), AddRulesError> {
        // Checks that this rule doesn't contain a superset of the access-rights handled by the
        // ruleset.  This check is about requested but not ABI-resolved access rights.
        // Indeed, we want to get a deterministic behavior, i.e. not based on the running kernel
        // (which is handled by Ruleset and RulesetCreated).
        if !ruleset.net.access.contains(self.allowed_access) {
            return Err(AddRuleError::UnhandledAccess {
                access: self.allowed_access,
                incompatible: self.allowed_access & !ruleset.net.access,
            }
            .into());
        }
        if self.quiet && ruleset.net.quiet.is_empty() {
            return Err(AddRuleError::<AccessNet>::MissingQuietAccess.into());
        }
        Ok(())
    }

    fn set_quiet_compatibility(&mut self, compatibility: QuietRuleCompatibility) {
        self.quiet_compatibility = compatibility;
    }

    fn add_rule_flags(&self) -> u32 {
        if self.quiet {
            uapi::LANDLOCK_ADD_RULE_QUIET
        } else {
            0
        }
    }
}

#[test]
fn quiet_net_port_compatibility() {
    use crate::*;

    let mut state = CompatState::Init;
    let mut rule = NetPort::new(80, BitFlags::<AccessNet>::EMPTY).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::SupportedEffective);
    let rule = rule
        .try_compat(ABI::V10, CompatLevel::BestEffort, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(rule.add_rule_flags(), uapi::LANDLOCK_ADD_RULE_QUIET);
    assert_eq!(state, CompatState::Full);

    // Models a future access right unsupported by a kernel that supports quiet rules.
    let mut state = CompatState::Init;
    let mut rule = NetPort::new(80, AccessNet::BindUdp).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::SupportedEffective);
    let rule = rule
        .try_compat(ABI::V9, CompatLevel::BestEffort, &mut state)
        .unwrap()
        .unwrap();
    assert!(rule.allowed_access.is_empty());
    assert_eq!(rule.add_rule_flags(), uapi::LANDLOCK_ADD_RULE_QUIET);
    assert_eq!(state, CompatState::Partial);

    // Quiet support is distinct from whether this ruleset has an effective
    // quiet mask for the rule category.
    let mut state = CompatState::Partial;
    let mut rule = NetPort::new(80, BitFlags::<AccessNet>::EMPTY).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::SupportedIneffective);
    assert!(rule
        .try_compat(ABI::V10, CompatLevel::HardRequirement, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::Partial);

    let mut state = CompatState::Partial;
    let mut rule = NetPort::new(80, AccessNet::BindTcp).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::SupportedIneffective);
    let rule = rule
        .try_compat(ABI::V10, CompatLevel::HardRequirement, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(rule.add_rule_flags(), 0);
    assert_eq!(state, CompatState::Partial);

    let mut state = CompatState::Dummy;
    let mut rule = NetPort::new(80, BitFlags::<AccessNet>::EMPTY).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::SupportedIneffective);
    assert!(rule
        .try_compat(ABI::V10, CompatLevel::SoftRequirement, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::Dummy);

    let mut state = CompatState::Init;
    let mut rule = NetPort::new(80, BitFlags::<AccessNet>::EMPTY).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::Unsupported);
    assert!(rule
        .try_compat(ABI::V9, CompatLevel::SoftRequirement, &mut state)
        .unwrap()
        .is_none());
    assert_eq!(state, CompatState::Dummy);

    let mut state = CompatState::Init;
    let mut rule = NetPort::new(80, AccessNet::BindTcp).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::Unsupported);
    let rule = rule
        .try_compat(ABI::V9, CompatLevel::BestEffort, &mut state)
        .unwrap()
        .unwrap();
    assert_eq!(rule.add_rule_flags(), 0);
    assert_eq!(state, CompatState::Partial);

    let mut state = CompatState::Init;
    let mut rule = NetPort::new(80, BitFlags::<AccessNet>::EMPTY).quiet(true);
    rule.set_quiet_compatibility(QuietRuleCompatibility::Unsupported);
    assert!(matches!(
        rule.try_compat(ABI::V9, CompatLevel::HardRequirement, &mut state),
        Err(CompatError::QuietNotSupported)
    ));
    assert_eq!(state, CompatState::Full);
}

#[test]
fn net_port_check_consistency() {
    use crate::*;

    let bind = AccessNet::BindTcp;
    let bind_connect = bind | AccessNet::ConnectTcp;

    assert!(matches!(
        Ruleset::from(ABI::Unsupported)
            .handle_access(bind)
            .unwrap()
            .create()
            .unwrap()
            .add_rule(NetPort::new(1, bind_connect))
            .unwrap_err(),
        RulesetError::AddRules(AddRulesError::Net(AddRuleError::UnhandledAccess { access, incompatible }))
            if access == bind_connect && incompatible == AccessNet::ConnectTcp
    ));
}

impl TryCompat<AccessNet> for NetPort {
    fn try_compat_children<L>(
        mut self,
        abi: ABI,
        parent_level: L,
        compat_state: &mut CompatState,
    ) -> Result<Option<Self>, CompatError<AccessNet>>
    where
        L: Into<CompatLevel>,
    {
        let level = self.tailored_compat_level(parent_level);
        let requested_quiet = self.quiet;
        if self.quiet {
            let (supported, effective) = match self.quiet_compatibility {
                QuietRuleCompatibility::Unsupported => (false, false),
                QuietRuleCompatibility::SupportedIneffective => (true, false),
                QuietRuleCompatibility::SupportedEffective => (true, true),
            };
            self.quiet = try_compat_binary(supported, level, compat_state, || {
                CompatError::<AccessNet>::QuietNotSupported
            })?;
            // Quiet may be supported but have no effect after every quiet
            // access in this rule category has degraded away.  The ruleset
            // compatibility state already records that degradation.
            if self.quiet && !effective {
                self.quiet = false;
            }
        }
        // Empty allowed access is meaningful only while the rule remains quiet.
        if requested_quiet && self.allowed_access.is_empty() {
            return Ok(self.quiet.then_some(self));
        }
        // Checks with our own compatibility level, if any.
        self.allowed_access = match self.allowed_access.try_compat(abi, level, compat_state)? {
            Some(a) => a,
            None if self.quiet => BitFlags::EMPTY,
            None => return Ok(None),
        };
        Ok(Some(self))
    }

    fn try_compat_inner(
        &mut self,
        _abi: ABI,
    ) -> Result<CompatResult<AccessNet>, CompatError<AccessNet>> {
        Ok(CompatResult::Full)
    }
}

impl OptionCompatLevelMut for NetPort {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat_level
    }
}

impl OptionCompatLevelMut for &mut NetPort {
    fn as_option_compat_level_mut(&mut self) -> &mut Option<CompatLevel> {
        &mut self.compat_level
    }
}

impl Compatible for NetPort {}

impl Compatible for &mut NetPort {}
