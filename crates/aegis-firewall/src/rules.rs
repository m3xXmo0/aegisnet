//! Rule validation, in-memory matching and compilation into WFP filter descriptions.
//!
//! Matching and compilation share [`StoredRule::weight`], so the in-memory verdict and the
//! filter that wins inside the AegisNet sublayer always agree.

use crate::dns::DomainIndex;
use crate::error::FirewallError;
use aegis_types::{
    AskToConnectPrompt, ConnectionRecord, Direction, FirewallRule, FirewallRuleTarget, Protocol,
    RuleAction,
};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::LazyLock;

type Result<T> = std::result::Result<T, FirewallError>;

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(FirewallError::InvalidRule(message.into()))
}

/// An IP network with its host bits cleared. IPv4-mapped IPv6 input becomes IPv4, so that every
/// notation of a network compares equal. [`Self::in_family`] maps it back for WFP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let (addr, prefix) = match addr {
            IpAddr::V6(v6) if (96..=128).contains(&prefix) => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), prefix - 96),
                None => (addr, prefix),
            },
            _ => (addr, prefix),
        };
        let addr = match addr {
            IpAddr::V4(v4) if prefix <= 32 => IpAddr::V4((u32::from(v4) & v4_mask(prefix)).into()),
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(v6) & mask).into())
            }
            _ => return None,
        };
        Some(Self { addr, prefix })
    }

    fn host(addr: IpAddr) -> Self {
        let addr = addr.to_canonical();
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Self { addr, prefix }
    }

    pub(crate) fn parse_cidr(cidr: &str) -> Result<Self> {
        cidr.split_once('/')
            .and_then(|(addr, prefix)| Self::new(addr.parse().ok()?, prefix.parse().ok()?))
            .map_or_else(|| invalid(format!("{cidr:?} is not a CIDR range")), Ok)
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4() && Self::new(ip, self.prefix) == Some(*self)
    }

    /// The network as the WFP layers of one address family see it, if they can. An IPv4 host is
    /// `::ffff:a.b.c.d` on the IPv6 layers when a dual-stack socket talks to it.
    fn in_family(self, ipv6: bool) -> Option<Self> {
        match self.addr {
            IpAddr::V4(v4) if ipv6 => Some(Self {
                addr: v4.to_ipv6_mapped().into(),
                prefix: self.prefix + 96,
            }),
            addr => (addr.is_ipv6() == ipv6).then_some(self),
        }
    }

    pub(crate) fn addr(&self) -> IpAddr {
        self.addr
    }

    pub(crate) fn prefix(&self) -> u8 {
        self.prefix
    }
}

pub(crate) fn v4_mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

/// Parses an address, dropping an IPv6 zone such as `%12`.
fn parse_ip(ip: &str) -> Option<IpAddr> {
    let addr: IpAddr = ip.split('%').next()?.trim().parse().ok()?;
    Some(addr.to_canonical())
}

/// Lowercases a DNS name and strips its root dot.
pub(crate) fn normalize_domain(domain: &str) -> Result<String> {
    let name = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(label_ok) || name.parse::<IpAddr>().is_ok() {
        return invalid(format!(
            "{domain:?} is not a domain name (use punycode for international names)"
        ));
    }
    Ok(name)
}

fn normalize_exe(path: &str) -> String {
    path.trim().replace('/', "\\").to_lowercase()
}

fn non_blank(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// A traffic flow in the form rules are matched against.
pub(crate) struct Flow {
    exe: String,
    protocol: Protocol,
    direction: Direction,
    ip: Option<IpAddr>,
    port: u16,
    domain: Option<String>,
    /// Loopback traffic, or a bound UDP socket without a peer.
    own_machine: bool,
}

impl Flow {
    fn new(
        exe: &str,
        protocol: Protocol,
        direction: Direction,
        ip: &str,
        port: u16,
        domain: Option<&str>,
    ) -> Self {
        let ip = parse_ip(ip);
        Self {
            exe: normalize_exe(exe),
            protocol,
            direction,
            ip,
            port,
            domain: domain.and_then(|d| normalize_domain(d).ok()),
            own_machine: ip.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified()),
        }
    }

    /// Whether the default outbound policy and Ask-to-Connect apply.
    pub(crate) fn leaves_machine(&self) -> bool {
        self.direction == Direction::Outbound && !self.own_machine
    }
}

impl From<&ConnectionRecord> for Flow {
    fn from(c: &ConnectionRecord) -> Self {
        let flow = Self::new(
            &c.process.exe_path,
            c.protocol,
            c.direction,
            &c.remote_ip,
            c.remote_port,
            c.domain.as_deref(),
        );
        Self {
            // Windows also loops back traffic to the machine's own network address.
            own_machine: flow.own_machine || c.local_ip == c.remote_ip,
            ..flow
        }
    }
}

impl From<&AskToConnectPrompt> for Flow {
    fn from(p: &AskToConnectPrompt) -> Self {
        Self::new(
            &p.process.exe_path,
            p.protocol,
            Direction::Outbound,
            &p.remote_ip,
            p.remote_port,
            p.domain.as_deref(),
        )
    }
}

/// Validated form of [`FirewallRuleTarget`]; all present fields must match.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTarget {
    exe: Option<String>,
    net: Option<IpNet>,
    domain: Option<String>,
    port: Option<u16>,
    protocol: Option<Protocol>,
    direction: Option<Direction>,
}

impl ParsedTarget {
    fn parse(target: &FirewallRuleTarget) -> Result<Self> {
        let exe = non_blank(&target.exe_path).map(normalize_exe);
        if exe.as_deref().is_some_and(|e| e.contains('\0')) {
            return invalid("executable path contains a NUL character");
        }
        let ip = match non_blank(&target.remote_ip) {
            Some(ip) => match parse_ip(ip) {
                Some(addr) => Some(IpNet::host(addr)),
                None => return invalid(format!("{ip:?} is not an IP address")),
            },
            None => None,
        };
        let cidr = non_blank(&target.remote_cidr)
            .map(IpNet::parse_cidr)
            .transpose()?;
        // WFP ORs conditions on the same field, so the two are intersected here instead.
        let net = match (ip, cidr) {
            (Some(ip), Some(cidr)) if !cidr.contains(ip.addr) => {
                return invalid("remoteIp lies outside remoteCidr, the rule can never match");
            }
            (ip, cidr) => ip.or(cidr),
        };
        let parsed = Self {
            exe,
            net,
            domain: non_blank(&target.domain)
                .map(normalize_domain)
                .transpose()?,
            port: target.remote_port.filter(|port| *port != 0),
            protocol: target.protocol,
            direction: target.direction,
        };
        match parsed {
            Self {
                exe: None,
                net: None,
                domain: None,
                port: None,
                protocol: None,
                direction: None,
            } => invalid("the target is empty and would match all traffic"),
            Self {
                protocol: Some(Protocol::Other),
                ..
            } => invalid("protocol \"other\" cannot be expressed as a filter"),
            Self {
                protocol: Some(Protocol::Icmp),
                port: Some(_),
                ..
            } => invalid("ICMP has no ports"),
            parsed => Ok(parsed),
        }
    }

    /// Whether some outbound traffic falls under both this target and that of a quick rule.
    fn meets(&self, quick: &Self, dns: &DomainIndex) -> bool {
        self.direction != Some(Direction::Inbound)
            && (self.exe.is_none() || quick.exe.is_none() || self.exe == quick.exe)
            && quick.net.is_none_or(|host| {
                self.net.is_none_or(|net| net.contains(host.addr))
                    && self
                        .domain
                        .as_ref()
                        .is_none_or(|domain| dns.ips(domain).any(|ip| ip == host.addr))
            })
    }

    /// Whether this target only covers a part of what a quick rule is about.
    fn is_exception_to(&self, quick: &Self) -> bool {
        let one_program = self.exe.is_some() && quick.exe.is_none();
        let some_traffic = self.net.is_some()
            || self.domain.is_some()
            || self.port.is_some()
            || self.protocol.is_some();
        one_program || (quick.net.is_none() && some_traffic)
    }

    fn matches(&self, flow: &Flow, dns: &DomainIndex) -> bool {
        self.exe.as_ref().is_none_or(|exe| *exe == flow.exe)
            && self.port.is_none_or(|port| port == flow.port)
            && self.protocol.is_none_or(|p| p == flow.protocol)
            && self.direction.is_none_or(|d| d == flow.direction)
            && self
                .net
                .is_none_or(|net| flow.ip.is_some_and(|ip| net.contains(ip)))
            && self.domain.as_ref().is_none_or(|domain| {
                flow.domain.as_ref() == Some(domain)
                    || flow.ip.is_some_and(|ip| dns.ips(domain).any(|d| d == ip))
            })
    }
}

/// A validated rule plus its lifetime scope.
#[derive(Debug, Clone)]
pub(crate) struct StoredRule {
    pub(crate) rule: FirewallRule,
    /// Session rules come from "don't remember" decisions and are never listed or persisted.
    pub(crate) session: bool,
    target: ParsedTarget,
}

impl StoredRule {
    pub(crate) fn new(rule: FirewallRule, session: bool) -> Result<Self> {
        if rule.name.trim().is_empty() {
            return invalid("the name is empty");
        }
        let target = ParsedTarget::parse(&rule.target)?;
        if rule.action == RuleAction::Ask && target.direction == Some(Direction::Inbound) {
            return invalid("ask rules only apply to outbound traffic");
        }
        Ok(Self {
            rule,
            session,
            target,
        })
    }

    pub(crate) fn domain(&self) -> Option<&str> {
        self.target.domain.as_deref()
    }

    pub(crate) fn is_live(&self, now_ms: i64) -> bool {
        self.rule.enabled && !self.is_expired(now_ms)
    }

    pub(crate) fn is_expired(&self, now_ms: i64) -> bool {
        self.rule.expires_at_ms.is_some_and(|end| end <= now_ms)
    }

    /// Precedence: higher priority first; at equal priority saved rules beat session rules and
    /// block beats allow. Ask ranks last so that any answer to it takes effect.
    fn weight(&self) -> u64 {
        let rank = match (self.rule.action, self.session) {
            (RuleAction::Ask, _) => 0,
            (RuleAction::Allow, true) => 1,
            (RuleAction::Block, true) => 2,
            (RuleAction::Allow, false) => 3,
            (RuleAction::Block, false) => 4,
        };
        // Zero and one are left to `default_block`.
        (u64::from(self.rule.priority) + 1) << 3 | rank
    }

    fn matches(&self, flow: &Flow, dns: &DomainIndex) -> bool {
        let askable = self.rule.action != RuleAction::Ask || flow.direction == Direction::Outbound;
        askable && self.target.matches(flow, dns)
    }

    /// Expands the rule into WFP filters. Ask rules produce none: user-mode WFP cannot hold a
    /// connection open for an answer, so lower-priority filters keep deciding until then.
    fn compile(&self, dns: &DomainIndex) -> Vec<FilterSpec> {
        let block = match self.rule.action {
            RuleAction::Allow => false,
            RuleAction::Block => true,
            RuleAction::Ask => return Vec::new(),
        };
        let target = &self.target;
        let remotes: Vec<Option<IpNet>> = match &target.domain {
            Some(domain) => dns
                .ips(domain)
                .filter(|ip| target.net.is_none_or(|net| net.contains(*ip)))
                .map(|ip| Some(IpNet::host(ip)))
                .collect(),
            None => vec![target.net],
        };

        let mut specs = Vec::new();
        for remote in remotes {
            for direction in [Direction::Outbound, Direction::Inbound] {
                for ipv6 in [false, true] {
                    if target.direction.is_some_and(|d| d != direction) {
                        continue;
                    }
                    let remote = match remote.map(|net| net.in_family(ipv6)) {
                        Some(None) => continue,
                        Some(net) => net,
                        None => None,
                    };
                    specs.push(FilterSpec {
                        rule_id: self.rule.id.clone(),
                        block,
                        weight: self.weight(),
                        direction,
                        ipv6,
                        exe_path: target.exe.clone(),
                        remote,
                        remote_port: target.port,
                        protocol: target.protocol.and_then(|p| ip_protocol(p, ipv6)),
                        except_loopback: false,
                    });
                }
            }
        }
        specs
    }
}

/// Adds a rule for a program, an address or both, and makes sure that it decides:
///
/// - Opposite rules of the same scope are switched off.
/// - Others are outranked. Exceptions from an "allow", such as one blocked address of the
///   program, stay in force, whereas a "block" is without exception.
/// - A rule from an earlier time is used again, so that switching back and forth adds none.
///
/// Returns the rule in its final form.
pub(crate) fn add_quick_rule(
    rules: &mut Vec<StoredRule>,
    mut quick: StoredRule,
    dns: &DomainIndex,
    now_ms: i64,
) -> Result<FirewallRule> {
    if quick.target.exe.is_none() && quick.target.net.is_none() {
        return invalid("neither a program nor an address is given");
    }
    let action = quick.rule.action;
    let same_scope = |rule: &StoredRule| {
        rule.target.exe == quick.target.exe
            && rule.target.net == quick.target.net
            && rule.target.domain.is_none()
            && rule.target.direction != Some(Direction::Inbound)
            && !rule.target.is_exception_to(&quick.target)
    };
    for rule in rules.iter_mut().filter(|rule| same_scope(rule)) {
        // "Ask" is no contradiction. If necessary, it is outranked.
        if rule.rule.action != action && rule.rule.action != RuleAction::Ask {
            rule.rule.enabled = false;
        }
    }
    let rival = rules
        .iter()
        .filter(|rule| {
            rule.is_live(now_ms)
                && rule.rule.action != action
                && rule.weight() > quick.weight()
                && rule.target.meets(&quick.target, dns)
                && (action == RuleAction::Block || !rule.target.is_exception_to(&quick.target))
        })
        .max_by_key(|rule| rule.rule.priority);
    let priority = match rival.map(|rule| (&rule.rule.name, rule.rule.priority.checked_add(1))) {
        Some((name, None)) => {
            return invalid(format!(
                "the rule {name:?} has the highest priority there is"
            ))
        }
        Some((_, Some(priority))) => priority,
        None => quick.rule.priority,
    };

    let earlier = rules.iter().position(|rule| {
        !rule.session
            && rule.rule.action == action
            && rule.rule.expires_at_ms.is_none()
            && rule.target.port.is_none()
            && rule.target.protocol.is_none()
            && same_scope(rule)
    });
    if let Some(index) = earlier {
        let rule = &mut rules[index].rule;
        rule.enabled = true;
        rule.priority = rule.priority.max(priority);
        return Ok(rule.clone());
    }
    quick.rule.priority = priority;
    rules.push(quick.clone());
    Ok(quick.rule)
}

fn ip_protocol(protocol: Protocol, ipv6: bool) -> Option<u8> {
    match protocol {
        Protocol::Tcp => Some(6),
        Protocol::Udp => Some(17),
        Protocol::Icmp if ipv6 => Some(58),
        Protocol::Icmp => Some(1),
        // Rejected by `ParsedTarget::parse`.
        Protocol::Other => None,
    }
}

/// One WFP filter, independent of the Win32 types that will carry it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FilterSpec {
    pub(crate) rule_id: String,
    pub(crate) block: bool,
    pub(crate) weight: u64,
    pub(crate) direction: Direction,
    pub(crate) ipv6: bool,
    pub(crate) exe_path: Option<String>,
    pub(crate) remote: Option<IpNet>,
    pub(crate) remote_port: Option<u16>,
    pub(crate) protocol: Option<u8>,
    pub(crate) except_loopback: bool,
}

/// Filters behind a default outbound policy of "block". They rank below every rule.
///
/// Name resolution, DHCP and IPv6 neighbour discovery stay open. Without them the machine would
/// lose its address, and no rule that allows an application could make it work.
pub(crate) fn default_block() -> &'static [FilterSpec] {
    static FILTERS: LazyLock<Vec<FilterSpec>> = LazyLock::new(|| {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        // Hosts the DNS and DHCP clients of Windows.
        let svchost = normalize_exe(&format!("{root}\\System32\\svchost.exe"));
        let permit = |ipv6| FilterSpec {
            rule_id: "default outbound policy".to_owned(),
            block: false,
            weight: 1,
            direction: Direction::Outbound,
            ipv6,
            exe_path: None,
            remote: None,
            remote_port: None,
            protocol: None,
            except_loopback: false,
        };
        let mut filters = Vec::new();
        for ipv6 in [false, true] {
            filters.push(FilterSpec {
                block: true,
                weight: 0,
                except_loopback: true,
                ..permit(ipv6)
            });
            let dhcp = if ipv6 { 547 } else { 67 };
            let services = [
                (Protocol::Udp, 53),
                (Protocol::Tcp, 53),
                (Protocol::Udp, dhcp),
            ];
            filters.extend(services.map(|(protocol, port)| FilterSpec {
                exe_path: Some(svchost.clone()),
                remote_port: Some(port),
                protocol: ip_protocol(protocol, ipv6),
                ..permit(ipv6)
            }));
        }
        // Link-local and multicast addresses, where neighbours and routers answer.
        let nearby = [(0xfe80, 10), (0xff00, 8)];
        filters.extend(nearby.map(|(first, prefix)| FilterSpec {
            remote: IpNet::new(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0).into(), prefix),
            protocol: ip_protocol(Protocol::Icmp, true),
            ..permit(true)
        }));
        filters
    });
    &FILTERS
}

/// Whether [`default_block`] lets a flow pass that leaves the machine.
pub(crate) fn is_essential(flow: &Flow) -> bool {
    let matches = |spec: &FilterSpec| {
        spec.exe_path.as_ref().is_none_or(|exe| *exe == flow.exe)
            && spec.remote_port.is_none_or(|port| port == flow.port)
            && spec.protocol == ip_protocol(flow.protocol, spec.ipv6)
            && flow.ip.is_some_and(|ip| {
                ip.is_ipv6() == spec.ipv6 && spec.remote.is_none_or(|net| net.contains(ip))
            })
    };
    default_block()
        .iter()
        .any(|spec| !spec.block && matches(spec))
}

/// Index of the live rule that decides `flow`.
pub(crate) fn evaluate(
    rules: &[StoredRule],
    flow: &Flow,
    dns: &DomainIndex,
    now_ms: i64,
) -> Option<usize> {
    rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.is_live(now_ms) && rule.matches(flow, dns))
        .max_by_key(|(_, rule)| rule.weight())
        .map(|(index, _)| index)
}

pub(crate) fn compile(rules: &[StoredRule], dns: &DomainIndex, now_ms: i64) -> Vec<FilterSpec> {
    rules
        .iter()
        .filter(|rule| rule.is_live(now_ms))
        .flat_map(|rule| rule.compile(dns))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r"C:\Apps\App.exe";

    fn target() -> FirewallRuleTarget {
        FirewallRuleTarget {
            exe_path: None,
            remote_ip: None,
            remote_cidr: None,
            domain: None,
            remote_port: None,
            protocol: None,
            direction: None,
        }
    }

    fn app() -> FirewallRuleTarget {
        FirewallRuleTarget {
            exe_path: Some(APP.into()),
            ..target()
        }
    }

    fn rule(
        id: &str,
        action: RuleAction,
        priority: u16,
        target: FirewallRuleTarget,
    ) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            name: id.into(),
            enabled: true,
            action,
            target,
            priority,
            notes: None,
            hit_count: 0,
            created_at_ms: 0,
            expires_at_ms: None,
        }
    }

    fn stored(
        id: &str,
        action: RuleAction,
        priority: u16,
        target: FirewallRuleTarget,
    ) -> StoredRule {
        StoredRule::new(rule(id, action, priority, target), false).unwrap()
    }

    fn block(target: FirewallRuleTarget) -> StoredRule {
        stored("r", RuleAction::Block, 100, target)
    }

    fn flow(ip: &str, port: u16) -> Flow {
        Flow::new(APP, Protocol::Tcp, Direction::Outbound, ip, port, None)
    }

    fn winner<'a>(rules: &'a [StoredRule], flow: &Flow) -> Option<&'a str> {
        evaluate(rules, flow, &DomainIndex::default(), 0).map(|i| rules[i].rule.id.as_str())
    }

    fn rejects(target: FirewallRuleTarget) -> bool {
        matches!(
            StoredRule::new(rule("r", RuleAction::Block, 1, target), false),
            Err(FirewallError::InvalidRule(_))
        )
    }

    // --- CIDR ---

    #[test]
    fn cidr_clears_host_bits_and_matches_boundaries() {
        let net = IpNet::parse_cidr("10.1.2.3/8").unwrap();
        assert_eq!(net.addr(), "10.0.0.0".parse::<IpAddr>().unwrap());
        assert!(net.contains("10.255.255.255".parse().unwrap()));
        assert!(!net.contains("11.0.0.0".parse().unwrap()));
    }

    #[test]
    fn cidr_supports_ipv6_and_extreme_prefixes() {
        let net = IpNet::parse_cidr("2001:db8::/32").unwrap();
        assert!(net.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!net.contains("2001:db9::".parse().unwrap()));

        let all = IpNet::parse_cidr("0.0.0.0/0").unwrap();
        assert!(all.contains("255.255.255.255".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()));
        assert!(IpNet::parse_cidr("::/0")
            .unwrap()
            .contains("ffff::".parse().unwrap()));

        let host = IpNet::parse_cidr("1.2.3.4/32").unwrap();
        assert!(host.contains("1.2.3.4".parse().unwrap()));
        assert!(!host.contains("1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn cidr_treats_ipv4_mapped_ipv6_as_ipv4() {
        let net = IpNet::parse_cidr("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(net, IpNet::parse_cidr("10.0.0.0/8").unwrap());
        assert!(net.contains("::ffff:10.9.9.9".parse().unwrap()));
    }

    #[test]
    fn cidr_rejects_malformed_input() {
        for bad in [
            "",
            "/",
            "10.0.0.0",
            "10.0.0.0/",
            "10.0.0.0/33",
            "::/129",
            "10.0.0/8",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "example.com/8",
        ] {
            assert!(IpNet::parse_cidr(bad).is_err(), "{bad:?} was accepted");
        }
    }

    // --- Validation ---

    #[test]
    fn validation_rejects_targets_that_cannot_work() {
        assert!(rejects(target()));
        assert!(rejects(FirewallRuleTarget {
            exe_path: Some("  ".into()),
            remote_port: Some(0),
            ..target()
        }));
        assert!(rejects(FirewallRuleTarget {
            remote_ip: Some("1.2.3".into()),
            ..target()
        }));
        assert!(rejects(FirewallRuleTarget {
            remote_ip: Some("8.8.8.8".into()),
            remote_cidr: Some("10.0.0.0/8".into()),
            ..target()
        }));
        assert!(rejects(FirewallRuleTarget {
            protocol: Some(Protocol::Other),
            ..app()
        }));
        assert!(rejects(FirewallRuleTarget {
            protocol: Some(Protocol::Icmp),
            remote_port: Some(80),
            ..target()
        }));
        for domain in [
            "https://a.test",
            "a..test",
            "1.2.3.4",
            "bücher.test",
            "*.a.test",
        ] {
            assert!(
                rejects(FirewallRuleTarget {
                    domain: Some(domain.into()),
                    ..target()
                }),
                "{domain:?} was accepted"
            );
        }
    }

    #[test]
    fn validation_rejects_inbound_ask_rules_and_blank_names() {
        let inbound = FirewallRuleTarget {
            direction: Some(Direction::Inbound),
            ..app()
        };
        assert!(StoredRule::new(rule("r", RuleAction::Ask, 1, inbound), false).is_err());
        let mut unnamed = rule("r", RuleAction::Block, 1, app());
        unnamed.name = " ".into();
        assert!(StoredRule::new(unnamed, false).is_err());
    }

    // --- Matching ---

    #[test]
    fn matching_requires_every_target_field() {
        let rules = [block(FirewallRuleTarget {
            remote_cidr: Some("1.1.1.0/24".into()),
            remote_port: Some(443),
            protocol: Some(Protocol::Tcp),
            direction: Some(Direction::Outbound),
            ..app()
        })];
        assert!(winner(&rules, &flow("1.1.1.1", 443)).is_some());
        assert!(winner(&rules, &flow("1.1.2.1", 443)).is_none());
        assert!(winner(&rules, &flow("1.1.1.1", 80)).is_none());
        let with = |exe, protocol, direction| {
            winner(
                &rules,
                &Flow::new(exe, protocol, direction, "1.1.1.1", 443, None),
            )
        };
        assert!(with(r"C:\other.exe", Protocol::Tcp, Direction::Outbound).is_none());
        assert!(with(APP, Protocol::Udp, Direction::Outbound).is_none());
        assert!(with(APP, Protocol::Tcp, Direction::Inbound).is_none());
    }

    #[test]
    fn matching_ignores_path_case_slashes_and_ip_notation() {
        let by_app = [block(app())];
        let other_case = Flow::new(
            "c:/apps/APP.EXE",
            Protocol::Udp,
            Direction::Inbound,
            "::1",
            1,
            None,
        );
        assert!(winner(&by_app, &other_case).is_some());

        let by_ip = [block(FirewallRuleTarget {
            remote_ip: Some("1.2.3.4".into()),
            ..target()
        })];
        assert!(winner(&by_ip, &flow("::ffff:1.2.3.4", 1)).is_some());
        assert!(winner(&by_ip, &flow("not an ip", 1)).is_none());

        let link_local = [block(FirewallRuleTarget {
            remote_ip: Some("fe80::1".into()),
            ..target()
        })];
        assert!(winner(&link_local, &flow("fe80::1%12", 1)).is_some());
    }

    // --- Precedence ---

    #[test]
    fn higher_priority_wins_regardless_of_order_and_action() {
        let mut rules = vec![
            stored("block", RuleAction::Block, 100, app()),
            stored("allow", RuleAction::Allow, 200, app()),
            stored("ask", RuleAction::Ask, 150, app()),
        ];
        assert_eq!(winner(&rules, &flow("1.1.1.1", 443)), Some("allow"));
        rules.reverse();
        assert_eq!(winner(&rules, &flow("1.1.1.1", 443)), Some("allow"));
    }

    #[test]
    fn equal_priority_ranks_block_allow_session_ask() {
        let session = |id, action| StoredRule::new(rule(id, action, 100, app()), true).unwrap();
        let mut rules = vec![
            stored("block", RuleAction::Block, 100, app()),
            stored("allow", RuleAction::Allow, 100, app()),
            session("session-block", RuleAction::Block),
            session("session-allow", RuleAction::Allow),
            stored("ask", RuleAction::Ask, 100, app()),
        ];
        while !rules.is_empty() {
            let expected = rules[0].rule.id.clone();
            assert_eq!(
                winner(&rules, &flow("1.1.1.1", 443)),
                Some(expected.as_str())
            );
            rules.remove(0);
        }
    }

    #[test]
    fn priority_always_outweighs_the_tie_breaker() {
        let low = stored("low", RuleAction::Block, 99, app());
        let high = stored("high", RuleAction::Ask, 100, app());
        assert!(high.weight() > low.weight());
        let max = stored("max", RuleAction::Block, u16::MAX, app());
        assert!(max.weight() > high.weight());
    }

    #[test]
    fn default_block_ranks_below_every_rule() {
        let weakest = StoredRule::new(rule("r", RuleAction::Allow, 0, app()), true).unwrap();
        for spec in default_block() {
            assert!(spec.weight < weakest.weight());
            assert_eq!(spec.weight, u64::from(!spec.block), "a permit must win");
        }
        let blocks = default_block().iter().filter(|spec| spec.block);
        let blocks: Vec<_> = blocks.map(|s| (s.ipv6, s.except_loopback)).collect();
        assert_eq!(blocks, [(false, true), (true, true)]);
    }

    #[test]
    fn default_block_spares_only_what_keeps_the_network_alive() {
        let svchost = format!(
            "{}\\System32\\svchost.exe",
            std::env::var("SystemRoot").unwrap()
        );
        let essential = |exe: &str, protocol, ip, port| {
            is_essential(&Flow::new(
                exe,
                protocol,
                Direction::Outbound,
                ip,
                port,
                None,
            ))
        };
        assert!(essential(&svchost, Protocol::Udp, "9.9.9.9", 53));
        assert!(essential(&svchost, Protocol::Tcp, "2620:fe::fe", 53));
        assert!(essential(&svchost, Protocol::Udp, "255.255.255.255", 67));
        assert!(essential(&svchost, Protocol::Udp, "ff02::1:2", 547));
        assert!(essential("System", Protocol::Icmp, "ff02::1:ff00:1", 135));
        assert!(essential("System", Protocol::Icmp, "fe80::1", 135));

        assert!(!essential(APP, Protocol::Udp, "9.9.9.9", 53));
        assert!(!essential(&svchost, Protocol::Tcp, "9.9.9.9", 443));
        assert!(!essential(&svchost, Protocol::Udp, "9.9.9.9", 547));
        assert!(!essential("System", Protocol::Icmp, "2620:fe::fe", 128));
        assert!(!essential("System", Protocol::Icmp, "9.9.9.9", 8));
    }

    #[test]
    fn disabled_and_expired_rules_neither_match_nor_compile() {
        let mut disabled = block(app());
        disabled.rule.enabled = false;
        let mut expired = block(app());
        expired.rule.expires_at_ms = Some(1_000);
        let rules = [disabled, expired];
        let dns = DomainIndex::default();
        let flow = flow("1.1.1.1", 443);

        assert_eq!(evaluate(&rules, &flow, &dns, 999), Some(1));
        assert_eq!(evaluate(&rules, &flow, &dns, 1_000), None);
        assert!(!compile(&rules, &dns, 999).is_empty());
        assert!(compile(&rules, &dns, 1_000).is_empty());
    }

    #[test]
    fn ask_rules_only_match_outbound_and_compile_to_nothing() {
        let rules = [stored("ask", RuleAction::Ask, 100, app())];
        let inbound = Flow::new(APP, Protocol::Tcp, Direction::Inbound, "1.1.1.1", 1, None);
        assert_eq!(winner(&rules, &inbound), None);
        assert_eq!(winner(&rules, &flow("1.1.1.1", 1)), Some("ask"));
        assert!(compile(&rules, &DomainIndex::default(), 0).is_empty());
    }

    // --- Compilation ---

    #[test]
    fn app_rule_covers_both_directions_and_families() {
        let specs = block(app()).compile(&DomainIndex::default());
        let layers: Vec<_> = specs.iter().map(|s| (s.direction, s.ipv6)).collect();
        assert_eq!(
            layers,
            [
                (Direction::Outbound, false),
                (Direction::Outbound, true),
                (Direction::Inbound, false),
                (Direction::Inbound, true),
            ]
        );
        assert!(specs
            .iter()
            .all(|s| s.block && s.exe_path.as_deref() == Some(r"c:\apps\app.exe")));
    }

    #[test]
    fn ipv6_rule_uses_only_its_own_family() {
        let specs = block(FirewallRuleTarget {
            remote_cidr: Some("2001:db8::/32".into()),
            remote_port: Some(53),
            protocol: Some(Protocol::Udp),
            direction: Some(Direction::Outbound),
            ..target()
        })
        .compile(&DomainIndex::default());
        assert_eq!(specs.len(), 1);
        assert!(specs[0].ipv6);
        assert_eq!(specs[0].remote_port, Some(53));
        assert_eq!(specs[0].protocol, Some(17));
        assert_eq!(specs[0].remote.unwrap().prefix(), 32);
    }

    /// A dual-stack IPv6 socket reaches IPv4 hosts through `::ffff:0:0/96`.
    #[test]
    fn ipv4_targets_also_cover_dual_stack_sockets() {
        let mut dns = DomainIndex::default();
        dns.record("a.test", &["1.2.3.4".parse().unwrap()], 0, |_| false);
        let remotes = |target| {
            let specs = block(FirewallRuleTarget {
                direction: Some(Direction::Outbound),
                ..target
            })
            .compile(&dns);
            let remotes = specs.iter().map(|spec| {
                let net = spec.remote.unwrap();
                (spec.ipv6, format!("{}/{}", net.addr(), net.prefix()))
            });
            remotes.collect::<Vec<_>>()
        };
        let both = |v4: &str, mapped: &str| vec![(false, v4.into()), (true, mapped.into())];

        let host = both("1.2.3.4/32", "::ffff:1.2.3.4/128");
        let by_ip = FirewallRuleTarget {
            remote_ip: Some("1.2.3.4".into()),
            ..target()
        };
        assert_eq!(remotes(by_ip), host);
        let by_domain = FirewallRuleTarget {
            domain: Some("a.test".into()),
            ..target()
        };
        assert_eq!(remotes(by_domain), host);

        for (cidr, v4, mapped) in [
            ("10.1.2.3/8", "10.0.0.0/8", "::ffff:10.0.0.0/104"),
            ("::ffff:10.0.0.0/104", "10.0.0.0/8", "::ffff:10.0.0.0/104"),
            // All of IPv4, but not all of IPv6.
            ("0.0.0.0/0", "0.0.0.0/0", "::ffff:0.0.0.0/96"),
        ] {
            let by_cidr = FirewallRuleTarget {
                remote_cidr: Some(cidr.into()),
                ..target()
            };
            assert_eq!(remotes(by_cidr), both(v4, mapped), "{cidr}");
        }
    }

    #[test]
    fn icmp_uses_the_protocol_number_of_each_family() {
        let specs = block(FirewallRuleTarget {
            protocol: Some(Protocol::Icmp),
            direction: Some(Direction::Outbound),
            ..target()
        })
        .compile(&DomainIndex::default());
        let protocols: Vec<_> = specs.iter().map(|s| (s.ipv6, s.protocol)).collect();
        assert_eq!(protocols, [(false, Some(1)), (true, Some(58))]);
    }

    #[test]
    fn domain_rule_expands_to_resolved_addresses_within_its_cidr() {
        let ips = ["1.1.1.1", "9.9.9.9", "2001:db8::1"].map(|s| s.parse().unwrap());
        let mut dns = DomainIndex::default();
        let by_domain = block(FirewallRuleTarget {
            domain: Some("Ads.Test.".into()),
            direction: Some(Direction::Outbound),
            ..target()
        });
        assert!(by_domain.compile(&dns).is_empty());

        dns.record("ads.test", &ips, 0, |_| false);
        let remotes: Vec<_> = by_domain
            .compile(&dns)
            .iter()
            .map(|s| s.remote.unwrap().addr().to_canonical())
            .collect();
        assert_eq!(remotes, [ips[0], ips[0], ips[1], ips[1], ips[2]]);

        let within = block(FirewallRuleTarget {
            domain: Some("ads.test".into()),
            remote_cidr: Some("1.1.1.0/24".into()),
            direction: Some(Direction::Outbound),
            ..target()
        });
        assert_eq!(within.compile(&dns).len(), 2, "one per family");
    }

    #[test]
    fn domain_rule_matches_by_name_or_resolved_address() {
        let rules = [block(FirewallRuleTarget {
            domain: Some("ads.test".into()),
            ..target()
        })];
        let mut dns = DomainIndex::default();
        dns.record("ads.test", &["1.1.1.1".parse().unwrap()], 0, |_| false);
        let hit = |ip, domain| {
            let flow = Flow::new(APP, Protocol::Tcp, Direction::Outbound, ip, 443, domain);
            evaluate(&rules, &flow, &dns, 0).is_some()
        };
        assert!(hit("2.2.2.2", Some("ADS.test")));
        assert!(hit("1.1.1.1", None));
        assert!(!hit("2.2.2.2", Some("sub.ads.test")));
        assert!(!hit("2.2.2.2", None));
    }
}
