//! Domain -> IP index that expands domain rules into address filters.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

const MAX_DOMAINS: usize = 8192;
const MAX_IPS_PER_DOMAIN: usize = 256;

#[derive(Default)]
struct Entry {
    /// Least recently resolved address first.
    ips: VecDeque<IpAddr>,
    last_seen: u64,
}

/// Remembers every observed resolution, so a rule created after its domain was
/// resolved is effective immediately.
// shortcut: addresses are never aged out by TTL, so an IP that moved to another host stays
// matched until evicted or restarted; pass TTLs in once the DNS collector exposes them.
#[derive(Default)]
pub(crate) struct DomainIndex {
    entries: HashMap<String, Entry>,
    clock: u64,
}

impl DomainIndex {
    /// Records a resolution of the normalized `domain`; returns true if its address set changed.
    /// Domains for which `in_use` holds are never evicted.
    pub(crate) fn record(
        &mut self,
        domain: &str,
        ips: &[IpAddr],
        in_use: impl Fn(&str) -> bool,
    ) -> bool {
        // Sinkhole answers (0.0.0.0, 127.0.0.1) must not turn a domain rule into a loopback rule.
        let ips: Vec<IpAddr> = ips
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
            .collect();
        if ips.is_empty() {
            return false;
        }

        if self.entries.len() >= MAX_DOMAINS && !self.entries.contains_key(domain) {
            let oldest = self
                .entries
                .iter()
                .filter(|(name, _)| !in_use(name))
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }

        self.clock += 1;
        let entry = self.entries.entry(domain.to_owned()).or_default();
        entry.last_seen = self.clock;
        let mut changed = false;
        for ip in ips {
            match entry.ips.iter().position(|known| *known == ip) {
                Some(index) => {
                    entry.ips.remove(index);
                }
                None => changed = true,
            }
            entry.ips.push_back(ip);
            if entry.ips.len() > MAX_IPS_PER_DOMAIN {
                entry.ips.pop_front();
            }
        }
        changed
    }

    pub(crate) fn ips(&self, domain: &str) -> impl Iterator<Item = IpAddr> + '_ {
        self.entries
            .get(domain)
            .into_iter()
            .flat_map(|entry| entry.ips.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
    }

    #[test]
    fn record_reports_only_new_addresses_as_changes() {
        let mut index = DomainIndex::default();
        assert!(index.record("a.test", &[ip(1)], |_| false));
        assert!(!index.record("a.test", &[ip(1)], |_| false));
        assert!(index.record("a.test", &[ip(1), ip(2)], |_| false));
        assert_eq!(index.ips("a.test").count(), 2);
        assert_eq!(index.ips("b.test").count(), 0);
    }

    #[test]
    fn record_ignores_sinkhole_addresses() {
        let mut index = DomainIndex::default();
        let sinkholes = ["0.0.0.0", "127.0.0.1", "::", "::1", "::ffff:127.0.0.1"]
            .map(|s| s.parse::<IpAddr>().unwrap());
        assert!(!index.record("ads.test", &sinkholes, |_| false));
        assert_eq!(index.ips("ads.test").count(), 0);
    }

    #[test]
    fn record_keeps_the_most_recent_addresses_when_full() {
        let mut index = DomainIndex::default();
        for n in 0..=MAX_IPS_PER_DOMAIN as u32 {
            index.record("cdn.test", &[ip(n)], |_| false);
        }
        assert_eq!(index.ips("cdn.test").count(), MAX_IPS_PER_DOMAIN);
        assert!(!index.ips("cdn.test").any(|known| known == ip(0)));
    }

    #[test]
    fn eviction_spares_domains_used_by_rules() {
        let mut index = DomainIndex::default();
        for n in 0..=MAX_DOMAINS {
            index.record(&format!("{n}.test"), &[ip(1)], |name| name == "0.test");
        }
        assert_eq!(index.entries.len(), MAX_DOMAINS);
        assert_eq!(index.ips("0.test").count(), 1);
        assert_eq!(index.ips("1.test").count(), 0);
    }
}
