//! IP to domain correlation fed by DNS client events.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

use crate::lock;

const CAPACITY: NonZeroUsize = NonZeroUsize::new(8192).unwrap();
/// DNS client events carry no record TTL, so every mapping gets this lifetime.
const TTL: Duration = Duration::from_secs(3600);

/// A completed DNS lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub domain: String,
    pub addresses: Vec<IpAddr>,
}

/// Thread-safe, bounded map from IP address to the domain that last resolved to it.
pub struct IpToDomainCache {
    entries: Mutex<LruCache<IpAddr, (String, Instant)>>,
}

impl Default for IpToDomainCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(LruCache::new(CAPACITY)),
        }
    }
}

impl IpToDomainCache {
    pub fn record(&self, answer: &DnsAnswer) {
        self.record_at(answer, Instant::now());
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.lookup_at(ip, Instant::now())
    }

    fn record_at(&self, answer: &DnsAnswer, now: Instant) {
        let mut entries = lock(&self.entries);
        for ip in &answer.addresses {
            entries.put(ip.to_canonical(), (answer.domain.clone(), now + TTL));
        }
    }

    fn lookup_at(&self, ip: IpAddr, now: Instant) -> Option<String> {
        let mut entries = lock(&self.entries);
        let ip = ip.to_canonical();
        let (domain, expires) = entries.get(&ip)?;
        if *expires > now {
            return Some(domain.clone());
        }
        entries.pop(&ip);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(domain: &str, ip: &str) -> DnsAnswer {
        DnsAnswer {
            domain: domain.to_owned(),
            addresses: vec![ip.parse().unwrap()],
        }
    }

    #[test]
    fn latest_answer_wins() {
        let cache = IpToDomainCache::default();
        cache.record(&answer("old.test", "203.0.113.7"));
        cache.record(&answer("new.test", "203.0.113.7"));
        assert_eq!(
            cache.lookup("203.0.113.7".parse().unwrap()).as_deref(),
            Some("new.test")
        );
    }

    #[test]
    fn v4_mapped_addresses_share_the_v4_entry() {
        let cache = IpToDomainCache::default();
        cache.record(&answer("a.test", "::ffff:203.0.113.7"));
        assert_eq!(
            cache.lookup("203.0.113.7".parse().unwrap()).as_deref(),
            Some("a.test")
        );
    }

    #[test]
    fn entries_expire_after_the_ttl() {
        let cache = IpToDomainCache::default();
        let start = Instant::now();
        let ip = "203.0.113.7".parse().unwrap();
        cache.record_at(&answer("a.test", "203.0.113.7"), start);
        assert!(cache
            .lookup_at(ip, start + TTL - Duration::from_secs(1))
            .is_some());
        assert_eq!(cache.lookup_at(ip, start + TTL), None);
        assert!(lock(&cache.entries).is_empty());
    }

    #[test]
    fn capacity_is_bounded() {
        let cache = IpToDomainCache::default();
        for n in 0..CAPACITY.get() as u32 + 10 {
            let ip = std::net::Ipv4Addr::from(0x0B00_0000 + n).to_string();
            cache.record(&answer("a.test", &ip));
        }
        assert_eq!(lock(&cache.entries).len(), CAPACITY.get());
        assert_eq!(cache.lookup("11.0.0.0".parse().unwrap()), None);
    }
}
