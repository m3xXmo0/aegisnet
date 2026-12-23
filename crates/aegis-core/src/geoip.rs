//! Offline GeoIP and ASN lookup: MMDB files when present, built-in prefixes otherwise.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};

use aegis_types::GeoInfo;
use maxminddb::{geoip2, Reader};

/// Country code for destinations that never leave the local network.
pub const LOCAL_COUNTRY_CODE: &str = "LAN";

type Database = Reader<Vec<u8>>;

#[derive(Default)]
struct Databases {
    configured: Option<String>,
    city: Option<Database>,
    asn: Option<Database>,
}

/// Thread-safe resolver. Never performs network requests.
#[derive(Default)]
pub struct GeoResolver {
    databases: RwLock<Databases>,
}

impl GeoResolver {
    /// Loads databases from `configured` (an `.mmdb` file or a folder), then from
    /// `%APPDATA%\AegisNet\geoip`. Unreadable files are logged and skipped.
    pub fn new(configured: Option<&str>) -> Self {
        Self {
            databases: RwLock::new(Databases::load(configured)),
        }
    }

    /// Reloads the databases if the configured path changed.
    pub fn configure(&self, configured: Option<&str>) {
        if crate::read(&self.databases).configured.as_deref() != configured {
            // Loaded before taking the write lock, so lookups continue in the meantime.
            let databases = Databases::load(configured);
            *crate::write(&self.databases) = databases;
        }
    }

    /// Location and network owner of an address, `None` when nothing is known about it.
    ///
    /// Without a city database the country is the one the owner registered the prefix in, which
    /// for global clouds and CDNs says little about where the server stands.
    pub fn resolve(&self, ip: IpAddr) -> Option<GeoInfo> {
        let ip = ip.to_canonical();
        if is_local_network(ip) {
            return Some(GeoInfo {
                country_code: LOCAL_COUNTRY_CODE.to_owned(),
                country_name: "Local Network".to_owned(),
                city: None,
                latitude: 0.0,
                longitude: 0.0,
                asn: None,
                org: None,
            });
        }
        let databases = crate::read(&self.databases);
        let known = well_known(ip);
        let mut geo = databases.city(ip).or_else(|| known.map(Owner::geo))?;
        if let Some((asn, org)) = databases
            .asn(ip)
            .or_else(|| known.map(|o| (Some(o.asn), Some(o.name.to_owned()))))
        {
            geo.asn = asn;
            geo.org = org;
        }
        Some(geo)
    }
}

impl Databases {
    fn load(configured: Option<&str>) -> Self {
        let mut databases = Self {
            configured: configured.map(str::to_owned),
            ..Default::default()
        };
        let default_dir =
            std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("AegisNet\\geoip"));
        for path in configured.map(PathBuf::from).into_iter().chain(default_dir) {
            for file in mmdb_files(&path) {
                databases.add(&file);
            }
        }
        databases
    }

    /// Keeps the first usable database of each kind.
    fn add(&mut self, file: &Path) {
        // The whole file is read into memory (some 60 to 130 MB for city data): a memory map
        // would stop the user from replacing the file while AegisNet runs.
        let database = match Reader::open_readfile(file) {
            Ok(database) => database,
            Err(error) => {
                tracing::warn!(file = %file.display(), %error, "skipping unreadable GeoIP database");
                return;
            }
        };
        let kind = database.metadata().database_type.clone();
        let slot = if kind.contains("ASN") {
            &mut self.asn
        } else if kind.contains("City") {
            &mut self.city
        } else {
            tracing::warn!(file = %file.display(), kind, "ignoring GeoIP database: need City or ASN");
            return;
        };
        if slot.is_none() {
            tracing::info!(file = %file.display(), kind, "loaded GeoIP database");
            *slot = Some(database);
        }
    }

    fn city(&self, ip: IpAddr) -> Option<GeoInfo> {
        let record: geoip2::City = self.city.as_ref()?.lookup(ip).ok()?.decode().ok()??;
        let country = if record.country.iso_code.is_some() {
            record.country
        } else {
            record.registered_country
        };
        let code = country.iso_code?;
        Some(GeoInfo {
            country_code: code.to_owned(),
            country_name: country.names.english.unwrap_or(code).to_owned(),
            city: record.city.names.english.map(str::to_owned),
            latitude: record.location.latitude?,
            longitude: record.location.longitude?,
            asn: None,
            org: None,
        })
    }

    fn asn(&self, ip: IpAddr) -> Option<(Option<u32>, Option<String>)> {
        let record: geoip2::Asn = self.asn.as_ref()?.lookup(ip).ok()?.decode().ok()??;
        Some((
            record.autonomous_system_number,
            record.autonomous_system_organization.map(str::to_owned),
        ))
    }
}

/// The path itself if it is a file, else the `.mmdb` files in that folder in name order.
fn mmdb_files(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return vec![path.to_owned()];
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|file| {
            file.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("mmdb"))
        })
        .collect();
    files.sort();
    files
}

/// Whether traffic to `ip` stays on this machine or its local network.
pub fn is_local_network(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                // Carrier-grade NAT, also used by overlay VPNs such as Tailscale.
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Owner {
    name: &'static str,
    asn: u32,
    country: Country,
    prefixes: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum Country {
    UnitedStates,
    Switzerland,
}

impl Owner {
    fn geo(self) -> GeoInfo {
        // Country centroids: the prefix says nothing about the city.
        let (code, name, latitude, longitude) = match self.country {
            Country::UnitedStates => ("US", "United States", 39.8, -98.6),
            Country::Switzerland => ("CH", "Switzerland", 46.8, 8.2),
        };
        GeoInfo {
            country_code: code.to_owned(),
            country_name: name.to_owned(),
            city: None,
            latitude,
            longitude,
            asn: Some(self.asn),
            org: Some(self.name.to_owned()),
        }
    }
}

const fn us(name: &'static str, asn: u32, prefixes: &'static str) -> Owner {
    Owner {
        name,
        asn,
        country: Country::UnitedStates,
        prefixes,
    }
}

/// Large, long-lived allocations of public resolvers, CDNs and clouds.
const OWNERS: &[Owner] = &[
    us(
        "Cloudflare",
        13335,
        "1.1.1.0/24 1.0.0.0/24 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 \
         141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 \
         198.41.128.0/17 162.158.0.0/15 104.16.0.0/12 172.64.0.0/13 131.0.72.0/22 \
         2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 \
         2a06:98c0::/29 2c0f:f248::/32",
    ),
    us(
        "Google",
        15169,
        "8.8.8.0/24 8.8.4.0/24 142.250.0.0/15 172.217.0.0/16 216.58.192.0/19 74.125.0.0/16 \
         64.233.160.0/19 66.102.0.0/20 66.249.64.0/19 108.177.0.0/17 173.194.0.0/16 \
         209.85.128.0/17 216.239.32.0/19 72.14.192.0/18 2001:4860::/32 2404:6800::/32 \
         2607:f8b0::/32 2800:3f0::/32 2a00:1450::/32 2c0f:fb50::/32",
    ),
    us(
        "Google Cloud",
        396982,
        "34.64.0.0/10 35.184.0.0/13 35.192.0.0/12",
    ),
    Owner {
        name: "Quad9",
        asn: 19281,
        country: Country::Switzerland,
        prefixes: "9.9.9.0/24 149.112.112.0/24 2620:fe::/48",
    },
    us(
        "Cisco OpenDNS",
        36692,
        "208.67.220.0/22 2620:119:35::/48 2620:119:53::/48",
    ),
    us(
        "Amazon AWS",
        16509,
        "3.0.0.0/8 13.32.0.0/15 13.224.0.0/14 13.249.0.0/16 18.64.0.0/14 18.128.0.0/9 \
         44.192.0.0/10 52.0.0.0/10 52.64.0.0/12 52.84.0.0/15 54.64.0.0/11 54.144.0.0/12 \
         54.160.0.0/11 54.192.0.0/12 54.208.0.0/12 54.224.0.0/11 99.84.0.0/16 108.156.0.0/14 \
         143.204.0.0/16 205.251.192.0/18 2600:1f00::/24 2600:9000::/28",
    ),
    us(
        "Microsoft",
        8075,
        "13.64.0.0/11 13.104.0.0/14 20.33.0.0/16 20.34.0.0/15 20.36.0.0/14 20.40.0.0/13 \
         20.48.0.0/12 20.64.0.0/10 20.184.0.0/13 20.192.0.0/10 23.96.0.0/13 40.74.0.0/15 \
         40.76.0.0/14 40.80.0.0/12 40.96.0.0/12 40.112.0.0/13 40.120.0.0/14 51.104.0.0/15 \
         51.136.0.0/15 51.140.0.0/14 52.96.0.0/12 52.112.0.0/14 52.120.0.0/14 52.160.0.0/11 \
         52.224.0.0/11 65.52.0.0/14 104.40.0.0/13 104.208.0.0/13 137.116.0.0/15 150.171.0.0/16 \
         157.55.0.0/16 157.56.0.0/14 168.62.0.0/15 191.232.0.0/13 204.79.197.0/24 207.46.0.0/16 \
         2603:1000::/24 2620:1ec::/36 2a01:110::/31",
    ),
    us(
        "Fastly",
        54113,
        "151.101.0.0/16 199.232.0.0/16 146.75.0.0/17 23.235.32.0/20 43.249.72.0/22 \
         104.156.80.0/20 140.248.64.0/18 140.248.128.0/17 157.52.64.0/18 167.82.0.0/17 \
         172.111.64.0/18 185.31.16.0/22 185.199.108.0/22 199.27.72.0/21 2a04:4e40::/32 \
         2a04:4e42::/32",
    ),
    us(
        "Akamai",
        20940,
        "2.16.0.0/13 23.0.0.0/12 23.32.0.0/11 23.64.0.0/14 23.72.0.0/13 23.192.0.0/11 \
         72.246.0.0/15 88.221.0.0/16 92.122.0.0/15 95.100.0.0/15 96.6.0.0/15 96.16.0.0/15 \
         104.64.0.0/10 184.24.0.0/13 184.50.0.0/15 184.84.0.0/14 2600:1400::/24 2a02:26f0::/32",
    ),
    us("Apple", 714, "17.0.0.0/8 2620:149::/32"),
    us(
        "Meta",
        32934,
        "31.13.64.0/18 66.220.144.0/20 69.171.224.0/19 157.240.0.0/16 173.252.64.0/18 \
         179.60.192.0/22 185.60.216.0/22 2a03:2880::/32",
    ),
    us("GitHub", 36459, "140.82.112.0/20 192.30.252.0/22"),
];

/// A prefix in the IPv6 address space; IPv4 prefixes are stored in their v4-mapped form.
struct Prefix {
    network: u128,
    mask: u128,
    owner: Owner,
}

static PREFIXES: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    OWNERS
        .iter()
        .flat_map(|owner| {
            owner
                .prefixes
                .split_whitespace()
                .filter_map(|text| parse_prefix(text, *owner))
        })
        .collect()
});

fn parse_prefix(text: &str, owner: Owner) -> Option<Prefix> {
    let (address, length) = text.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let length: u32 = length.parse().ok()?;
    let length = if address.is_ipv4() {
        length + 96
    } else {
        length
    };
    let mask = u128::MAX.checked_shl(128 - length)?;
    Some(Prefix {
        network: to_bits(address),
        mask,
        owner,
    })
}

fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
    .to_bits()
}

fn well_known(ip: IpAddr) -> Option<Owner> {
    let bits = to_bits(ip);
    PREFIXES
        .iter()
        .find(|p| bits & p.mask == p.network)
        .map(|p| p.owner)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    fn fallback(ip: &str) -> Option<GeoInfo> {
        // An empty resolver: databases installed on the test machine must not interfere.
        GeoResolver::default().resolve(ip.parse().unwrap())
    }

    #[test]
    fn local_ranges_are_local_network() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::fb",
            "::ffff:192.168.1.1",
        ] {
            let geo = fallback(ip).unwrap();
            assert_eq!(geo.country_code, LOCAL_COUNTRY_CODE, "{ip}");
            assert_eq!(geo.country_name, "Local Network", "{ip}");
        }
    }

    #[test]
    fn neighbours_of_local_ranges_are_public() {
        for ip in [
            "172.32.0.1",
            "172.15.0.1",
            "100.128.0.1",
            "192.169.0.1",
            "11.0.0.1",
            "2a00::1",
        ] {
            assert!(!is_local_network(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn well_known_networks_resolve_without_a_database() {
        for (ip, org, asn, country) in [
            ("1.1.1.1", "Cloudflare", 13335, "US"),
            ("104.31.255.255", "Cloudflare", 13335, "US"),
            ("8.8.8.8", "Google", 15169, "US"),
            ("2001:4860:4860::8888", "Google", 15169, "US"),
            ("9.9.9.9", "Quad9", 19281, "CH"),
            ("208.67.222.222", "Cisco OpenDNS", 36692, "US"),
            ("54.230.1.1", "Amazon AWS", 16509, "US"),
            ("13.107.42.14", "Microsoft", 8075, "US"),
            ("::ffff:151.101.1.69", "Fastly", 54113, "US"),
            ("23.215.0.136", "Akamai", 20940, "US"),
            ("140.82.121.4", "GitHub", 36459, "US"),
        ] {
            let geo = fallback(ip).unwrap_or_else(|| panic!("{ip} is not in the table"));
            assert_eq!(geo.org.as_deref(), Some(org), "{ip}");
            assert_eq!(
                (geo.asn, geo.country_code.as_str()),
                (Some(asn), country),
                "{ip}"
            );
        }
    }

    #[test]
    fn unknown_public_address_is_none_rather_than_a_guess() {
        assert_eq!(fallback("203.0.113.7"), None);
    }

    #[test]
    fn builtin_table_is_well_formed_and_free_of_overlaps() {
        let expected: usize = OWNERS
            .iter()
            .map(|o| o.prefixes.split_whitespace().count())
            .sum();
        assert_eq!(PREFIXES.len(), expected, "every prefix parses");
        for (i, a) in PREFIXES.iter().enumerate() {
            assert_eq!(a.network & !a.mask, 0, "host bits set in {:x}", a.network);
            for b in &PREFIXES[i + 1..] {
                let mask = a.mask & b.mask;
                assert!(
                    a.network & mask != b.network & mask,
                    "{} {} overlaps {} {}",
                    a.owner.name,
                    Ipv6Addr::from_bits(a.network),
                    b.owner.name,
                    Ipv6Addr::from_bits(b.network),
                );
            }
        }
    }

    /// Minimal MMDB writer: an IPv4 tree with a single /24 network.
    mod mmdb {
        pub enum Value<'a> {
            Str(&'a str),
            Double(f64),
            Uint(u32),
            Map(&'a [(&'a str, Value<'a>)]),
        }

        fn encode(value: &Value, out: &mut Vec<u8>) {
            match value {
                Value::Str(text) => {
                    // Lengths from 29 on spill into an extra byte.
                    match text.len() as u8 {
                        length @ 0..29 => out.push(2 << 5 | length),
                        length => out.extend([2 << 5 | 29, length - 29]),
                    }
                    out.extend(text.as_bytes());
                }
                Value::Double(number) => {
                    out.push(3 << 5 | 8);
                    out.extend(number.to_be_bytes());
                }
                Value::Uint(number) => {
                    out.push(6 << 5 | 4);
                    out.extend(number.to_be_bytes());
                }
                Value::Map(entries) => {
                    out.push(7 << 5 | entries.len() as u8);
                    for (key, value) in *entries {
                        encode(&Value::Str(key), out);
                        encode(value, out);
                    }
                }
            }
        }

        fn encode_u16(key: &str, number: u16, out: &mut Vec<u8>) {
            encode(&Value::Str(key), out);
            out.push(5 << 5 | 2);
            out.extend(number.to_be_bytes());
        }

        pub fn build(kind: &str, network: [u8; 3], record: &Value) -> Vec<u8> {
            const NODES: u32 = 24;
            let bits = u32::from_be_bytes([0, network[0], network[1], network[2]]);
            let mut out = Vec::new();
            for depth in 0..NODES {
                let next = if depth + 1 == NODES {
                    NODES + 16
                } else {
                    depth + 1
                };
                let one = bits >> (NODES - 1 - depth) & 1 == 1;
                let (left, right) = if one { (NODES, next) } else { (next, NODES) };
                out.extend(&left.to_be_bytes()[1..]);
                out.extend(&right.to_be_bytes()[1..]);
            }
            out.extend([0; 16]);
            encode(record, &mut out);

            out.extend(b"\xAB\xCD\xEFMaxMind.com");
            out.push(7 << 5 | 8);
            encode_u16("binary_format_major_version", 2, &mut out);
            encode_u16("binary_format_minor_version", 0, &mut out);
            encode_u16("ip_version", 4, &mut out);
            encode_u16("record_size", 24, &mut out);
            encode(&Value::Str("node_count"), &mut out);
            encode(&Value::Uint(NODES), &mut out);
            // build_epoch is a uint64: extended type 9 with a length of one byte.
            encode(&Value::Str("build_epoch"), &mut out);
            out.extend([1, 2, 1]);
            encode(&Value::Str("database_type"), &mut out);
            encode(&Value::Str(kind), &mut out);
            encode(&Value::Str("description"), &mut out);
            encode(&Value::Map(&[("en", Value::Str("test"))]), &mut out);
            out
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("aegis-geoip-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn mmdb_files_take_precedence_and_broken_ones_are_skipped() {
        use mmdb::Value::{Double, Map, Str, Uint};

        let dir = TempDir::new("mmdb");
        // 8.8.8.0/24 is also in the built-in table, as Google in the US.
        let city = Map(&[
            ("city", Map(&[("names", Map(&[("en", Str("Frankfurt"))]))])),
            (
                "country",
                Map(&[
                    ("iso_code", Str("DE")),
                    ("names", Map(&[("en", Str("Germany"))])),
                ]),
            ),
            (
                "location",
                Map(&[("latitude", Double(50.1)), ("longitude", Double(8.7))]),
            ),
        ]);
        let asn = Map(&[
            ("autonomous_system_number", Uint(64500)),
            ("autonomous_system_organization", Str("Example Net")),
        ]);
        std::fs::write(dir.0.join("a-broken.mmdb"), b"not a database").unwrap();
        std::fs::write(
            dir.0.join("asn.mmdb"),
            mmdb::build("GeoLite2-ASN", [8, 8, 8], &asn),
        )
        .unwrap();
        std::fs::write(
            dir.0.join("city.mmdb"),
            mmdb::build("DBIP-City-Lite", [8, 8, 8], &city),
        )
        .unwrap();

        let resolver = GeoResolver::default();
        let google: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(resolver.resolve(google).unwrap().country_code, "US");

        resolver.configure(dir.0.to_str());
        assert_eq!(
            resolver.resolve(google).unwrap(),
            GeoInfo {
                country_code: "DE".to_owned(),
                country_name: "Germany".to_owned(),
                city: Some("Frankfurt".to_owned()),
                latitude: 50.1,
                longitude: 8.7,
                asn: Some(64500),
                org: Some("Example Net".to_owned()),
            }
        );
        // Not in the file: the built-in table answers.
        let quad9 = resolver.resolve("9.9.9.9".parse().unwrap()).unwrap();
        assert_eq!(quad9.org.as_deref(), Some("Quad9"));
        assert_eq!(
            resolver
                .resolve("192.168.0.1".parse().unwrap())
                .unwrap()
                .country_code,
            "LAN"
        );
    }

    #[test]
    fn missing_database_path_is_harmless() {
        let resolver = GeoResolver::new(Some("Z:\\no\\such\\file.mmdb"));
        assert!(resolver.resolve("192.168.0.1".parse().unwrap()).is_some());
    }
}
