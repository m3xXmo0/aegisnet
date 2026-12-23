use aegis_types::{
    AegisSettings, AlertSeverity, AnomalyAlert, AnomalyKind, ConnectionQuery, ConnectionRecord,
    Direction, FirewallRule, FirewallRuleTarget, GeoInfo, ProcessInfo, Protocol, RuleAction,
    ThroughputSample, TimeRange,
};

use crate::{now_ms, AegisStore, RollupDelta, DAY_MS, HOUR_MS, LOCAL_COUNTRY_CODE, MINUTE_MS};

const CHROME: &str = r"C:\Program Files\Google\Chrome\chrome.exe";
const CURL: &str = r"C:\Windows\System32\curl.exe";

fn store() -> AegisStore {
    AegisStore::open_in_memory().expect("in-memory store")
}

fn geo(code: &str, city: &str) -> Option<GeoInfo> {
    Some(GeoInfo {
        country_code: code.into(),
        country_name: format!("Country {code}"),
        city: Some(city.into()),
        latitude: 50.1,
        longitude: 8.6,
        asn: Some(13335),
        org: Some("Cloudflare".into()),
    })
}

fn connection(id: &str, exe: &str, domain: &str, code: &str, sent: u64) -> ConnectionRecord {
    ConnectionRecord {
        id: id.into(),
        process: ProcessInfo {
            pid: 42,
            name: exe.rsplit('\\').next().unwrap().into(),
            exe_path: exe.into(),
            publisher: Some("Publisher".into()),
            is_signed: true,
            icon_base64: None,
        },
        protocol: Protocol::Tcp,
        direction: Direction::Outbound,
        local_ip: "192.168.1.2".into(),
        local_port: 50000,
        remote_ip: "104.16.1.1".into(),
        remote_port: 443,
        domain: Some(domain.into()),
        geo: geo(code, "Frankfurt"),
        bytes_sent: sent,
        bytes_received: sent * 2,
        upload_bps: 0,
        download_bps: 0,
        action: RuleAction::Allow,
        first_seen_ms: now_ms(),
        last_seen_ms: now_ms(),
        is_active: true,
    }
}

fn aged(mut record: ConnectionRecord, age_ms: i64) -> ConnectionRecord {
    record.first_seen_ms -= age_ms;
    record.last_seen_ms -= age_ms;
    record.is_active = false;
    record
}

fn rule(id: &str, exe: Option<&str>, action: RuleAction, priority: u16) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        name: format!("rule {id}"),
        enabled: true,
        action,
        target: FirewallRuleTarget {
            exe_path: exe.map(Into::into),
            remote_ip: None,
            remote_cidr: None,
            domain: None,
            remote_port: None,
            protocol: None,
            direction: None,
        },
        priority,
        notes: None,
        hit_count: 0,
        created_at_ms: now_ms(),
        expires_at_ms: None,
    }
}

fn alert(id: &str, timestamp_ms: i64) -> AnomalyAlert {
    AnomalyAlert {
        id: id.into(),
        kind: AnomalyKind::SuspiciousPort,
        severity: AlertSeverity::High,
        title: "t".into(),
        description: "d".into(),
        app_name: "curl.exe".into(),
        exe_path: CURL.into(),
        remote_ip: Some("104.16.1.1".into()),
        domain: None,
        country_code: None,
        timestamp_ms,
        acknowledged: false,
    }
}

fn ids(records: &[ConnectionRecord]) -> Vec<&str> {
    records.iter().map(|r| r.id.as_str()).collect()
}

#[test]
fn connection_should_survive_a_round_trip() {
    let store = store();
    let record = connection("a", CHROME, "example.com", "DE", 10);
    store
        .upsert_connections_batch(std::slice::from_ref(&record))
        .unwrap();
    let loaded = store
        .query_connections(&ConnectionQuery::default())
        .unwrap();
    assert_eq!(loaded, [record]);
}

#[test]
fn repeated_upserts_should_add_only_the_byte_growth_to_rollups() {
    let store = store();
    for sent in [100, 250, 250] {
        let record = connection("a", CHROME, "example.com", "DE", sent);
        store.upsert_connections_batch(&[record]).unwrap();
    }
    for range in [TimeRange::Last15Min, TimeRange::Last7Days] {
        let apps = store.query_app_summaries(range).unwrap();
        assert_eq!((apps[0].bytes_sent, apps[0].bytes_received), (250, 500));
        assert_eq!(store.query_geo_nodes(range).unwrap()[0].connection_count, 1);
    }
}

#[test]
fn update_should_keep_a_domain_that_the_new_record_lacks() {
    let store = store();
    let mut record = connection("a", CHROME, "example.com", "DE", 1);
    store.upsert_connections_batch(&[record.clone()]).unwrap();
    record.domain = None;
    store.upsert_connections_batch(&[record]).unwrap();
    let loaded = store
        .query_connections(&ConnectionQuery::default())
        .unwrap();
    assert_eq!(loaded[0].domain.as_deref(), Some("example.com"));
}

#[test]
fn connection_filters_should_combine() {
    let store = store();
    let mut blocked = connection("blocked", CURL, "evil.test", "RU", 0);
    blocked.action = RuleAction::Block;
    blocked.is_active = false;
    store
        .upsert_connections_batch(&[
            connection("web", CHROME, "example.com", "DE", 1),
            blocked,
            aged(connection("old", CHROME, "old.test", "US", 1), 2 * HOUR_MS),
        ])
        .unwrap();
    let find = |query: ConnectionQuery| {
        let found = store.query_connections(&query).unwrap();
        ids(&found).join(",")
    };
    let q = ConnectionQuery::default;

    assert_eq!(
        find(ConnectionQuery {
            search: Some("EVIL".into()),
            ..q()
        }),
        "blocked"
    );
    assert_eq!(
        find(ConnectionQuery {
            search: Some("%".into()),
            ..q()
        }),
        ""
    );
    assert_eq!(
        find(ConnectionQuery {
            country_code: Some("de".into()),
            ..q()
        }),
        "web"
    );
    assert_eq!(
        find(ConnectionQuery {
            action: Some(RuleAction::Block),
            ..q()
        }),
        "blocked"
    );
    assert_eq!(
        find(ConnectionQuery {
            active_only: Some(true),
            ..q()
        }),
        "web"
    );
    assert_eq!(
        find(ConnectionQuery {
            exe_path: Some("curl.exe".into()),
            ..q()
        }),
        "blocked"
    );
    let old_chrome = ConnectionQuery {
        exe_path: Some(CHROME.to_uppercase()),
        range: Some(TimeRange::Last24Hours),
        offset: Some(1),
        ..q()
    };
    assert_eq!(find(old_chrome), "old");
    let recent = ConnectionQuery {
        range: Some(TimeRange::Last1Hour),
        ..q()
    };
    assert!(!find(recent).contains("old"));
}

#[test]
fn app_summary_should_count_distinct_domains_and_real_countries() {
    let store = store();
    store
        .upsert_connections_batch(&[
            connection("1", CHROME, "a.test", "DE", 5),
            connection("2", CHROME, "b.test", "US", 5),
            connection("3", CHROME, "b.test", LOCAL_COUNTRY_CODE, 5),
            connection("4", CURL, "c.test", "US", 1),
        ])
        .unwrap();
    let apps = store.query_app_summaries(TimeRange::Last24Hours).unwrap();
    assert_eq!(apps.len(), 2);
    let chrome = &apps[0];
    assert_eq!(chrome.name, "chrome.exe");
    assert_eq!((chrome.unique_domains, chrome.unique_countries), (2, 2));
    assert_eq!(chrome.active_connections, 3);
}

#[test]
fn app_summary_should_report_the_strongest_app_wide_rule() {
    let store = store();
    store
        .upsert_connections_batch(&[connection("1", CURL, "a.test", "DE", 5)])
        .unwrap();
    let status = || store.query_app_summaries(TimeRange::All).unwrap()[0].firewall_status;
    assert_eq!(status(), RuleAction::Allow);

    let mut narrow = rule("narrow", Some(CURL), RuleAction::Block, 900);
    narrow.target.remote_port = Some(25);
    store.save_rule(&narrow).unwrap();
    assert_eq!(
        status(),
        RuleAction::Allow,
        "a port rule does not describe the whole app"
    );

    store
        .save_rule(&rule("block", Some(CURL), RuleAction::Block, 100))
        .unwrap();
    assert_eq!(status(), RuleAction::Block);

    store
        .save_rule(&rule("allow", Some(CURL), RuleAction::Allow, 200))
        .unwrap();
    assert_eq!(status(), RuleAction::Allow);
}

#[test]
fn geo_nodes_should_group_by_city_and_rank_names() {
    let store = store();
    let mut records: Vec<_> = (1..=7)
        .map(|i| connection(&i.to_string(), CHROME, &format!("d{i}.test"), "DE", i * 100))
        .collect();
    records.push(connection("curl", CURL, "d7.test", "DE", 1));
    let mut berlin = connection("berlin", CURL, "b.test", "DE", 1);
    berlin.geo = geo("DE", "Berlin");
    records.push(berlin);
    records.push(connection(
        "lan",
        CURL,
        "nas.local",
        LOCAL_COUNTRY_CODE,
        9_999,
    ));
    store.upsert_connections_batch(&records).unwrap();

    let nodes = store.query_geo_nodes(TimeRange::Last24Hours).unwrap();
    assert_eq!(nodes.len(), 2, "local traffic is not on the map");
    let frankfurt = &nodes[0];
    assert_eq!(frankfurt.city.as_deref(), Some("Frankfurt"));
    assert_eq!(frankfurt.connection_count, 8);
    assert_eq!(
        frankfurt.top_domains,
        ["d7.test", "d6.test", "d5.test", "d4.test", "d3.test"]
    );
    assert_eq!(frankfurt.top_apps, ["chrome.exe", "curl.exe"]);
}

#[test]
fn throughput_series_should_be_downsampled_to_averages() {
    let store = store();
    let now = now_ms();
    for second in 0..3_600 {
        let sample = ThroughputSample {
            timestamp_ms: now - second * 1_000,
            upload_bps: 100,
            download_bps: 200,
            active_connections: 3,
            blocked_count: 0,
        };
        store.insert_throughput_sample(&sample).unwrap();
    }
    let hour = store.query_throughput_series(TimeRange::Last1Hour).unwrap();
    assert!((120..=300).contains(&hour.len()), "{} points", hour.len());
    assert!(hour
        .iter()
        .all(|p| (p.upload_bps, p.download_bps) == (100, 200)));

    let day = store
        .query_throughput_series(TimeRange::Last24Hours)
        .unwrap();
    assert!((8..=12).contains(&day.len()), "{} points", day.len());

    let overview = store.query_overview(TimeRange::Last24Hours).unwrap();
    assert_eq!(overview.total_bytes_sent, 360_000);
}

#[test]
fn rules_should_persist_all_fields_in_priority_order() {
    let store = store();
    let mut full = rule("full", Some(CHROME), RuleAction::Block, 500);
    full.target = FirewallRuleTarget {
        exe_path: Some(CHROME.into()),
        remote_ip: Some("1.2.3.4".into()),
        remote_cidr: Some("1.2.0.0/16".into()),
        domain: Some("example.com".into()),
        remote_port: Some(443),
        protocol: Some(Protocol::Udp),
        direction: Some(Direction::Inbound),
    };
    full.expires_at_ms = Some(99);
    store
        .save_rule(&rule("low", None, RuleAction::Allow, 1))
        .unwrap();
    store.save_rule(&full).unwrap();
    store.add_rule_hits("full", 3).unwrap();
    full.hit_count = 3;
    assert_eq!(store.list_rules().unwrap()[0], full);

    assert!(store.delete_rule("full").unwrap());
    assert!(!store.delete_rule("full").unwrap());
    assert_eq!(store.list_rules().unwrap().len(), 1);
}

#[test]
fn acknowledged_anomalies_should_leave_the_unread_list() {
    let store = store();
    store.insert_anomaly(&alert("old", 1)).unwrap();
    store.insert_anomaly(&alert("new", 2)).unwrap();
    assert!(store.acknowledge_anomaly("new").unwrap());
    assert!(!store.acknowledge_anomaly("missing").unwrap());

    assert_eq!(store.list_anomalies(10, false).unwrap()[0].id, "new");
    let unread = store.list_anomalies(10, true).unwrap();
    assert_eq!(unread, [alert("old", 1)]);
    assert_eq!(
        store
            .query_overview(TimeRange::All)
            .unwrap()
            .unread_anomalies,
        1
    );
}

#[test]
fn settings_should_default_and_persist() {
    let store = store();
    assert_eq!(store.load_settings().unwrap(), AegisSettings::default());
    let changed = AegisSettings {
        history_retention_days: 7,
        geoip_db_path: Some(r"D:\geo.mmdb".into()),
        ..AegisSettings::default()
    };
    store.save_settings(&changed).unwrap();
    assert_eq!(store.load_settings().unwrap(), changed);
}

#[test]
fn pruning_should_drop_details_but_keep_anonymous_totals() {
    let store = store();
    let day_start = now_ms() - now_ms() % DAY_MS - 40 * DAY_MS;
    let mut morning = connection("morning", CHROME, "a.test", "DE", 100);
    (morning.last_seen_ms, morning.is_active) = (day_start + HOUR_MS, false);
    let mut noon = connection("noon", CHROME, "b.test", "DE", 200);
    (noon.last_seen_ms, noon.is_active) = (day_start + 12 * HOUR_MS, false);
    let recent = connection("recent", CHROME, "c.test", "DE", 1);
    store
        .upsert_connections_batch(&[morning, noon, recent])
        .unwrap();

    for _ in 0..2 {
        store.prune_old_data(30).unwrap();
        let left = store
            .query_connections(&ConnectionQuery::default())
            .unwrap();
        assert_eq!(ids(&left), ["recent"]);
        let all = &store.query_app_summaries(TimeRange::All).unwrap()[0];
        assert_eq!(all.bytes_sent, 301);
        assert_eq!(all.unique_domains, 1, "expired domains are forgotten");
    }
}

#[test]
fn baseline_should_contain_only_external_outbound_contacts() {
    let store = store();
    let mut inbound = connection("in", r"C:\srv.exe", "x.test", "US", 1);
    inbound.direction = Direction::Inbound;
    let mut blocked = connection("blocked", CHROME, "c.test", "RU", 0);
    blocked.action = RuleAction::Block;
    store
        .upsert_connections_batch(&[
            blocked,
            connection("1", CHROME, "a.test", "DE", 1),
            connection("2", CHROME, "b.test", "US", 1),
            connection("3", CURL, "nas", LOCAL_COUNTRY_CODE, 1),
            inbound,
        ])
        .unwrap();
    let baseline = store.load_baseline().unwrap();
    assert_eq!(baseline.len(), 1);
    assert_eq!(baseline[&CHROME.to_lowercase()].len(), 2);
}

#[test]
fn explain_host_should_cover_subdomains_and_alerts() {
    let store = store();
    let mut other = connection("3", CURL, "notexample.com", "US", 7);
    other.remote_ip = "9.9.9.9".into();
    store
        .upsert_connections_batch(&[
            connection("1", CHROME, "example.com", "DE", 10),
            connection("2", CURL, "api.example.com", "DE", 20),
            other,
        ])
        .unwrap();
    store.insert_anomaly(&alert("x", 1)).unwrap();

    let domain = store.explain_host("Example.com").unwrap();
    assert_eq!((domain.connection_count, domain.bytes_sent), (2, 30));
    assert_eq!(domain.networks.len(), 1);
    let ip = store.explain_host("104.16.1.1").unwrap();
    assert_eq!((ip.apps.len(), ip.anomalies.len()), (2, 1));
}

#[test]
fn stale_connections_should_be_closed_on_startup() {
    let store = store();
    store
        .upsert_connections_batch(&[connection("a", CHROME, "a.test", "DE", 1)])
        .unwrap();
    assert_eq!(store.close_stale_connections().unwrap(), 1);
    assert_eq!(
        store
            .query_overview(TimeRange::All)
            .unwrap()
            .active_connections,
        0
    );
}

#[test]
fn manual_rollup_should_count_blocked_traffic() {
    let store = store();
    let delta = RollupDelta {
        timestamp_ms: now_ms(),
        exe_path: CURL,
        blocked_count: 2,
        ..RollupDelta::default()
    };
    store.record_hourly_rollup(&delta).unwrap();
    assert_eq!(
        store
            .query_overview(TimeRange::Last1Hour)
            .unwrap()
            .blocked_connections,
        2
    );
}

#[test]
fn read_only_store_should_see_writes_but_reject_its_own() {
    let dir = std::env::temp_dir().join(format!("aegis-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("test.db");
    assert!(
        AegisStore::open_read_only(&path).is_err(),
        "must not create a database"
    );
    {
        let writer = AegisStore::open(&path).unwrap();
        let reader = AegisStore::open_read_only(&path).unwrap();
        writer
            .upsert_connections_batch(&[connection("a", CHROME, "a.test", "DE", 1)])
            .unwrap();
        assert_eq!(
            reader
                .query_connections(&ConnectionQuery::default())
                .unwrap()
                .len(),
            1
        );
        assert!(reader.save_settings(&AegisSettings::default()).is_err());
    }
    AegisStore::open(&path).expect("reopening must not migrate twice");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Run with `cargo test --release -p aegis-storage -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark, inserts one million rows"]
fn queries_should_stay_fast_with_a_million_rows() {
    let store = store();
    // 60 apps with 8 hosts each, evenly spread over 90 days. Filled through SQL because a
    // million single upserts would dominate the run time.
    store
        .conn()
        .execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 999999)
             INSERT INTO connections
             SELECT i, 1, 'C:\\apps\\app' || (i % 60) || '.exe', 'app' || (i % 60) || '.exe', NULL, 1,
                    'tcp', 'outbound', '10.0.0.2', 50000,
                    '20.' || (i % 60) || '.0.' || (i / 60 % 8), 443,
                    'host' || (i % 60 * 8 + i / 60 % 8) || '.test',
                    substr('DEUSFRNLIEJP', i / 60 % 6 * 2 + 1, 2), 'Country', 'City', 1.0, 1.0,
                    13335, 'Org', 1000, 1000, 'allow', {now} - i * 7776, {now} - i * 7776, i < 100
             FROM n;
             INSERT INTO geo_places SELECT DISTINCT country_code, city, country_name, 1.0, 1.0 FROM connections;",
            now = now_ms()
        ))
        .unwrap();
    for (table, width) in [
        ("minutely", MINUTE_MS),
        ("hourly", HOUR_MS),
        ("daily", DAY_MS),
    ] {
        store
            .conn()
            .execute_batch(&format!(
                "INSERT INTO bandwidth_rollups_{table}
                 SELECT last_seen_ms - last_seen_ms % {width}, exe_path, domain, country_code, city,
                        SUM(bytes_sent), SUM(bytes_received), COUNT(*), 0
                 FROM connections WHERE '{table}' <> 'minutely' OR last_seen_ms > {}
                 GROUP BY 1, 2, 3, 4, 5",
                now_ms() - 2 * HOUR_MS
            ))
            .unwrap();
    }
    let time = |name: &str, run: &dyn Fn()| {
        run();
        let start = std::time::Instant::now();
        run();
        println!("{name:<32} {:?}", start.elapsed());
    };
    let query = |q: ConnectionQuery| drop(store.query_connections(&q).unwrap());
    let q = ConnectionQuery::default;
    time("latest page", &|| query(q()));
    time("by country", &|| {
        query(ConnectionQuery {
            country_code: Some("JP".into()),
            ..q()
        })
    });
    time("by app", &|| {
        query(ConnectionQuery {
            exe_path: Some("app7.exe".into()),
            ..q()
        })
    });
    time("active only", &|| {
        query(ConnectionQuery {
            active_only: Some(true),
            ..q()
        })
    });
    time("search, frequent", &|| {
        query(ConnectionQuery {
            search: Some("host7".into()),
            ..q()
        })
    });
    time("search, no hit", &|| {
        query(ConnectionQuery {
            search: Some("nope".into()),
            ..q()
        })
    });
    for range in [
        TimeRange::Last1Hour,
        TimeRange::Last24Hours,
        TimeRange::Last7Days,
        TimeRange::Last30Days,
        TimeRange::All,
    ] {
        time(&format!("app summaries {range:?}"), &|| {
            drop(store.query_app_summaries(range).unwrap())
        });
        time(&format!("geo nodes {range:?}"), &|| {
            drop(store.query_geo_nodes(range).unwrap())
        });
    }
    time("explain host", &|| {
        drop(store.explain_host("host7.test").unwrap())
    });
}
