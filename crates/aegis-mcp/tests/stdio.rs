//! Drives the real `aegis-mcp` binary over pipes against a populated SQLite database.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_storage::AegisStore;
use aegis_types::{
    AegisSettings, AlertSeverity, AnomalyAlert, AnomalyKind, ConnectionRecord, Direction,
    FirewallRule, FirewallRuleTarget, GeoInfo, ProcessInfo, Protocol, RuleAction, ThroughputSample,
};
use serde_json::{json, Value};

const CHROME: &str = r"C:\Program Files\Google\Chrome\chrome.exe";
const CURL: &str = r"C:\Windows\System32\curl.exe";
const DAY_MS: i64 = 86_400_000;

const TOOL_NAMES: [&str; 7] = [
    "get_network_overview",
    "get_top_bandwidth_apps",
    "query_connections",
    "get_geo_breakdown",
    "list_anomalies",
    "list_firewall_rules",
    "explain_host",
];

// ---------------------------------------------------------------- fixture

fn now_ms() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    elapsed.as_millis() as i64
}

/// Fresh directory per test, below `target/`.
fn temp_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn geo(country: &str, asn: u32, org: &str) -> Option<GeoInfo> {
    Some(GeoInfo {
        country_code: country.into(),
        country_name: format!("Country {country}"),
        city: None,
        latitude: 1.0,
        longitude: 2.0,
        asn: Some(asn),
        org: Some(org.into()),
    })
}

fn connection(id: &str, exe: &str, ip: &str, sent: u64, received: u64) -> ConnectionRecord {
    ConnectionRecord {
        id: id.into(),
        process: ProcessInfo {
            pid: 42,
            name: exe.rsplit('\\').next().unwrap().into(),
            exe_path: exe.into(),
            publisher: None,
            is_signed: exe == CHROME,
            icon_base64: None,
        },
        protocol: Protocol::Tcp,
        direction: Direction::Outbound,
        local_ip: "192.168.1.2".into(),
        local_port: 50_000,
        remote_ip: ip.into(),
        remote_port: 443,
        domain: None,
        geo: None,
        bytes_sent: sent,
        bytes_received: received,
        upload_bps: 0,
        download_bps: 0,
        action: RuleAction::Allow,
        first_seen_ms: now_ms(),
        last_seen_ms: now_ms(),
        is_active: false,
    }
}

fn rule(id: &str, enabled: bool, expires_at_ms: Option<i64>) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        name: format!("rule {id}"),
        enabled,
        action: RuleAction::Block,
        target: FirewallRuleTarget {
            exe_path: Some(CURL.into()),
            remote_ip: None,
            remote_cidr: None,
            domain: None,
            remote_port: None,
            protocol: None,
            direction: None,
        },
        priority: 100,
        notes: None,
        hit_count: 3,
        created_at_ms: now_ms(),
        expires_at_ms,
    }
}

fn alert(id: &str, age_ms: i64, acknowledged: bool) -> AnomalyAlert {
    AnomalyAlert {
        id: id.into(),
        kind: AnomalyKind::UnsignedAppNetwork,
        severity: AlertSeverity::High,
        title: "Unsigned app".into(),
        description: "line one\nline two".into(),
        app_name: "curl.exe".into(),
        exe_path: CURL.into(),
        remote_ip: Some("203.0.113.9".into()),
        domain: None,
        country_code: Some("RU".into()),
        timestamp_ms: now_ms() - age_ms,
        acknowledged,
    }
}

/// | id      | app    | host                       | country | sent  | received | state          |
/// |---------|--------|----------------------------|---------|-------|----------|----------------|
/// | web     | chrome | www.example.com 192.0.2.1  | DE      | 100   | 9000     | active         |
/// | api     | chrome | api.example.com 192.0.2.2  | US      | 200   | 300      | closed         |
/// | exfil   | curl   | 203.0.113.9                | RU      | 5000  | 10       | closed         |
/// | blocked | curl   | 203.0.113.9                | RU      | 0     | 0        | blocked        |
/// | old     | curl   | example.com 192.0.2.1      | DE      | 7     | 7        | three days old |
fn populate(db: &Path) -> AegisStore {
    let store = AegisStore::open(db).unwrap();
    let mut web = connection("web", CHROME, "192.0.2.1", 100, 9000);
    web.domain = Some("www.example.com".into());
    web.geo = geo("DE", 64500, "Example AG");
    web.is_active = true;
    let mut api = connection("api", CHROME, "192.0.2.2", 200, 300);
    api.domain = Some("api.example.com".into());
    api.geo = geo("US", 64501, "Example Inc");
    let mut exfil = connection("exfil", CURL, "203.0.113.9", 5000, 10);
    exfil.geo = geo("RU", 64502, "Bulletproof");
    let mut blocked = connection("blocked", CURL, "203.0.113.9", 0, 0);
    blocked.geo = exfil.geo.clone();
    blocked.action = RuleAction::Block;
    let mut old = connection("old", CURL, "192.0.2.1", 7, 7);
    old.domain = Some("example.com".into());
    old.geo = web.geo.clone();
    old.first_seen_ms -= 3 * DAY_MS;
    old.last_seen_ms -= 3 * DAY_MS;
    store
        .upsert_connections_batch(&[web, api, exfil, blocked, old])
        .unwrap();

    store
        .insert_throughput_sample(&ThroughputSample {
            timestamp_ms: now_ms(),
            upload_bps: 5300,
            download_bps: 9310,
            active_connections: 1,
            blocked_count: 1,
        })
        .unwrap();
    for rule in [
        rule("live", true, None),
        rule("disabled", false, None),
        rule("expired", true, Some(now_ms() - 1000)),
    ] {
        store.save_rule(&rule).unwrap();
    }
    for alert in [
        alert("new", 0, false),
        alert("seen", 1000, true),
        alert("older", 2000, false),
    ] {
        store.insert_anomaly(&alert).unwrap();
    }
    store
}

/// Path of a populated database that no other process holds open.
fn populated(test: &str) -> PathBuf {
    let db = temp_dir(test).join("aegisnet.db");
    populate(&db);
    db
}

// ---------------------------------------------------------------- client

fn server() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegis-mcp"));
    command
        .env_remove("AEGISNET_DB_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Sends `input`, closes stdin and waits for the server to exit.
fn run(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command.spawn().unwrap();
    // A server that already gave up closes the pipe; the assertions report that better.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

/// Every stdout line has to be a JSON-RPC message, otherwise this panics.
fn replies(output: &Output) -> Vec<Value> {
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout must be UTF-8");
    assert!(stdout.is_empty() || stdout.ends_with('\n'));
    stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("stdout must only carry JSON-RPC"))
        .collect()
}

fn exchange(db: &Path, input: &[u8]) -> Vec<Value> {
    let output = run(server().arg("--db").arg(db), input);
    assert!(output.status.success(), "server must exit cleanly on EOF");
    replies(&output)
}

fn request(db: &Path, method: &str, params: Value) -> Value {
    let message = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let mut replies = exchange(db, message.to_string().as_bytes());
    assert_eq!(replies.len(), 1, "one request, one reply");
    let reply = replies.remove(0);
    assert_eq!(
        (&reply["jsonrpc"], &reply["id"]),
        (&json!("2.0"), &json!(1))
    );
    reply
}

/// `isError` and the text of a tool result.
fn call_raw(db: &Path, tool: &str, arguments: Value) -> (bool, String) {
    let params = json!({ "name": tool, "arguments": arguments });
    let result = request(db, "tools/call", params)["result"].take();
    assert_eq!(result["content"][0]["type"], "text");
    let text = result["content"][0]["text"].as_str().unwrap().to_owned();
    (result["isError"].as_bool().unwrap(), text)
}

fn call(db: &Path, tool: &str, arguments: Value) -> Value {
    let (is_error, text) = call_raw(db, tool, arguments);
    assert!(!is_error, "{tool} failed: {text}");
    serde_json::from_str(&text).unwrap()
}

fn call_error(db: &Path, tool: &str, arguments: Value) -> String {
    let (is_error, text) = call_raw(db, tool, arguments);
    assert!(is_error, "{tool} should fail, got {text}");
    text
}

/// The `field` of every row in `rows`.
fn pluck<'a>(rows: &'a Value, field: &str) -> Vec<&'a str> {
    let rows = rows.as_array().expect("rows");
    rows.iter().map(|r| r[field].as_str().unwrap()).collect()
}

fn connection_ids(db: &Path, arguments: Value) -> Vec<String> {
    let result = call(db, "query_connections", arguments);
    let mut ids: Vec<String> = pluck(&result["connections"], "id")
        .into_iter()
        .map(Into::into)
        .collect();
    ids.sort();
    ids
}

// ---------------------------------------------------------------- protocol

#[test]
fn initialize_should_negotiate_the_protocol_version() {
    let db = populated("initialize");
    for (requested, answered) in [
        ("2025-11-25", "2025-11-25"),
        ("2025-06-18", "2025-06-18"),
        ("2025-03-26", "2025-03-26"),
        ("2024-11-05", "2024-11-05"),
        ("2099-01-01", "2025-11-25"),
    ] {
        let params = json!({
            "protocolVersion": requested,
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" }
        });
        let result = request(&db, "initialize", params)["result"].take();
        assert_eq!(result["protocolVersion"], answered);
        assert_eq!(result["serverInfo"]["name"], "aegis-mcp");
        assert!(result["capabilities"]["tools"].is_object());
        assert!(result["capabilities"]["resources"].is_object());
    }
}

#[test]
fn session_should_answer_requests_in_order_and_ignore_notifications() {
    let db = populated("session");
    let input = [
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":"ping-1","method":"ping"}"#,
        "",
        r#"{"jsonrpc":"2.0","method":"notifications/unknown","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":99,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    ]
    .join("\r\n");
    let replies = exchange(&db, input.as_bytes());
    let ids: Vec<&Value> = replies.iter().map(|r| &r["id"]).collect();
    assert_eq!(ids, [&json!(0), &json!("ping-1"), &json!(2)]);
    assert_eq!(replies[1]["result"], json!({}));
}

#[test]
fn malformed_messages_should_get_json_rpc_errors_without_ending_the_session() {
    let db = populated("malformed");
    let cases: [(&[u8], i64, Value); 12] = [
        (b"not json", -32700, Value::Null),
        (b"\"\xff\xfe\"", -32700, Value::Null),
        (b"[]", -32600, Value::Null),
        (b"42", -32600, Value::Null),
        (br#"{"id":5,"method":"ping"}"#, -32600, json!(5)),
        (br#"{"jsonrpc":"2.0","id":5}"#, -32600, json!(5)),
        (
            br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            -32600,
            Value::Null,
        ),
        (
            br#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
            -32600,
            Value::Null,
        ),
        // Newer clients probe with this and fall back to `initialize` on an error.
        (
            br#"{"jsonrpc":"2.0","id":5,"method":"server/discover"}"#,
            -32601,
            json!(5),
        ),
        (
            br#"{"jsonrpc":"2.0","id":5,"method":"tools/list","params":[]}"#,
            -32602,
            json!(5),
        ),
        (
            br#"{"jsonrpc":"2.0","id":5,"method":"initialize"}"#,
            -32602,
            json!(5),
        ),
        (
            br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}}"#,
            -32602,
            json!(5),
        ),
    ];
    let mut input = Vec::new();
    for (message, _, _) in &cases {
        input.extend_from_slice(message);
        input.push(b'\n');
    }
    let replies = exchange(&db, &input);
    assert_eq!(replies.len(), cases.len());
    for ((message, code, id), reply) in cases.iter().zip(&replies) {
        let message = String::from_utf8_lossy(message);
        assert_eq!(reply["error"]["code"], *code, "{message}");
        assert_eq!(&reply["id"], id, "{message}");
        assert!(reply["error"]["message"].is_string(), "{message}");
        assert!(reply.get("result").is_none(), "{message}");
    }
}

#[test]
fn unknown_tool_or_malformed_call_should_be_a_protocol_error() {
    let db = populated("unknown_tool");
    for params in [
        json!({ "name": "drop_tables", "arguments": {} }),
        json!({ "name": "list_anomalies", "arguments": [10] }),
        json!({ "name": "list_anomalies", "arguments": "{}" }),
    ] {
        let reply = request(&db, "tools/call", params);
        assert_eq!(reply["error"]["code"], -32602);
    }
}

#[test]
fn batch_should_be_answered_with_one_array() {
    let db = populated("batch");
    let input = concat!(
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},7]"#,
        "\n",
        r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
        "\n"
    );
    let replies = exchange(&db, input.as_bytes());
    assert_eq!(replies.len(), 1, "a batch of notifications gets no reply");
    let batch = replies[0].as_array().unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0]["id"], 1);
    assert_eq!(batch[1]["error"]["code"], -32600);
}

// ---------------------------------------------------------------- tools

#[test]
fn tools_list_should_describe_seven_read_only_tools() {
    let db = populated("tools_list");
    let result = request(&db, "tools/list", json!({}))["result"].take();
    assert_eq!(pluck(&result["tools"], "name"), TOOL_NAMES);
    for tool in result["tools"].as_array().unwrap() {
        assert!(tool["description"].as_str().unwrap().len() > 20);
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        for property in tool["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .values()
        {
            for keyword in property.as_object().unwrap().keys() {
                // Gemini rejects tools whose schema uses keywords outside its subset.
                let portable = ["type", "description", "enum", "minimum", "maximum"];
                assert!(portable.contains(&keyword.as_str()), "{keyword}");
            }
        }
    }
}

/// Catches a schema that drifted away from what the tool really accepts.
#[test]
fn every_advertised_argument_should_be_accepted_and_leave_the_database_untouched() {
    let db = populated("schema_sync");
    let before = fs::read(&db).unwrap();
    let tools = request(&db, "tools/list", json!({}))["result"]["tools"].take();
    for tool in tools.as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        let schema = &tool["inputSchema"];
        let properties = schema["properties"].as_object().unwrap();
        let mut arguments = json!({});
        for (key, property) in properties {
            arguments[key] = match property["type"].as_str().unwrap() {
                "boolean" => json!(true),
                "integer" => property["maximum"].clone(),
                _ => property.get("enum").map_or(json!("x"), |e| e[0].clone()),
            };
            for value in property["enum"].as_array().into_iter().flatten() {
                let mut with_value = arguments.clone();
                with_value[key] = value.clone();
                for required in schema["required"].as_array().unwrap() {
                    with_value[required.as_str().unwrap()] = json!("x");
                }
                call(&db, name, with_value);
            }
        }
        call(&db, name, arguments);
    }
    assert_eq!(fs::read(&db).unwrap(), before);
}

#[test]
fn overview_should_report_totals_without_live_placeholders() {
    let db = populated("overview");
    let overview = call(&db, "get_network_overview", json!({ "range": "24h" }));
    assert_eq!(
        overview,
        json!({
            "range": "24h",
            "totalBytesSent": 5300,
            "totalBytesReceived": 9310,
            "activeConnections": 1,
            "blockedConnections": 1,
            "uniqueApps": 2,
            "unreadAnomalies": 2,
            "firewallEnabled": true,
            "askToConnectEnabled": false,
        })
    );
}

#[test]
fn top_apps_should_rank_by_the_requested_direction() {
    let db = populated("top_apps");
    for (sort_by, first) in [
        ("upload", "curl.exe"),
        ("download", "chrome.exe"),
        ("total", "chrome.exe"),
    ] {
        let arguments = json!({ "range": "24h", "sort_by": sort_by, "limit": 1 });
        let result = call(&db, "get_top_bandwidth_apps", arguments);
        assert_eq!(pluck(&result["apps"], "name"), [first], "{sort_by}");
        assert_eq!(result["truncated"], true);
    }
    let result = call(&db, "get_top_bandwidth_apps", json!({}));
    assert_eq!(pluck(&result["apps"], "name"), ["chrome.exe", "curl.exe"]);
    assert_eq!(result["truncated"], false);
    assert_eq!(result["apps"][0]["bytesReceived"], 9300);
    assert!(result["apps"][0].get("currentUploadBps").is_none());
}

#[test]
fn query_connections_should_apply_every_filter() {
    let db = populated("connections");
    let cases = [
        (json!({}), vec!["api", "blocked", "exfil", "web"]),
        (
            json!({ "range": "all" }),
            vec!["api", "blocked", "exfil", "old", "web"],
        ),
        (json!({ "search": "EXAMPLE.com" }), vec!["api", "web"]),
        (json!({ "search": "203.0.113" }), vec!["blocked", "exfil"]),
        (json!({ "app_name": "CURL.exe" }), vec!["blocked", "exfil"]),
        (json!({ "app_name": CHROME }), vec!["api", "web"]),
        (json!({ "country_code": "us" }), vec!["api"]),
        (json!({ "action": "block" }), vec!["blocked"]),
        (
            json!({ "range": "7d", "app_name": "curl.exe", "country_code": "DE" }),
            vec!["old"],
        ),
        (
            json!({ "app_name": "", "country_code": " ", "search": "" }),
            vec!["api", "blocked", "exfil", "web"],
        ),
        (
            json!({ "range": null, "action": null, "limit": null }),
            vec!["api", "blocked", "exfil", "web"],
        ),
        (json!({ "search": "nothing-like-this" }), vec![]),
    ];
    for (arguments, expected) in cases {
        assert_eq!(
            connection_ids(&db, arguments.clone()),
            expected,
            "{arguments}"
        );
    }
}

#[test]
fn query_connections_should_return_forensic_detail_and_flag_cut_off_results() {
    let db = populated("connection_detail");
    let result = call(
        &db,
        "query_connections",
        json!({ "search": "www.example.com" }),
    );
    let row = &result["connections"][0];
    assert_eq!(row["domain"], "www.example.com");
    assert_eq!(row["geo"]["countryCode"], "DE");
    assert_eq!(row["geo"]["asn"], 64500);
    assert_eq!(
        (&row["bytesSent"], &row["bytesReceived"]),
        (&json!(100), &json!(9000))
    );
    assert_eq!(row["process"]["exePath"], CHROME);
    assert!(row.get("uploadBps").is_none());
    assert!(row["process"].get("iconBase64").is_none());
    assert_eq!(result["range"], "24h");

    for (limit, returned, truncated) in [(3, 3, true), (4, 4, false)] {
        let result = call(&db, "query_connections", json!({ "limit": limit }));
        assert_eq!(result["returned"], returned);
        assert_eq!(result["truncated"], truncated);
    }
}

#[test]
fn geo_breakdown_should_group_by_country_and_asn() {
    let db = populated("geo");
    let result = call(&db, "get_geo_breakdown", json!({ "range": "24h" }));
    assert_eq!(
        pluck(&result["networks"], "countryCode"),
        ["DE", "RU", "US"]
    );
    let russia = &result["networks"][1];
    assert_eq!(russia["asn"], 64502);
    assert_eq!(russia["bytesSent"], 5000);
    assert_eq!(russia["blockedCount"], 1);
    assert_eq!(russia["uniqueApps"], 1);
}

#[test]
fn geo_breakdown_should_add_up_to_the_same_bytes_as_the_top_apps() {
    let db = temp_dir("geo_consistency").join("aegisnet.db");
    let store = populate(&db);
    let mut tunnel = connection("tunnel", CURL, "192.0.2.1", 1_000_000, 2_000_000);
    tunnel.geo = geo("DE", 64500, "Example AG");
    tunnel.last_seen_ms -= 3 * DAY_MS;
    let mut tunnel_now = tunnel.clone();
    tunnel_now.last_seen_ms = now_ms();
    tunnel_now.bytes_sent += 11;
    tunnel_now.bytes_received += 22;
    store
        .upsert_connections_batch(&[tunnel, tunnel_now])
        .unwrap();

    let totals = |tool: &str, rows: &str, range: &str| {
        let result = call(&db, tool, json!({ "range": range }));
        let sum = |field: &str| -> u64 {
            let rows = result[rows].as_array().unwrap();
            rows.iter().map(|row| row[field].as_u64().unwrap()).sum()
        };
        (sum("bytesSent"), sum("bytesReceived"))
    };
    for range in ["15m", "1h", "24h", "7d", "30d", "all"] {
        assert_eq!(
            totals("get_geo_breakdown", "networks", range),
            totals("get_top_bandwidth_apps", "apps", range),
            "{range}"
        );
    }
    assert_eq!(
        totals("get_geo_breakdown", "networks", "24h"),
        (5_311, 9_332),
        "traffic of the days before is not part of the last 24 hours"
    );
}

#[test]
fn anomalies_should_be_filtered_and_limited_newest_first() {
    let db = populated("anomalies");
    let all = call(&db, "list_anomalies", json!({}));
    assert_eq!(pluck(&all["anomalies"], "id"), ["new", "seen", "older"]);
    assert_eq!(all["anomalies"][0]["description"], "line one\nline two");

    let unread = call(
        &db,
        "list_anomalies",
        json!({ "unacknowledged_only": true }),
    );
    assert_eq!(pluck(&unread["anomalies"], "id"), ["new", "older"]);

    let latest = call(&db, "list_anomalies", json!({ "limit": 1 }));
    assert_eq!(pluck(&latest["anomalies"], "id"), ["new"]);
    assert_eq!(latest["truncated"], true);
}

#[test]
fn offset_should_reach_every_row_behind_a_truncated_result() {
    let db = populated("offset");
    for (tool, key, mut arguments, expected) in [
        (
            "query_connections",
            "connections",
            json!({ "range": "all" }),
            5,
        ),
        ("list_anomalies", "anomalies", json!({}), 3),
        (
            "list_anomalies",
            "anomalies",
            json!({ "unacknowledged_only": true }),
            2,
        ),
    ] {
        arguments["limit"] = json!(1);
        let mut ids = Vec::new();
        loop {
            // Floats without a fraction are integers in JSON Schema.
            arguments["offset"] = json!(ids.len() as f64);
            let result = call(&db, tool, arguments.clone());
            ids.extend(pluck(&result[key], "id").into_iter().map(str::to_owned));
            if result["truncated"] == false {
                break;
            }
        }
        assert_eq!(ids.len(), expected, "{tool}");
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), expected, "{tool} repeated a row");
    }
}

#[test]
fn enabled_rules_should_exclude_disabled_and_expired_ones() {
    let db = populated("rules");
    let all = call(&db, "list_firewall_rules", json!({}));
    assert_eq!(all["returned"], 3);
    let enabled = call(&db, "list_firewall_rules", json!({ "enabled_only": true }));
    assert_eq!(pluck(&enabled["rules"], "id"), ["live"]);
    assert_eq!(enabled["rules"][0]["target"]["exePath"], CURL);
}

#[test]
fn explain_host_should_aggregate_apps_by_ip_and_by_domain() {
    let db = populated("explain_host");
    let by_ip = call(&db, "explain_host", json!({ "host_or_ip": "203.0.113.9" }));
    assert_eq!(pluck(&by_ip["apps"], "exePath"), [CURL]);
    assert_eq!(
        (&by_ip["bytesSent"], &by_ip["bytesReceived"]),
        (&json!(5000), &json!(10))
    );
    assert_eq!(by_ip["networks"][0]["org"], "Bulletproof");
    assert_eq!(by_ip["anomalies"].as_array().unwrap().len(), 3);

    // Covers subdomains and goes back further than the 24 hour default of the other tools.
    let by_domain = call(&db, "explain_host", json!({ "host_or_ip": "example.com" }));
    assert_eq!(by_domain["connectionCount"], 3);
    assert_eq!(
        pluck(&by_domain["apps"], "appName"),
        ["chrome.exe", "curl.exe"]
    );

    let unknown = call(&db, "explain_host", json!({ "host_or_ip": "unknown.test" }));
    assert_eq!(unknown["connectionCount"], 0);
}

#[test]
fn invalid_arguments_should_come_back_as_tool_errors_the_model_can_fix() {
    let db = populated("invalid_arguments");
    for (tool, arguments, hint) in [
        ("get_network_overview", json!({ "range": "2h" }), "15m"),
        (
            "get_top_bandwidth_apps",
            json!({ "sort_by": "name" }),
            "upload",
        ),
        ("query_connections", json!({ "action": "deny" }), "block"),
        (
            "query_connections",
            json!({ "country": "DE" }),
            "country_code",
        ),
        (
            "query_connections",
            json!({ "limit": 0 }),
            "between 1 and 500",
        ),
        (
            "query_connections",
            json!({ "limit": 501 }),
            "between 1 and 500",
        ),
        (
            "list_anomalies",
            json!({ "limit": 2.5 }),
            "between 1 and 500",
        ),
        (
            "list_anomalies",
            json!({ "limit": -1 }),
            "between 1 and 500",
        ),
        ("list_anomalies", json!({ "offset": -1 }), "offset must be"),
        (
            "query_connections",
            json!({ "offset": 0.5 }),
            "offset must be",
        ),
        ("explain_host", json!({}), "host_or_ip"),
        ("explain_host", json!({ "host_or_ip": " " }), "host_or_ip"),
    ] {
        let message = call_error(&db, tool, arguments.clone());
        assert!(message.contains(hint), "{tool} {arguments}: {message}");
    }
}

#[test]
fn whole_number_floats_should_count_as_integers() {
    let db = populated("float_limit");
    let result = call(&db, "list_anomalies", json!({ "limit": 2.0 }));
    assert_eq!(result["returned"], 2);
}

// ---------------------------------------------------------------- resources

#[test]
fn every_listed_resource_should_be_readable() {
    let db = populated("resources");
    let list = request(&db, "resources/list", json!({}))["result"].take();
    let uris = pluck(&list["resources"], "uri");
    assert_eq!(
        uris,
        [
            "aegisnet://overview",
            "aegisnet://anomalies",
            "aegisnet://firewall-rules"
        ]
    );
    for (uri, key) in uris
        .into_iter()
        .zip(["totalBytesSent", "anomalies", "rules"])
    {
        let result = request(&db, "resources/read", json!({ "uri": uri }))["result"].take();
        let content = &result["contents"][0];
        assert_eq!(content["uri"], uri);
        assert_eq!(content["mimeType"], "application/json");
        let body: Value = serde_json::from_str(content["text"].as_str().unwrap()).unwrap();
        assert!(body.get(key).is_some(), "{uri} lacks {key}");
    }
}

#[test]
fn unknown_resource_should_be_reported_as_not_found() {
    let db = populated("unknown_resource");
    let reply = request(&db, "resources/read", json!({ "uri": "file:///C:/secret" }));
    assert_eq!(reply["error"]["code"], -32002);
    let reply = request(&db, "resources/read", json!({}));
    assert_eq!(reply["error"]["code"], -32602);
}

// ---------------------------------------------------------------- database access

#[test]
fn running_server_should_see_what_the_app_writes_meanwhile() {
    let db = temp_dir("live_writer").join("aegisnet.db");
    let writer = populate(&db);
    let mut child = server().arg("--db").arg(&db).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut count_connections = || {
        let params = json!({ "name": "query_connections", "arguments": {} });
        let message =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });
        writeln!(stdin, "{message}").unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str::<Value>(text).unwrap()["returned"].clone()
    };
    assert_eq!(count_connections(), 4);
    let fresh = connection("fresh", CURL, "198.51.100.7", 1, 1);
    writer.upsert_connections_batch(&[fresh]).unwrap();
    assert_eq!(count_connections(), 5);
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn missing_database_should_fail_the_call_but_not_the_server() {
    let db = temp_dir("missing_db").join("aegisnet.db");
    let message = call_error(&db, "get_network_overview", json!({}));
    assert!(message.contains("aegisnet.db"), "{message}");
    let reply = request(
        &db,
        "resources/read",
        json!({ "uri": "aegisnet://overview" }),
    );
    assert_eq!(reply["error"]["code"], -32603);
    assert!(
        !db.exists(),
        "a read-only server must not create the database"
    );
}

#[test]
fn disabling_mcp_in_the_settings_should_block_all_data_access() {
    let db = temp_dir("mcp_disabled").join("aegisnet.db");
    let settings = AegisSettings {
        mcp_server_enabled: false,
        ..AegisSettings::default()
    };
    populate(&db).save_settings(&settings).unwrap();
    for tool in TOOL_NAMES {
        let arguments = match tool {
            "explain_host" => json!({ "host_or_ip": "example.com" }),
            _ => json!({}),
        };
        assert!(
            call_error(&db, tool, arguments).contains("settings"),
            "{tool}"
        );
    }
    let reply = request(
        &db,
        "resources/read",
        json!({ "uri": "aegisnet://anomalies" }),
    );
    assert_eq!(reply["error"]["code"], -32603);
}

// ---------------------------------------------------------------- command line

const LIST_CALL: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_firewall_rules"}}"#;

fn has_rules(output: &Output) -> bool {
    let replies = replies(output);
    replies[0]["result"]["isError"] == false
}

#[test]
fn database_path_should_come_from_flag_then_environment_then_appdata() {
    let dir = temp_dir("db_path");
    fs::create_dir(dir.join("AegisNet")).unwrap();
    let db = dir.join("AegisNet").join("aegisnet.db");
    populate(&db);
    let missing = dir.join("missing.db");

    let flag = run(
        server()
            .arg("--db")
            .arg(&db)
            .env("AEGISNET_DB_PATH", &missing),
        LIST_CALL,
    );
    assert!(has_rules(&flag));
    let variable = run(
        server()
            .env("AEGISNET_DB_PATH", &db)
            .env("APPDATA", &missing),
        LIST_CALL,
    );
    assert!(has_rules(&variable));
    let default = run(server().env("APPDATA", &dir), LIST_CALL);
    assert!(has_rules(&default));
    let empty_variable = run(
        server().env("AEGISNET_DB_PATH", "").env("APPDATA", &dir),
        LIST_CALL,
    );
    assert!(has_rules(&empty_variable));
}

#[test]
fn bad_command_line_should_explain_itself_on_stderr_only() {
    for arguments in [
        vec!["--database", "x"],
        vec!["--db"],
        vec!["--db", "x", "y"],
    ] {
        let output = run(server().args(&arguments), LIST_CALL);
        assert!(!output.status.success(), "{arguments:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--db <path>"));
    }
}

#[test]
fn logs_should_go_to_stderr_without_terminal_escapes() {
    let db = populated("logs");
    let output = run(server().arg("--db").arg(&db), LIST_CALL);
    assert_eq!(replies(&output).len(), 1);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("aegisnet.db"),
        "startup is logged: {stderr}"
    );
    assert!(
        !stderr.contains('\u{1b}'),
        "clients store stderr in plain log files"
    );
}
