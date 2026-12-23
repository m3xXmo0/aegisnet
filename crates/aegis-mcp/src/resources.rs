//! MCP resources: the argument-free views of the tools, for clients that attach context by URI.

use std::path::Path;

use anyhow::Result;
use serde_json::{json, Value};

use crate::tools;

struct Resource {
    uri: &'static str,
    name: &'static str,
    description: &'static str,
    /// Tool that produces the content, called without arguments.
    tool: &'static str,
}

const RESOURCES: [Resource; 3] = [
    Resource {
        uri: "aegisnet://overview",
        name: "Network overview",
        description: "Traffic totals, connection counts and firewall state of the last 24 hours.",
        tool: "get_network_overview",
    },
    Resource {
        uri: "aegisnet://anomalies",
        name: "Recent anomalies",
        description: "The latest security and telemetry alerts, newest first.",
        tool: "list_anomalies",
    },
    Resource {
        uri: "aegisnet://firewall-rules",
        name: "Firewall rules",
        description: "All stored firewall rules, highest priority first.",
        tool: "list_firewall_rules",
    },
];

pub fn definitions() -> Vec<Value> {
    RESOURCES
        .iter()
        .map(|resource| {
            json!({
                "uri": resource.uri,
                "name": resource.name,
                "description": resource.description,
                "mimeType": "application/json",
            })
        })
        .collect()
}

/// `None` if there is no such resource.
pub fn read(db: &Path, uri: &str) -> Option<Result<Value>> {
    let resource = RESOURCES.iter().find(|resource| resource.uri == uri)?;
    tools::call(db, resource.tool, json!({}))
}
