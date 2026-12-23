//! JSON-RPC 2.0 framing and MCP method dispatch.

use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::Result;
use serde_json::{json, Value};

use crate::{resources, tools};

/// Revisions with the `initialize` handshake, newest first. Clients of the handshake-free
/// 2026-07-28 revision fall back to it when `server/discover` is answered with an error.
const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const INTERNAL_ERROR: i32 = -32603;
const RESOURCE_NOT_FOUND: i32 = -32002;

const INSTRUCTIONS: &str = "Read-only forensics on the network activity AegisNet recorded on \
    this Windows PC. Start with get_network_overview, then drill down with query_connections \
    and explain_host. Timestamps are Unix milliseconds in UTC. A result with \"truncated\": true \
    is incomplete: narrow the filters, raise the limit or read on with offset.";

struct RpcError {
    code: i32,
    message: String,
}

fn rpc_error(code: i32, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
    }
}

/// Answers newline-delimited messages until the client closes its end.
pub fn serve(mut input: impl BufRead, mut output: impl Write, db: &Path) -> Result<()> {
    let mut line = Vec::new();
    while input.read_until(b'\n', &mut line)? > 0 {
        if !line.trim_ascii().is_empty() {
            if let Some(reply) = handle_line(&line, db) {
                // Compact JSON escapes line breaks inside strings, so a reply is always one line.
                let mut reply = serde_json::to_vec(&reply)?;
                reply.push(b'\n');
                output.write_all(&reply)?;
                output.flush()?;
            }
        }
        line.clear();
    }
    Ok(())
}

fn handle_line(line: &[u8], db: &Path) -> Option<Value> {
    match serde_json::from_slice(line) {
        // Batches exist only in revision 2025-03-26, which requires servers to accept them.
        Ok(Value::Array(batch)) if !batch.is_empty() => {
            let replies: Vec<Value> = batch
                .iter()
                .filter_map(|message| handle_message(message, db))
                .collect();
            (!replies.is_empty()).then_some(Value::Array(replies))
        }
        Ok(message) => handle_message(&message, db),
        Err(err) => Some(reply(
            Value::Null,
            Err(rpc_error(PARSE_ERROR, format!("Parse error: {err}"))),
        )),
    }
}

/// `None` for messages that must not be answered.
fn handle_message(message: &Value, db: &Path) -> Option<Value> {
    let id = message.get("id");
    let usable_id = id.filter(|id| id.is_string() || id.is_number());
    let is_json_rpc = message["jsonrpc"] == "2.0";
    let is_response = message.get("result").is_some() || message.get("error").is_some();

    let result = match message["method"].as_str() {
        Some(_) if is_json_rpc && id.is_none() => return None,
        Some(method) if is_json_rpc && usable_id.is_some() => {
            dispatch(method, message.get("params"), db)
        }
        // This server never sends requests, so it has no use for responses.
        None if is_json_rpc && is_response => return None,
        _ => Err(rpc_error(INVALID_REQUEST, "Invalid JSON-RPC 2.0 request")),
    };
    Some(reply(usable_id.cloned().unwrap_or(Value::Null), result))
}

fn reply(id: Value, result: Result<Value, RpcError>) -> Value {
    match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(RpcError { code, message }) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    }
}

fn dispatch(method: &str, params: Option<&Value>, db: &Path) -> Result<Value, RpcError> {
    let empty = json!({});
    let params = params.unwrap_or(&empty);
    if !params.is_object() {
        return Err(rpc_error(INVALID_PARAMS, "params must be an object"));
    }
    match method {
        "initialize" => initialize(params),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools::definitions() })),
        "tools/call" => call_tool(params, db),
        "resources/list" => Ok(json!({ "resources": resources::definitions() })),
        "resources/read" => read_resource(params, db),
        _ => Err(rpc_error(
            METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
        )),
    }
}

fn initialize(params: &Value) -> Result<Value, RpcError> {
    let requested = string_param(params, "protocolVersion")?;
    let version = PROTOCOL_VERSIONS
        .into_iter()
        .find(|version| *version == requested)
        .unwrap_or(PROTOCOL_VERSIONS[0]);
    Ok(json!({
        "protocolVersion": version,
        "capabilities": { "tools": {}, "resources": {} },
        "serverInfo": { "name": "aegis-mcp", "version": env!("CARGO_PKG_VERSION") },
        "instructions": INSTRUCTIONS,
    }))
}

/// Failures inside a tool are results, not protocol errors, so the model sees and can fix them.
fn call_tool(params: &Value, db: &Path) -> Result<Value, RpcError> {
    let name = string_param(params, "name")?;
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(arguments) if arguments.is_object() => arguments.clone(),
        Some(_) => return Err(rpc_error(INVALID_PARAMS, "arguments must be an object")),
    };
    let result = tools::call(db, name, arguments)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, format!("Unknown tool: {name}")))?;
    let (text, is_error) = match result {
        Ok(data) => (data.to_string(), false),
        Err(err) => {
            tracing::warn!(tool = name, "tool call failed: {err:#}");
            (format!("{err:#}"), true)
        }
    };
    Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }))
}

fn read_resource(params: &Value, db: &Path) -> Result<Value, RpcError> {
    let uri = string_param(params, "uri")?;
    let data = resources::read(db, uri)
        .ok_or_else(|| rpc_error(RESOURCE_NOT_FOUND, format!("Resource not found: {uri}")))?
        .map_err(|err| {
            tracing::warn!(uri, "resource read failed: {err:#}");
            rpc_error(INTERNAL_ERROR, format!("{err:#}"))
        })?;
    Ok(json!({
        "contents": [{ "uri": uri, "mimeType": "application/json", "text": data.to_string() }]
    }))
}

fn string_param<'a>(params: &'a Value, key: &str) -> Result<&'a str, RpcError> {
    params[key]
        .as_str()
        .ok_or_else(|| rpc_error(INVALID_PARAMS, format!("{key} must be a string")))
}
