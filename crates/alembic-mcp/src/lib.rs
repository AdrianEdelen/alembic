//! Minimal stdio JSON-RPC 2.0 MCP server bridged strictly to `alembicd` `planner.sock`.
//!
//! Enforces the untrusted-agent boundary: never touches `control.sock`, host filesystems, or
//! network sockets, and never exposes operator-only operations (`commit`, `import`, `secret_*`,
//! `label`, `rewind`, `image_pull`).

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alembic_control_api::{
    ControlRequest, ControlResponse, ControlResult, MAX_RUN_TIMEOUT_SECS, call_unix,
};
use alembic_gatekeeper::{
    EgressClass, Integrity, MAX_ID_LEN, MountIntent, MountSpec, WorkspaceReq, validate_id,
};
use serde::Deserialize;
use serde_json::{Value, json};
use state_btrfs::BranchIntent;

pub use alembic_control_api::DEFAULT_PLANNER_SOCKET;
pub const MAX_MCP_LINE_BYTES: usize = 128 * 1024;
const PROTOCOL_VERSION: &str = "2024-11-05";

static BRANCH_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunSandboxedArgs {
    volume: String,
    command: Vec<String>,
    #[serde(default)]
    branch_id: Option<String>,
    #[serde(default)]
    intent: Option<String>,
    #[serde(default)]
    egress: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BranchIdArgs {
    branch_id: String,
}

pub fn default_planner_socket() -> PathBuf {
    std::env::var_os("ALEMBIC_PLANNER_SOCK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PLANNER_SOCKET))
}

fn generate_branch_id() -> String {
    let seq = BRANCH_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mcp-{}-{seq}", std::process::id())
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_err(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

fn tool_ok(summary: &str, payload: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": summary }],
        "structuredContent": payload,
        "isError": false,
    })
}

fn tool_err(summary: &str, payload: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": summary }],
        "structuredContent": payload,
        "isError": true,
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "status",
            "description": "List volumes, snapshots, and active CoW branches visible to the planner role.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "image_list",
            "description": "List cached read-only OCI workspace images registered in alembicd (informational; planner runs use the daemon default workspace image).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "run_sandboxed",
            "description": "Execute a command inside an isolated KVM microVM on a writable CoW branch (untrusted integrity, zero secrets; never commits to HEAD).",
            "inputSchema": {
                "type": "object",
                "required": ["volume", "command"],
                "properties": {
                    "volume": { "type": "string" },
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "branch_id": { "type": "string" },
                    "intent": { "type": "string", "enum": ["discard", "commit"], "description": "Default 'discard'; 'commit' retains an uncommitted branch for operator review." },
                    "egress": { "type": "string", "description": "'none' or 'restricted:<policy_id>'" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": MAX_RUN_TIMEOUT_SECS }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "diff_branch",
            "description": "Return a bounded unified diff for a planner-owned CoW branch.",
            "inputSchema": {
                "type": "object",
                "required": ["branch_id"],
                "properties": {
                    "branch_id": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "discard_branch",
            "description": "Discard a planner-owned uncommitted CoW branch.",
            "inputSchema": {
                "type": "object",
                "required": ["branch_id"],
                "properties": {
                    "branch_id": { "type": "string" }
                },
                "additionalProperties": false
            }
        }
    ])
}

fn parse_planner_egress(raw: Option<&str>) -> Result<EgressClass, String> {
    match raw.unwrap_or("none") {
        "none" => Ok(EgressClass::None),
        "unrestricted" => Err("unrestricted egress is forbidden on alembic-mcp".into()),
        s => match s.strip_prefix("restricted:") {
            Some(policy_id) if !policy_id.is_empty() => Ok(EgressClass::Restricted {
                policy_id: policy_id.to_string(),
            }),
            _ => Err(format!(
                "invalid egress '{s}' (expected 'none' or 'restricted:<policy_id>')"
            )),
        },
    }
}

fn map_control_response(resp: ControlResponse) -> Value {
    match resp {
        ControlResponse::Ok { result } => match result {
            ControlResult::Status {
                volumes,
                snapshots,
                branches,
            } => tool_ok(
                &format!(
                    "status: {} volumes, {} snapshots, {} branches",
                    volumes.len(),
                    snapshots.len(),
                    branches.len()
                ),
                json!({ "volumes": volumes, "snapshots": snapshots, "branches": branches }),
            ),
            ControlResult::ImageList { images } => tool_ok(
                &format!("images: {} cached", images.len()),
                json!({ "images": images }),
            ),
            ControlResult::RunWorkspace {
                volume,
                branch_id,
                exit_code,
                output,
                diff,
            } => tool_ok(
                &format!(
                    "run_sandboxed {volume}/{branch_id}: exit={exit_code}, diff_entries={}",
                    diff.len()
                ),
                json!({
                    "volume": volume,
                    "branch_id": branch_id,
                    "exit_code": exit_code,
                    "output": output,
                    "diff": diff,
                }),
            ),
            ControlResult::DiffBranchPatch {
                volume,
                branch_id,
                entries,
                patch,
                truncated,
            } => tool_ok(
                &format!(
                    "diff {volume}/{branch_id}: {} entries{}",
                    entries.len(),
                    if truncated { " (truncated)" } else { "" }
                ),
                json!({
                    "volume": volume,
                    "branch_id": branch_id,
                    "entries": entries,
                    "patch": patch,
                    "truncated": truncated,
                }),
            ),
            ControlResult::DiscardBranch { branch_id } => tool_ok(
                &format!("discarded branch {branch_id}"),
                json!({ "outcome": "discarded", "branch_id": branch_id }),
            ),
            other => tool_ok("ok", json!({ "result": other })),
        },
        ControlResponse::Error {
            code,
            message,
            spec_hash,
            reasons,
        } => tool_err(
            &format!("{code:?}: {message}"),
            json!({
                "code": code,
                "message": message,
                "spec_hash": spec_hash,
                "reasons": reasons,
            }),
        ),
        ControlResponse::Chunk { .. } => tool_err(
            "unexpected streaming Chunk response from planner socket",
            json!({
                "code": "internal",
                "message": "unexpected streaming Chunk response from planner socket",
            }),
        ),
    }
}

fn ensure_empty_args(tool: &str, args: &Value) -> Result<(), (i32, String)> {
    match args {
        Value::Null => Ok(()),
        Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err((-32602, format!("{tool} accepts no arguments"))),
    }
}

fn call_tool(socket: &Path, name: &str, args: Value) -> Result<Value, (i32, String)> {
    let req = match name {
        "status" => {
            ensure_empty_args("status", &args)?;
            ControlRequest::Status {}
        }
        "image_list" => {
            ensure_empty_args("image_list", &args)?;
            ControlRequest::ImageList {}
        }
        "run_sandboxed" => {
            let parsed: RunSandboxedArgs = serde_json::from_value(args)
                .map_err(|e| (-32602, format!("invalid run_sandboxed arguments: {e}")))?;
            if parsed.command.is_empty() {
                return Err((-32602, "run_sandboxed requires non-empty command".into()));
            }
            let (intent, mount_intent) = match parsed.intent.as_deref().unwrap_or("discard") {
                "commit" => (BranchIntent::Commit, MountIntent::BranchCommit),
                "discard" => (BranchIntent::Discard, MountIntent::ForkDiscard),
                "maint" => {
                    return Err((
                        -32602,
                        "exclusive maintenance intent is forbidden on alembic-mcp".into(),
                    ));
                }
                other => {
                    return Err((
                        -32602,
                        format!("invalid intent '{other}' (expected 'commit' or 'discard')"),
                    ));
                }
            };
            let egress = parse_planner_egress(parsed.egress.as_deref()).map_err(|e| (-32602, e))?;
            let branch_id = parsed.branch_id.unwrap_or_else(generate_branch_id);
            validate_id(&branch_id).map_err(|e| (-32602, e))?;
            let ws_id = {
                let candidate = format!("ws-{branch_id}");
                if candidate.len() <= MAX_ID_LEN {
                    candidate
                } else {
                    candidate[..MAX_ID_LEN].to_string()
                }
            };
            ControlRequest::RunWorkspace {
                volume: parsed.volume.clone(),
                branch_id: branch_id.clone(),
                intent,
                workspace: WorkspaceReq {
                    id: ws_id,
                    integrity: Integrity::Untrusted,
                    egress,
                    mounts: vec![MountSpec {
                        volume_id: parsed.volume,
                        intent: mount_intent,
                        branch_id: Some(branch_id),
                    }],
                    secrets: vec![],
                },
                override_grant: None,
                rootfs: None,
                egress_allow: vec![],
                command: parsed.command,
                timeout_secs: parsed.timeout_secs,
                stream: false,
            }
        }
        "diff_branch" => {
            let parsed: BranchIdArgs = serde_json::from_value(args)
                .map_err(|e| (-32602, format!("invalid diff_branch arguments: {e}")))?;
            ControlRequest::DiffBranchPatch {
                branch_id: parsed.branch_id,
            }
        }
        "discard_branch" => {
            let parsed: BranchIdArgs = serde_json::from_value(args)
                .map_err(|e| (-32602, format!("invalid discard_branch arguments: {e}")))?;
            ControlRequest::DiscardBranch {
                branch_id: parsed.branch_id,
            }
        }
        other => {
            return Err((-32602, format!("unknown or disallowed tool '{other}'")));
        }
    };

    match call_unix(socket, &req) {
        Ok(resp) => Ok(map_control_response(resp)),
        Err(err) => Ok(tool_err(
            &format!("io_error: planner socket {}: {err}", socket.display()),
            json!({
                "code": "io_error",
                "message": format!("planner socket {}: {err}", socket.display()),
            }),
        )),
    }
}

/// Handle one raw MCP JSON-RPC line against `planner_sock`. Returns `None` for notifications.
pub fn handle_mcp_line(planner_sock: &Path, line: &[u8]) -> Option<Value> {
    if line.len() > MAX_MCP_LINE_BYTES {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            format!("request exceeds {MAX_MCP_LINE_BYTES} byte limit"),
        ));
    }
    let req: JsonRpcRequest = match serde_json::from_slice(line) {
        Ok(r) => r,
        Err(err) => {
            return Some(jsonrpc_err(
                Value::Null,
                -32700,
                format!("invalid JSON-RPC request: {err}"),
            ));
        }
    };
    if req.jsonrpc != "2.0" {
        return Some(jsonrpc_err(
            req.id.unwrap_or(Value::Null),
            -32600,
            "jsonrpc version must be '2.0'",
        ));
    }
    let id = req.id?;

    match req.method.as_str() {
        "initialize" => Some(jsonrpc_ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "alembic-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            }),
        )),
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => {
            let Some(name) = req.params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(id, -32602, "tools/call requires string 'name'"));
            };
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(planner_sock, name, args) {
                Ok(res) => Some(jsonrpc_ok(id, res)),
                Err((code, msg)) => Some(jsonrpc_err(id, code, msg)),
            }
        }
        other => Some(jsonrpc_err(
            id,
            -32601,
            format!("method not found: {other}"),
        )),
    }
}

enum ReadLine {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<ReadLine> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return if oversized {
                Ok(ReadLine::TooLarge)
            } else if buf.is_empty() {
                Ok(ReadLine::Eof)
            } else {
                Ok(ReadLine::Line(buf))
            };
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if !oversized && buf.len() + pos <= max_bytes {
                buf.extend_from_slice(&chunk[..pos]);
                reader.consume(pos + 1);
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                return Ok(ReadLine::Line(buf));
            }
            reader.consume(pos + 1);
            return Ok(ReadLine::TooLarge);
        }
        let n = chunk.len();
        if !oversized && buf.len() + n <= max_bytes {
            buf.extend_from_slice(chunk);
        } else {
            oversized = true;
            buf.clear();
        }
        reader.consume(n);
    }
}

/// Serve newline-delimited MCP JSON-RPC 2.0 over `reader` and `writer`.
pub fn serve_stdio<R: BufRead, W: Write>(
    planner_sock: &Path,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    loop {
        match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES)? {
            ReadLine::Eof => break,
            ReadLine::TooLarge => {
                let err = jsonrpc_err(
                    Value::Null,
                    -32600,
                    format!("request exceeds {MAX_MCP_LINE_BYTES} byte limit"),
                );
                let mut out = serde_json::to_vec(&err).map_err(io::Error::other)?;
                out.push(b'\n');
                writer.write_all(&out)?;
                writer.flush()?;
            }
            ReadLine::Line(line) => {
                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                if let Some(resp) = handle_mcp_line(planner_sock, &line) {
                    let mut out = serde_json::to_vec(&resp).map_err(io::Error::other)?;
                    out.push(b'\n');
                    writer.write_all(&out)?;
                    writer.flush()?;
                }
            }
        }
    }
    Ok(())
}
