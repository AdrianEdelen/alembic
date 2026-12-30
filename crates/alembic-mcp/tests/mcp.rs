#![forbid(unsafe_code)]

use std::fs;
use std::io::Cursor;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use alembic_control_api::{
    ClientRole, ControlServer, WorkspaceExecOutcome, WorkspaceExecRequest, WorkspaceExecutor,
    current_euid, serve_unix_listener_for_role,
};
use alembic_gatekeeper::{Integrity, Sensitivity};
use alembic_mcp::{MAX_MCP_LINE_BYTES, serve_stdio};
use serde_json::{Value, json};
use state_btrfs::{DirCopyDriver, StateManager, VolumeMode};

struct MockExec;

impl WorkspaceExecutor for MockExec {
    fn execute(
        &self,
        req: &WorkspaceExecRequest,
    ) -> Result<WorkspaceExecOutcome, alembic_control_api::BackendError> {
        fs::write(req.branch_path.join("app.py"), "print('patched')\n")
            .map_err(|e| alembic_control_api::BackendError::Internal(e.to_string()))?;
        Ok(WorkspaceExecOutcome {
            exit_code: 0,
            output: "patched ok\n".into(),
        })
    }
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "alembic-mcp-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mcp_bridge_exposes_safe_planner_tools_and_blocks_operator_or_tainted_egress() {
    let root = temp_dir("e2e");
    let seed = root.join("seed");
    fs::create_dir_all(&seed).unwrap();
    fs::write(seed.join("app.py"), "print('orig')\n").unwrap();

    let mut state = StateManager::open(root.join("state"), DirCopyDriver).unwrap();
    state
        .init_volume_with_policy(
            "repo",
            VolumeMode::Branchable,
            Sensitivity::Sensitive,
            Integrity::Trusted,
        )
        .unwrap();
    state.import_dir("repo", &seed).unwrap();

    let uid = current_euid();
    let server = Arc::new(
        ControlServer::with_uids(state, vec![uid], vec![uid]).with_executor(Arc::new(MockExec)),
    );
    let planner_sock = root.join("planner.sock");
    let listener = UnixListener::bind(&planner_sock).unwrap();
    thread::spawn(move || {
        let _ = serve_unix_listener_for_role(listener, server, ClientRole::Planner);
    });

    let requests = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "status", "arguments": {} } }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "image_list", "arguments": {} } }),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "commit_branch", "arguments": { "volume": "repo", "branch_id": "x" }
        }}),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
            "name": "secret_set", "arguments": { "id": "k", "consumer_id": "c" }
        }}),
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
            "name": "run_sandboxed", "arguments": { "volume": "repo", "command": ["go"], "intent": "maint" }
        }}),
        json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
            "name": "run_sandboxed", "arguments": { "volume": "repo", "command": ["go"], "egress": "unrestricted" }
        }}),
        json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
            "name": "run_sandboxed", "arguments": { "volume": "repo", "branch_id": "mcp-b1", "intent": "commit", "command": ["go"] }
        }}),
        json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
            "name": "diff_branch", "arguments": { "branch_id": "mcp-b1" }
        }}),
        // After reading sensitive volume, restricted egress MUST be denied (session tainted).
        json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {
            "name": "run_sandboxed", "arguments": { "volume": "repo", "branch_id": "mcp-b2", "intent": "commit", "command": ["go"], "egress": "restricted:web" }
        }}),
        json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {
            "name": "discard_branch", "arguments": { "branch_id": "mcp-b1" }
        }}),
    ];

    let mut input = String::new();
    for r in &requests {
        input.push_str(&r.to_string());
        input.push('\n');
    }
    // Append an oversized request line to verify bounded rejection without crashing.
    input.push_str(&"x".repeat(MAX_MCP_LINE_BYTES + 64));
    input.push('\n');

    let mut out_bytes = Vec::new();
    serve_stdio(&planner_sock, Cursor::new(input), &mut out_bytes).unwrap();
    let out_str = String::from_utf8(out_bytes).unwrap();
    let lines: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // 12 requests with ids + 1 oversized line error = 13 responses (notification emitted none).
    assert_eq!(lines.len(), 13);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "alembic-mcp");

    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "status",
            "image_list",
            "run_sandboxed",
            "diff_branch",
            "discard_branch"
        ]
    );

    assert_eq!(lines[2]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["isError"], false);
    // Forbidden tools & flags return JSON-RPC -32602.
    for idx in [4, 5, 6, 7] {
        assert_eq!(
            lines[idx]["error"]["code"], -32602,
            "line {idx}: {}",
            lines[idx]
        );
    }
    // run_sandboxed + diff_branch succeed and show unified patch.
    assert_eq!(lines[8]["result"]["isError"], false);
    assert_eq!(lines[9]["result"]["isError"], false);
    let patch = lines[9]["result"]["structuredContent"]["patch"]
        .as_str()
        .unwrap();
    assert!(patch.contains("-print('orig')"));
    assert!(patch.contains("+print('patched')"));
    // Tainted planner session blocks restricted egress.
    assert_eq!(lines[10]["result"]["isError"], true);
    assert!(
        lines[10]["result"]["structuredContent"]["message"]
            .as_str()
            .unwrap()
            .contains("tainted")
    );
    // discard_branch cleans up cleanly.
    assert_eq!(lines[11]["result"]["isError"], false);
    // Oversized line rejected cleanly.
    assert_eq!(lines[12]["error"]["code"], -32600);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mcp_rejects_multibyte_utf8_branch_id_unknown_req_fields_and_extra_tool_args() {
    let root = temp_dir("hygiene");
    let sock = root.join("unused.sock");
    let utf8_branch = "é".repeat(40);
    let inputs = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "run_sandboxed",
                "arguments": {
                    "volume": "repo",
                    "branch_id": utf8_branch,
                    "command": ["true"]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "extra_field": true
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "status",
                "arguments": { "unexpected": 1 }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "image_list",
                "arguments": { "unexpected": 1 }
            }
        }),
    ];
    let payload: String = inputs
        .iter()
        .map(|v| format!("{}\n", serde_json::to_string(v).unwrap()))
        .collect();
    let mut out = Vec::new();
    serve_stdio(&sock, Cursor::new(payload.into_bytes()), &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    for (idx, line) in lines.iter().enumerate() {
        assert!(
            line.get("error").is_some(),
            "expected error on line {idx}: {line}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}
