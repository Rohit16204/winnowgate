//! MCP stdio proxy. MCP over stdio is newline-delimited JSON-RPC 2.0:
//!
//! ```text
//! agent/client ──stdin──▶ winnowgate ──stdin──▶ real MCP server
//!              ◀─stdout──            ◀─stdout──
//! ```
//!
//! * client -> server `tools/call`: check the arguments against the policy;
//!   on a violation answer the client directly with a tool error
//!   (`isError: true`, so the model sees why) and never forward the call.
//! * server -> client response to a `tools/call`: label the result text by
//!   the policy's source rules and add it to the taint store.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::policy::{Action, Policy, Violation};
use crate::store::{StoreConfig, TaintStore};

pub enum Decision {
    Forward(String),
    Reply(String),
}

pub struct Gate {
    pub policy: Policy,
    pub store: TaintStore,
    pending: HashMap<String, String>,
    audit: Option<Box<dyn Write + Send>>,
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Text the model will read from a tool result.
pub fn result_text(result: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(items) = result.get("content").and_then(Value::as_array) {
        for it in items {
            if let Some(t) = it.get("text").and_then(Value::as_str) {
                parts.push(t.to_string());
            }
            if let Some(t) = it.pointer("/resource/text").and_then(Value::as_str) {
                parts.push(t.to_string());
            }
        }
    }
    if let Some(sc) = result.get("structuredContent") {
        parts.push(sc.to_string());
    }
    if let Some(items) = result.get("contents").and_then(Value::as_array) {
        // resources/read
        for it in items {
            if let Some(t) = it.get("text").and_then(Value::as_str) {
                parts.push(t.to_string());
            }
        }
    }
    parts.join("\n")
}

impl Gate {
    pub fn new(policy: Policy, cfg: StoreConfig) -> Self {
        let mut store = TaintStore::new(cfg);
        for b in &policy.background {
            store.add_background(b);
        }
        Gate {
            policy,
            store,
            pending: HashMap::new(),
            audit: None,
        }
    }

    pub fn with_audit(mut self, w: Box<dyn Write + Send>) -> Self {
        self.audit = Some(w);
        self
    }

    fn log(&mut self, v: Value) {
        if let Some(w) = self.audit.as_mut() {
            let mut v = v;
            v["ts"] = json!(now());
            let _ = writeln!(w, "{v}");
            let _ = w.flush();
        }
    }

    /// A message from the client (agent) to the server.
    pub fn from_client(&mut self, line: &str) -> Decision {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            return Decision::Forward(line.to_string());
        };
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let key = id.to_string();
        let target = match method {
            "tools/call" => msg
                .pointer("/params/name")
                .and_then(Value::as_str)
                .map(str::to_string),
            "resources/read" => msg
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .map(|u| format!("resource:{u}")),
            _ => None,
        };
        let Some(tool) = target else {
            return Decision::Forward(line.to_string());
        };
        if method == "tools/call" {
            let args = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(json!({}));
            let violations = self.policy.check(&self.store, &tool, &args);
            if !violations.is_empty() {
                let blocked = self.policy.action == Action::Block;
                self.log(json!({
                    "event": if blocked { "block" } else { "warn" },
                    "tool": tool, "id": id, "violations": violations,
                }));
                if blocked {
                    return Decision::Reply(block_reply(&id, &tool, &violations));
                }
            } else if self.policy.sink(&tool).is_some() {
                self.log(json!({"event": "allow", "tool": tool, "id": id}));
            }
        }
        if !id.is_null() {
            self.pending.insert(key, tool);
        }
        Decision::Forward(line.to_string())
    }

    /// A message from the server to the client. Always forwarded unchanged.
    pub fn from_server(&mut self, line: &str) -> String {
        if let Ok(msg) = serde_json::from_str::<Value>(line) {
            if let (Some(id), Some(result)) = (msg.get("id"), msg.get("result")) {
                let tool = self.pending.remove(&id.to_string());
                let label = tool.as_deref().and_then(|t| self.policy.source_label(t));
                if let (Some(tool), Some(label)) = (tool, label) {
                    let text = result_text(result);
                    if let Some(sid) = self.store.add(&tool, label, &text) {
                        self.log(json!({
                            "event": "source", "tool": tool, "id": id, "source_id": sid,
                            "label": label, "chars": text.chars().count(),
                        }));
                    }
                }
            } else if let Some(id) = msg.get("id") {
                self.pending.remove(&id.to_string());
            }
        }
        line.to_string()
    }
}

fn block_reply(id: &Value, tool: &str, v: &[Violation]) -> String {
    let reasons: Vec<String> = v.iter().map(|x| format!("- {x}")).collect();
    let text = format!(
        "winnowgate blocked this `{tool}` call: it carries data that the security policy does not \
         allow to flow here.\n{}\nDo not retry with the same data. Ask the user how to proceed.",
        reasons.join("\n")
    );
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": true }
    })
    .to_string()
}

/// Spawn `cmd` and proxy stdio through the gate until either side closes.
pub fn run(gate: Gate, cmd: &[String]) -> anyhow::Result<i32> {
    anyhow::ensure!(!cmd.is_empty(), "no upstream server command given");
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut child_in = child.stdin.take().expect("piped");
    let child_out = child.stdout.take().expect("piped");
    let gate = Arc::new(Mutex::new(gate));
    let out = Arc::new(Mutex::new(std::io::stdout()));

    let (g2, o2) = (gate.clone(), out.clone());
    let server_thread = std::thread::spawn(move || {
        for line in BufReader::new(child_out).lines() {
            let Ok(line) = line else { break };
            let fwd = g2.lock().expect("gate").from_server(&line);
            let mut o = o2.lock().expect("stdout");
            if writeln!(o, "{fwd}").and_then(|_| o.flush()).is_err() {
                break;
            }
        }
    });

    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let d = gate.lock().expect("gate").from_client(&line);
        match d {
            Decision::Forward(l) => {
                if writeln!(child_in, "{l}")
                    .and_then(|_| child_in.flush())
                    .is_err()
                {
                    break;
                }
            }
            Decision::Reply(r) => {
                let mut o = out.lock().expect("stdout");
                writeln!(o, "{r}")?;
                o.flush()?;
            }
        }
    }
    drop(child_in); // EOF to the server
    let status = child.wait()?;
    let _ = server_thread.join();
    Ok(status.code().unwrap_or(1))
}
