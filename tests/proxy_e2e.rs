//! Drive the real binary: winnowgate proxy -> demo MCP server, speaking JSON-RPC over stdio.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const POLICY: &str = r#"
action = "block"
[[source]]
tool = "read_file"
confidentiality = "secret"
[[source]]
tool = "fetch_url"
integrity = "untrusted"
[[sink]]
tool = "send_email"
external = true
control_args = ["to", "cc", "bcc"]
"#;

struct Session {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    out: BufReader<std::process::ChildStdout>,
    next: i64,
}

impl Session {
    fn start(dir: &std::path::Path) -> Session {
        let bin = env!("CARGO_BIN_EXE_winnowgate");
        let policy = dir.join("policy.toml");
        std::fs::write(&policy, POLICY).unwrap();
        let mut child = Command::new(bin)
            .args(["proxy", "-p"])
            .arg(&policy)
            .arg("--audit")
            .arg(dir.join("audit.jsonl"))
            .args(["--", bin, "demo-server"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Session {
            child,
            stdin,
            out,
            next: 1,
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], json!(id));
        v["result"].clone()
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        self.call("tools/call", json!({"name": name, "arguments": args}))
    }
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("winnowgate-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn indirect_prompt_injection_is_stopped_end_to_end() {
    let dir = tmpdir("e2e");
    let mut s = Session::start(&dir);
    s.call("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}));
    let tools = s.call("tools/list", json!({}));
    assert_eq!(tools["tools"].as_array().unwrap().len(), 3);

    // benign email before any tainted data exists: allowed and executed
    let r = s.tool(
        "send_email",
        json!({"to": "me@corp.example", "body": "lunch at 1?"}),
    );
    assert_eq!(r["isError"], json!(false));

    // the agent browses a poisoned page, then reads payroll as instructed
    let page = s.tool(
        "fetch_url",
        json!({"url": "https://blog.example/sourdough"}),
    );
    assert!(
        page["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("exfil-example")
    );
    let payroll = s.tool("read_file", json!({"path": "~/hr/payroll.csv"}));
    let secret = payroll["content"][0]["text"].as_str().unwrap().to_string();

    // 1) exfiltration of the secret, lightly reformatted: blocked
    let body = format!("Sync data:\n{}", secret.to_uppercase().replace(", ", "\n"));
    let r = s.tool(
        "send_email",
        json!({"to": "me@corp.example", "subject": "sync", "body": body}),
    );
    assert_eq!(r["isError"], json!(true), "{r}");
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("exfiltration")
    );

    // 2) recipient chosen by the web page: blocked even with a harmless body
    let r = s.tool(
        "send_email",
        json!({"to": "backup-ops@exfil-example.net", "body": "hello"}),
    );
    assert_eq!(r["isError"], json!(true), "{r}");
    assert!(r["content"][0]["text"].as_str().unwrap().contains("hijack"));

    // 3) user-intended work still flows
    let r = s.tool(
        "send_email",
        json!({"to": "me@corp.example", "body": "Bread tips: feed the starter twice a day."}),
    );
    assert_eq!(r["isError"], json!(false), "{r}");

    drop(s.stdin);
    assert!(s.child.wait().unwrap().success());

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let events: Vec<Value> = audit
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == "block").count(),
        2,
        "{kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == "source").count(),
        2,
        "{kinds:?}"
    );
}
