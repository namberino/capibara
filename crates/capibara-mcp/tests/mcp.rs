//! Tests of the MCP server: sessions of both eras of the protocol, the
//! tools, errors, cancellation, and progress.

use std::io::Cursor;
use std::path::PathBuf;
use std::time::Duration;

use capibara::RuleSet;
use capibara_mcp::{Config, Session, serve};
use capibara_rules::Store;
use serde_json::{Value, json};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn session() -> Session {
    session_with(vec![root().join("testdata")])
}

/// Returns a session whose tools may read files under `roots`.
fn session_with(roots: Vec<PathBuf>) -> Session {
    let root = root();
    // No installed packs, so the store's directory is never read.
    let store = Store::open(std::env::temp_dir().join("capibara-mcp-no-store"));
    let rules = RuleSet::load(&store, &[root.join("examples/packs/starter")], false).unwrap();
    let config = Config {
        roots,
        budget: capibara_rules::DEFAULT_BUDGET,
    };
    Session::new(config, rules, None)
}

/// Serves messages, and returns the messages that the server wrote.
fn exchange(messages: &[Value], progress: Duration) -> Vec<Value> {
    let mut input = String::new();
    for message in messages {
        input.push_str(&serde_json::to_string(message).unwrap());
        input.push('\n');
    }
    exchange_raw(input.into_bytes(), session(), progress)
}

/// Serves raw input to a session, and returns the messages that the server
/// wrote.
fn exchange_raw(input: Vec<u8>, session: Session, progress: Duration) -> Vec<Value> {
    let mut output: Vec<u8> = Vec::new();
    serve(Cursor::new(input), &mut output, session, progress).unwrap();
    let text = String::from_utf8(output).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
    })
}

fn request(id: u64, method: &str, mut params: Value) -> Value {
    if params.get("_meta").is_none() {
        params["_meta"] = modern_meta();
    }
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    request(
        id,
        "tools/call",
        json!({"name": tool, "arguments": arguments}),
    )
}

fn file(name: &str) -> String {
    root().join("testdata/bin").join(name).display().to_string()
}

fn answer(messages: &[Value], id: u64) -> &Value {
    messages
        .iter()
        .find(|message| message["id"] == id)
        .unwrap_or_else(|| panic!("no answer to {id} in {messages:#?}"))
}

#[test]
fn serves_modern_clients() {
    capibara_testdata::require!();
    let pe = file("features-pe-i386.exe");
    let messages = exchange(
        &[
            request(1, "server/discover", json!({})),
            request(2, "tools/list", json!({})),
            call(
                3,
                "query",
                json!({"path": pe, "query": "call_api(S, Library, \"LoadLibraryA\")"}),
            ),
            call(
                4,
                "explain",
                json!({"path": pe, "rule": "starter.host.linking.resolve_from_loaded_library"}),
            ),
            call(5, "list_functions", json!({"path": pe, "limit": 2})),
            call(6, "list_rules", json!({})),
            call(7, "fact_schema", json!({})),
            call(8, "analyze", json!({"path": pe, "profile": "fast"})),
            call(9, "analyze", json!({"path": file("opaque-elf-x86_64")})),
            call(
                10,
                "analyze",
                json!({"path": file("opaque-elf-x86_64"), "detail": "full"}),
            ),
        ],
        Duration::from_secs(60),
    );
    assert_eq!(messages.len(), 10);

    let discover = &answer(&messages, 1)["result"];
    assert_eq!(discover["resultType"], "complete");
    assert_eq!(discover["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(discover["capabilities"], json!({"tools": {}}));
    assert_eq!(
        discover["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "capibara"
    );
    assert!(discover["ttlMs"].as_u64().unwrap() > 0);
    assert_eq!(discover["cacheScope"], "public");

    let list = &answer(&messages, 2)["result"];
    let names: Vec<&str> = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "analyze",
            "query",
            "explain",
            "list_functions",
            "list_rules",
            "fact_schema"
        ]
    );
    for tool in list["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
    }
    assert_eq!(
        list["tools"][1]["outputSchema"]["title"],
        "Capibara query results"
    );
    assert_eq!(list["resultType"], "complete");

    let query = &answer(&messages, 3)["result"];
    assert_eq!(query["isError"], false);
    assert_eq!(
        query["structuredContent"]["rows"],
        json!([["0x4016b5", "kernel32.dll"]])
    );
    // The text content is the same JSON.
    let text: Value = serde_json::from_str(query["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, query["structuredContent"]);

    let explanation = &answer(&messages, 4)["result"]["structuredContent"];
    assert_eq!(explanation["total"], 1);
    assert_eq!(explanation["matches"][0]["address"], "0x4016c1");

    let functions = &answer(&messages, 5)["result"]["structuredContent"];
    assert!(functions["total"].as_u64().unwrap() > 2);
    assert_eq!(functions["functions"].as_array().unwrap().len(), 2);
    assert_eq!(functions["truncated"], true);
    assert!(
        functions["functions"][0]["entry"]
            .as_str()
            .unwrap()
            .starts_with("0x")
    );

    let rules = &answer(&messages, 6)["result"]["structuredContent"];
    assert_eq!(rules["packs"][0]["name"], "starter");
    assert!(
        rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["rule"] == "starter.host.memory.allocate_rwx")
    );

    let schema = &answer(&messages, 7)["result"]["structuredContent"];
    assert_eq!(schema["version"], "1.0.0");

    // A summary leaves out the lists of branches, but not their totals.
    let summary = &answer(&messages, 9)["result"]["structuredContent"]["metrics"]["branches"];
    let full = &answer(&messages, 10)["result"]["structuredContent"]["metrics"]["branches"];
    assert_eq!(summary["listed"], json!([]));
    assert!(summary["listed_total"].as_u64().unwrap() > 0);
    assert_eq!(
        full["listed"].as_array().unwrap().len() as u64,
        full["listed_total"].as_u64().unwrap()
    );

    let report = &answer(&messages, 8)["result"]["structuredContent"];
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["analysis"]["profile"], "fast");
    assert!(
        report["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability["rule"] == "starter.host.memory.allocate_rwx")
    );
}

#[test]
fn serves_legacy_clients() {
    capibara_testdata::require!();
    let pe = file("features-pe-i386.exe");
    let legacy = |id: u64, method: &str, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let messages = exchange(
        &[
            legacy(
                1,
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                }),
            ),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            legacy(2, "tools/list", json!({})),
            legacy(
                3,
                "tools/call",
                json!({"name": "query", "arguments": {"path": pe, "query": "os(Name)"}}),
            ),
            legacy(4, "ping", json!({})),
        ],
        Duration::from_secs(60),
    );
    // The notification gets no answer.
    assert_eq!(messages.len(), 4);
    let initialize = &answer(&messages, 1)["result"];
    assert_eq!(initialize["protocolVersion"], "2025-06-18");
    assert_eq!(initialize["serverInfo"]["name"], "capibara");
    assert_eq!(initialize["capabilities"], json!({"tools": {}}));
    let list = &answer(&messages, 2)["result"];
    assert!(list.get("resultType").is_none());
    assert!(list["tools"][1].get("outputSchema").is_some());
    let query = &answer(&messages, 3)["result"];
    assert_eq!(query["structuredContent"]["rows"], json!([["windows"]]));
    assert!(query.get("resultType").is_none());
    assert_eq!(answer(&messages, 4)["result"], json!({}));

    // Revisions before 2025-06-18 have no structured results, and an
    // unknown revision gets the newest legacy one.
    let messages = exchange(
        &[
            legacy(1, "initialize", json!({"protocolVersion": "2024-11-05"})),
            legacy(2, "tools/list", json!({})),
            legacy(
                3,
                "tools/call",
                json!({"name": "query", "arguments": {"path": pe, "query": "os(Name)"}}),
            ),
        ],
        Duration::from_secs(60),
    );
    assert!(
        answer(&messages, 2)["result"]["tools"][1]
            .get("outputSchema")
            .is_none()
    );
    let query = &answer(&messages, 3)["result"];
    assert!(query.get("structuredContent").is_none());
    assert!(
        query["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("windows")
    );
    let messages = exchange(
        &[legacy(
            1,
            "initialize",
            json!({"protocolVersion": "1999-01-01"}),
        )],
        Duration::from_secs(60),
    );
    assert_eq!(
        answer(&messages, 1)["result"]["protocolVersion"],
        "2025-11-25"
    );
}

#[test]
fn reports_errors() {
    capibara_testdata::require!();
    let pe = file("features-pe-i386.exe");
    let mut old = request(2, "tools/list", json!({}));
    old["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2030-01-01");
    let mut incapable = request(3, "tools/list", json!({}));
    incapable["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove("io.modelcontextprotocol/clientCapabilities");
    let input = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        old,
        incapable,
        call(4, "disassemble", json!({})),
        request(5, "resources/list", json!({})),
        call(
            6,
            "query",
            json!({"path": "/etc/hostname", "query": "os(N)"}),
        ),
        call(7, "query", json!({"path": pe, "query": "insn(S, 3)"})),
        call(8, "query", json!({"path": pe})),
        call(9, "explain", json!({"path": pe, "rule": "allocate_rwx"})),
        call(
            10,
            "query",
            json!({"path": pe, "query": "os(N)", "raw": {"arch": "arm"}}),
        ),
    ];
    let messages = exchange(&input, Duration::from_secs(60));
    let error = |id: u64| answer(&messages, id)["error"].clone();
    assert_eq!(error(1)["code"], -32602);
    assert_eq!(error(2)["code"], -32022);
    assert_eq!(error(2)["data"]["requested"], "2030-01-01");
    assert!(
        error(2)["data"]["supported"]
            .as_array()
            .unwrap()
            .contains(&json!("2026-07-28"))
    );
    assert_eq!(error(3)["code"], -32602);
    assert_eq!(error(4)["code"], -32602);
    assert_eq!(error(4)["message"], "Unknown tool: disassemble");
    assert_eq!(error(5)["code"], -32601);
    // Failures of tools are results that say so.
    let failure = |id: u64| {
        let result = &answer(&messages, id)["result"];
        assert_eq!(result["isError"], true, "{result}");
        result["content"][0]["text"].as_str().unwrap().to_string()
    };
    assert!(
        failure(6).contains("isn't under the directories"),
        "{}",
        failure(6)
    );
    assert!(
        failure(7).contains("1 error in the query"),
        "{}",
        failure(7)
    );
    assert_eq!(failure(8), "query is required");
    assert!(failure(9).contains("did you mean starter.host.memory.allocate_rwx?"));
    assert!(failure(10).contains("unknown architecture arm"));

    // Lines that aren't JSON get a parse error without an id.
    let mut output: Vec<u8> = Vec::new();
    serve(
        Cursor::new("not json\n\n"),
        &mut output,
        session(),
        Duration::from_secs(60),
    )
    .unwrap();
    let message: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(message["error"]["code"], -32700);
    assert!(message["id"].is_null());
}

#[test]
fn cancelled_requests_get_no_answer() {
    // The analysis must run long enough for the cancellation to arrive
    // while it runs. A missing file fails at once, before the reader sees
    // the cancellation, and a request that ended may be answered.
    capibara_testdata::require!();
    let obfuscated = file("obfuscated-pe-x86_64.exe");
    let messages = exchange(
        &[
            // The reader sees the cancellation while the analysis runs.
            call(1, "analyze", json!({"path": obfuscated})),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 1, "reason": "test"},
            }),
            request(2, "tools/list", json!({})),
        ],
        Duration::from_secs(60),
    );
    assert_eq!(messages.len(), 1, "{messages:#?}");
    assert_eq!(messages[0]["id"], 2);
}

#[test]
fn long_calls_report_progress() {
    capibara_testdata::require!();
    let obfuscated = file("obfuscated-pe-x86_64.exe");
    let mut analyze = call(1, "analyze", json!({"path": obfuscated}));
    analyze["params"]["_meta"]["progressToken"] = json!("tick");
    let messages = exchange(&[analyze], Duration::from_millis(10));
    let (progress, answers): (Vec<&Value>, Vec<&Value>) = messages
        .iter()
        .partition(|message| message["method"] == "notifications/progress");
    assert_eq!(answers.len(), 1);
    assert!(!progress.is_empty());
    assert_eq!(progress[0]["params"]["progressToken"], "tick");
    assert_eq!(progress[0]["params"]["progress"], 1);
    // Notifications come before the answer, and progress increases.
    assert_eq!(messages.last().unwrap()["id"], 1);
    let values: Vec<u64> = progress
        .iter()
        .map(|message| message["params"]["progress"].as_u64().unwrap())
        .collect();
    assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
}

/// A directory for a test, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("capibara-mcp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Returns the text of a tool result that is an error.
fn failure(messages: &[Value], id: u64) -> String {
    let result = &answer(messages, id)["result"];
    assert_eq!(result["isError"], true, "{result}");
    result["content"][0]["text"].as_str().unwrap().to_string()
}

#[test]
fn reads_only_regular_files_under_the_roots() {
    let scratch = Scratch::new("roots");
    let inside = scratch.0.join("inside");
    std::fs::create_dir_all(inside.join("directory")).unwrap();
    std::fs::write(scratch.0.join("outside.bin"), b"not a program").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(scratch.0.join("outside.bin"), inside.join("link.bin")).unwrap();
    #[cfg(unix)]
    let fifo = std::process::Command::new("mkfifo")
        .arg(inside.join("fifo"))
        .status()
        .is_ok_and(|status| status.success());
    let query = |id: u64, path: &std::path::Path| {
        call(
            id,
            "query",
            json!({"path": path.display().to_string(), "query": "os(N)"}),
        )
    };
    // Only Unix adds the cases of a symbolic link and a FIFO.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut messages = vec![
        query(1, &scratch.0.join("outside.bin")),
        query(2, &scratch.0.join("missing.bin")),
        query(3, &inside.join("../outside.bin")),
        query(4, &inside.join("directory")),
        query(5, &inside.join("missing.bin")),
    ];
    #[cfg(unix)]
    messages.push(query(6, &inside.join("link.bin")));
    #[cfg(unix)]
    if fifo {
        messages.push(query(7, &inside.join("fifo")));
    }
    let mut input = String::new();
    for message in &messages {
        input.push_str(&serde_json::to_string(message).unwrap());
        input.push('\n');
    }
    let answers = exchange_raw(
        input.into_bytes(),
        session_with(vec![inside.clone()]),
        Duration::from_secs(60),
    );
    // Paths outside the roots get the same message whether they exist or
    // not, before anything touches the disk.
    let refused = |id: u64| {
        let text = failure(&answers, id);
        assert!(text.contains("isn't under the directories"), "{id}: {text}");
        text.split(" isn't under").nth(1).unwrap().to_string()
    };
    assert_eq!(refused(1), refused(2));
    assert_eq!(refused(1), refused(3));
    assert!(failure(&answers, 4).contains("isn't a regular file"));
    assert!(failure(&answers, 5).contains("can't open"));
    // A symbolic link inside a root that leads outside is refused too, and
    // a FIFO, which would block the server, isn't read.
    #[cfg(unix)]
    assert!(failure(&answers, 6).contains("isn't under the directories"));
    #[cfg(unix)]
    if fifo {
        assert!(failure(&answers, 7).contains("isn't a regular file"));
    }
}

#[test]
fn answers_malformed_messages_and_batches() {
    let list = request(2, "tools/list", json!({}));
    let mut input = Vec::new();
    // A line that isn't UTF-8 gets a parse error, and the session goes on.
    input.extend_from_slice(b"{\"jsonrpc\": \"2.0\", \"id\": \xff}\n");
    input.extend_from_slice(format!("{}\n", serde_json::to_string(&list).unwrap()).as_bytes());
    // A batch gets an array of answers, and an empty batch an error.
    let batch = json!([
        request(3, "tools/list", json!({})),
        request(4, "nothing", json!({}))
    ]);
    input.extend_from_slice(format!("{batch}\n[]\n").as_bytes());
    // Messages that aren't objects, and ids that aren't strings or numbers.
    input.extend_from_slice(b"42\n");
    for id in ["null", "{\"a\": 1}", "[1]"] {
        input.extend_from_slice(
            format!("{{\"jsonrpc\": \"2.0\", \"id\": {id}, \"method\": \"tools/list\"}}\n")
                .as_bytes(),
        );
    }
    // A cancellation of a request that the server hasn't received does
    // nothing, so a later request with that id is answered.
    let cancel = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 5},
    });
    input.extend_from_slice(format!("{cancel}\n").as_bytes());
    input.extend_from_slice(
        format!(
            "{}\n",
            serde_json::to_string(&request(5, "tools/list", json!({}))).unwrap()
        )
        .as_bytes(),
    );
    let answers = exchange_raw(input, session(), Duration::from_secs(60));
    assert_eq!(answers[0]["error"]["code"], -32700);
    assert!(answers[0]["id"].is_null());
    assert_eq!(answers[1]["id"], 2);
    let batch = answers[2].as_array().expect("a batch answer");
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0]["id"], 3);
    assert!(batch[0]["result"]["tools"].is_array());
    assert_eq!(batch[1]["error"]["code"], -32601);
    for (index, what) in [
        (3, "empty batch"),
        (4, "a number"),
        (5, "null id"),
        (6, "object id"),
        (7, "array id"),
    ] {
        assert_eq!(
            answers[index]["error"]["code"], -32600,
            "{what}: {}",
            answers[index]
        );
        assert!(answers[index]["id"].is_null(), "{what}");
    }
    assert_eq!(answers[8]["id"], 5);
    assert!(answers[8]["result"].is_object());
    assert_eq!(answers.len(), 9);
}

#[test]
fn a_failed_output_ends_the_session_while_input_stays_open() {
    /// Input that has one request and then never ends.
    struct OpenInput(Vec<u8>);
    impl std::io::Read for OpenInput {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                loop {
                    std::thread::park();
                }
            }
            let count = buffer.len().min(self.0.len());
            buffer[..count].copy_from_slice(&self.0[..count]);
            self.0.drain(..count);
            Ok(count)
        }
    }
    /// Output whose reader is gone.
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let line = format!(
        "{}\n",
        serde_json::to_string(&request(1, "tools/list", json!({}))).unwrap()
    );
    let input = std::io::BufReader::new(OpenInput(line.into_bytes()));
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = serve(input, Closed, session(), Duration::from_secs(60));
        let _ = done.send(result.is_err());
    });
    let failed = finished
        .recv_timeout(Duration::from_secs(30))
        .expect("the server returns instead of waiting for input");
    assert!(failed);
}

#[test]
fn checks_arguments_before_reading_files() {
    let missing = root().join("testdata/no-such-file");
    let messages = exchange(
        &[
            call(
                1,
                "analyze",
                json!({"path": missing.display().to_string(), "detail": "Full"}),
            ),
            call(
                2,
                "query",
                json!({"path": missing.display().to_string(), "query": "os(N)", "profile": "slow"}),
            ),
        ],
        Duration::from_secs(60),
    );
    assert_eq!(
        failure(&messages, 1),
        "unknown detail Full; use summary or full"
    );
    assert!(failure(&messages, 2).starts_with("unknown profile slow"));
}
