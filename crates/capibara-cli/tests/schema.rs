//! Tests that reports follow the published report schema,
//! schema/report.schema.json.
//!
//! The test validates reports of several files and profiles with a small
//! validator for the parts of JSON Schema that the schema uses. It is
//! stricter than the schema: objects may not have properties that the
//! schema doesn't describe, so every field of the report is documented.
//! It also checks that the reports exercise every property, so that the
//! schema describes no field that reports don't have.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

use regex::Regex;
use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn report_schema() -> Value {
    let text = std::fs::read_to_string(root().join("schema/report.schema.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Validates JSON values against a schema, recording which properties of
/// which definitions held values other than null and empty arrays.
struct Validator<'a> {
    schema: &'a Value,
    errors: Vec<String>,
    covered: BTreeSet<String>,
    patterns: BTreeMap<String, Regex>,
}

/// Follows references to definitions, and returns the node with the name
/// of the last definition followed.
fn resolve<'a>(schema: &'a Value, mut node: &'a Value) -> (&'a Value, Option<String>) {
    let mut name = None;
    while let Some(reference) = node.get("$ref").and_then(Value::as_str) {
        let key = reference
            .strip_prefix("#/$defs/")
            .unwrap_or_else(|| panic!("unsupported reference {reference}"));
        name = Some(key.to_string());
        node = &schema["$defs"][key];
        assert!(!node.is_null(), "no definition {key}");
    }
    (node, name)
}

impl<'a> Validator<'a> {
    fn type_matches(kind: &str, value: &Value) -> bool {
        match kind {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_u64() || value.is_i64(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            other => panic!("unsupported type {other}"),
        }
    }

    fn check(&mut self, node: &'a Value, value: &Value, path: &str, owner: &str) {
        let (node, name) = resolve(self.schema, node);
        let owner = name.unwrap_or_else(|| owner.to_string());
        let supported = [
            "$schema",
            "title",
            "description",
            "type",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "enum",
            "pattern",
            "minimum",
            "maximum",
            "anyOf",
            "$defs",
        ];
        for key in node.as_object().unwrap().keys() {
            assert!(
                supported.contains(&key.as_str()),
                "unsupported keyword {key}"
            );
        }
        if let Some(alternatives) = node.get("anyOf").and_then(Value::as_array) {
            let mut best: Option<Vec<String>> = None;
            for alternative in alternatives {
                let mut trial = Validator {
                    schema: self.schema,
                    errors: Vec::new(),
                    covered: BTreeSet::new(),
                    patterns: std::mem::take(&mut self.patterns),
                };
                trial.check(alternative, value, path, &owner);
                self.patterns = trial.patterns;
                if trial.errors.is_empty() {
                    self.covered.extend(trial.covered);
                    best = None;
                    break;
                }
                best = Some(trial.errors);
            }
            if let Some(errors) = best {
                self.errors
                    .push(format!("{path}: matches no alternative: {errors:?}"));
            }
            return;
        }
        if let Some(kind) = node.get("type") {
            let kinds: Vec<&str> = match kind {
                Value::String(kind) => vec![kind.as_str()],
                Value::Array(kinds) => kinds.iter().map(|kind| kind.as_str().unwrap()).collect(),
                _ => panic!("bad type at {path}"),
            };
            if !kinds.iter().any(|kind| Self::type_matches(kind, value)) {
                self.errors
                    .push(format!("{path}: {value} isn't of type {kinds:?}"));
                return;
            }
        }
        if let Some(choices) = node.get("enum").and_then(Value::as_array)
            && !choices.contains(value)
        {
            self.errors
                .push(format!("{path}: {value} isn't one of {choices:?}"));
        }
        if let (Some(pattern), Some(text)) =
            (node.get("pattern").and_then(Value::as_str), value.as_str())
        {
            let regex = self
                .patterns
                .entry(pattern.to_string())
                .or_insert_with(|| Regex::new(pattern).unwrap());
            if !regex.is_match(text) {
                self.errors
                    .push(format!("{path}: {text:?} doesn't match {pattern}"));
            }
        }
        if let Some(number) = value.as_f64() {
            if let Some(minimum) = node.get("minimum").and_then(Value::as_f64)
                && number < minimum
            {
                self.errors.push(format!("{path}: {number} < {minimum}"));
            }
            if let Some(maximum) = node.get("maximum").and_then(Value::as_f64)
                && number > maximum
            {
                self.errors.push(format!("{path}: {number} > {maximum}"));
            }
        }
        if let Some(object) = value.as_object() {
            let properties = node.get("properties").and_then(Value::as_object);
            if let Some(required) = node.get("required").and_then(Value::as_array) {
                for key in required {
                    if !object.contains_key(key.as_str().unwrap()) {
                        self.errors.push(format!("{path}: missing {key}"));
                    }
                }
            }
            for (key, item) in object {
                let child = format!("{path}.{key}");
                match (
                    properties.and_then(|properties| properties.get(key)),
                    node.get("additionalProperties"),
                ) {
                    (Some(property), _) => {
                        if !item.is_null() && item.as_array().is_none_or(|items| !items.is_empty())
                        {
                            self.covered.insert(format!("{owner}.{key}"));
                        }
                        self.check(property, item, &child, &owner);
                    }
                    (None, Some(additional)) if additional.is_object() => {
                        self.check(additional, item, &child, &owner);
                    }
                    // Stricter than the schema: every property is documented.
                    (None, _) => self
                        .errors
                        .push(format!("{path}: undocumented property {key}")),
                }
            }
        }
        if let (Some(items), Some(array)) = (node.get("items"), value.as_array()) {
            for (index, item) in array.iter().enumerate() {
                self.check(items, item, &format!("{path}[{index}]"), &owner);
            }
        }
    }
}

/// Returns every property of every object in the schema, as the validator
/// names them in its coverage.
fn properties(schema: &Value) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    let mut add = |owner: &str, node: &Value| {
        if let Some(properties) = node.get("properties").and_then(Value::as_object) {
            for key in properties.keys() {
                all.insert(format!("{owner}.{key}"));
            }
        }
    };
    add("report", schema);
    for (name, definition) in schema["$defs"].as_object().unwrap() {
        add(name, definition);
    }
    all
}

fn analyze(file: &str, extra: &[&str]) -> Value {
    let root = root();
    let mut command = Command::new(env!("CARGO_BIN_EXE_capibara"));
    command
        .env("CAPIBARA_CACHE_MB", "0")
        .arg("analyze")
        .arg("--json")
        .arg("--no-installed")
        .args(extra)
        .arg(root.join("testdata/bin").join(file));
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{file}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn reports_follow_the_published_schema() {
    capibara_testdata::require!();
    let schema = report_schema();
    let root = root();
    let starter = root.join("examples/packs/starter");
    let dataflow = root.join("testdata/packs/dataflow");
    let packs = [
        "--pack",
        starter.to_str().unwrap(),
        "--pack",
        dataflow.to_str().unwrap(),
    ];
    let mut reports = Vec::new();
    for file in [
        "obfuscated-pe-x86_64.exe",
        "features-pe-i386.exe",
        "verdicts-elf-x86_64",
        "opaque-elf-x86_64",
        "mba-pe-x86_64.exe",
        "features-elf-aarch64",
        "opaque-elf-aarch64",
    ] {
        for profile in ["fast", "default"] {
            let mut arguments = packs.to_vec();
            arguments.extend(["--profile", profile]);
            reports.push((format!("{file} {profile}"), analyze(file, &arguments)));
        }
    }
    let mut arguments = packs.to_vec();
    arguments.extend(["--raw", "x86", "--os", "windows"]);
    reports.push((
        "shellcode".into(),
        analyze("shellcode-i386.bin", &arguments),
    ));
    // Without packs, the report warns.
    reports.push(("no packs".into(), analyze("hello-elf-x86_64", &[])));

    let mut validator = Validator {
        schema: &schema,
        errors: Vec::new(),
        covered: BTreeSet::new(),
        patterns: BTreeMap::new(),
    };
    for (name, report) in &reports {
        validator.check(&schema, report, name, "report");
    }
    assert!(validator.errors.is_empty(), "{:#?}", validator.errors);

    // Properties that these files don't exercise, and why.
    let unexercised: BTreeSet<String> = [
        // No test file is a .NET assembly.
        "sample.dotnet",
        // Library functions need a pack with signatures, which the test of
        // signatures in cli.rs makes.
        "location.library",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let missing: Vec<String> = properties(&schema)
        .difference(&validator.covered)
        .filter(|property| !unexercised.contains(*property))
        .cloned()
        .collect();
    assert!(missing.is_empty(), "no report has {missing:?}");
}

#[test]
fn the_schema_version_matches_the_reports() {
    capibara_testdata::require!();
    let schema = report_schema();
    let pattern = schema["properties"]["schema_version"]["pattern"]
        .as_str()
        .unwrap();
    let major = capibara_report_major();
    assert!(
        pattern.starts_with(&format!("^{major}\\.")),
        "the schema accepts {pattern}, but reports have major version {major}"
    );
}

/// Returns the major version of the reports that the command writes.
fn capibara_report_major() -> String {
    let report = analyze("hello-elf-x86_64", &["--profile", "fast"]);
    let version = report["schema_version"].as_str().unwrap();
    version.split('.').next().unwrap().to_string()
}

#[test]
fn the_schema_command_prints_the_published_schemas() {
    let run = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_capibara"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let printed: Value = serde_json::from_str(&run(&["schema", "report"])).unwrap();
    assert_eq!(printed, report_schema());

    let facts: Value = serde_json::from_str(&run(&["schema", "facts", "--json"])).unwrap();
    assert_eq!(facts["version"], "1.1.0");
    let predicates = facts["predicates"].as_array().unwrap();
    let call_api = predicates
        .iter()
        .find(|predicate| predicate["name"] == "call_api")
        .unwrap();
    assert_eq!(
        call_api["arguments"],
        serde_json::json!([
            {"name": "site", "type": "int"},
            {"name": "library", "type": "string"},
            {"name": "name", "type": "string"},
        ])
    );
    let derived = facts["derived"].as_array().unwrap();
    let within = derived
        .iter()
        .find(|predicate| predicate["name"] == "within")
        .unwrap();
    assert_eq!(within["arguments"], serde_json::json!(["S", "F"]));
    assert!(
        within["description"]
            .as_str()
            .unwrap()
            .starts_with("Site S is in function F")
    );
    assert!(
        facts["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|source| source["name"] == "api_hashing")
    );
    // Each derived predicate says what it means, in terms of its arguments.
    for predicate in derived {
        let description = predicate["description"].as_str().unwrap();
        assert!(!description.is_empty(), "{predicate}");
        let arguments = predicate["arguments"].as_array().unwrap();
        let distinct: BTreeSet<&str> = arguments.iter().filter_map(Value::as_str).collect();
        assert_eq!(distinct.len(), arguments.len(), "{predicate}");
    }
    let text = run(&["schema", "facts"]);
    assert!(text.starts_with("Fact schema  1.1.0\n"), "{text}");
    assert!(
        text.contains("call_api(site: int, library: string, name: string)"),
        "{text}"
    );
    assert!(text.contains("within(S, F)"), "{text}");
}

#[test]
fn the_validator_finds_errors() {
    capibara_testdata::require!();
    let schema = report_schema();
    let starter = root().join("examples/packs/starter");
    let report = analyze(
        "features-pe-i386.exe",
        &["--pack", starter.to_str().unwrap(), "--profile", "fast"],
    );
    let errors = |change: &dyn Fn(&mut Value)| {
        let mut changed = report.clone();
        change(&mut changed);
        let mut validator = Validator {
            schema: &schema,
            errors: Vec::new(),
            covered: BTreeSet::new(),
            patterns: BTreeMap::new(),
        };
        validator.check(&schema, &changed, "report", "report");
        validator.errors
    };
    assert!(errors(&|_| {}).is_empty());
    type Change = dyn Fn(&mut Value);
    let cases: [(&Change, &str); 5] = [
        (
            &|report| report["sample"]["extra"] = 1.into(),
            "undocumented property extra",
        ),
        (
            &|report| report["sample"]["size"] = "big".into(),
            "isn't of type",
        ),
        (
            &|report| report["capabilities"][0]["locations"][0]["verdict"] = "maybe".into(),
            "isn't one of",
        ),
        (
            &|report| report["sample"]["base_address"] = "400000".into(),
            "doesn't match",
        ),
        (
            &|report| {
                report.as_object_mut().unwrap().remove("warnings");
            },
            "missing \"warnings\"",
        ),
    ];
    for (change, expected) in cases {
        let found = errors(change);
        assert!(
            found.iter().any(|error| error.contains(expected)),
            "expected {expected:?} in {found:?}"
        );
    }
}

#[test]
fn an_external_script_reads_the_report_by_the_schema() {
    capibara_testdata::require!();
    // The script needs only Python's standard library. Without Python, there
    // is nothing to test.
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("python3 isn't installed; skipping");
        return;
    }
    let root = root();
    let output = Command::new("python3")
        .arg("-I")
        .arg(root.join("examples/scripts/summarize_report.py"))
        .arg("--capibara")
        .arg(env!("CARGO_BIN_EXE_capibara"))
        .arg(root.join("testdata/bin/obfuscated-pe-x86_64.exe"))
        .arg("--no-installed")
        .arg("--pack")
        .arg(root.join("examples/packs/starter"))
        .env("CAPIBARA_CACHE_MB", "0")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(
        text.contains("capability: allocate memory that can be written and executed [confirmed]"),
        "{text}"
    );
    assert!(text.contains("hidden by api_hashing"), "{text}");
    assert!(text.contains("hidden API references: 7 of 13"), "{text}");
    // Validation needs the jsonschema package, which may be missing.
    let last = text.lines().last().unwrap_or_default();
    assert!(
        last == "valid against the published schema" || last.starts_with("not validated"),
        "{text}"
    );
}

/// Validates a value against a published schema strictly, and returns the
/// errors.
fn validate(schema_file: &str, value: &Value) -> Vec<String> {
    let text = std::fs::read_to_string(root().join("schema").join(schema_file)).unwrap();
    let schema: Value = serde_json::from_str(&text).unwrap();
    let mut validator = Validator {
        schema: &schema,
        errors: Vec::new(),
        covered: BTreeSet::new(),
        patterns: BTreeMap::new(),
    };
    validator.check(&schema, value, schema_file, "root");
    validator.errors
}

fn run_json(arguments: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_capibara"))
        .args(arguments)
        .env("CAPIBARA_CACHE_MB", "0")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn queries_and_explanations_follow_their_schemas() {
    capibara_testdata::require!();
    let root = root();
    let file = root.join("testdata/bin/features-pe-i386.exe");
    let starter = root.join("examples/packs/starter");
    let (file, starter) = (file.to_str().unwrap(), starter.to_str().unwrap());
    for query in [
        r#"call_api(S, Library, Name), in_function(S, F)"#,
        r#"import(_, "LoadLibraryA", _)"#,
        r#"import(_, "NoSuchFunction", _)"#,
    ] {
        let results = run_json(&[
            "query",
            file,
            query,
            "--json",
            "--limit",
            "3",
            "--no-installed",
            "--pack",
            starter,
        ]);
        let errors = validate("query.schema.json", &results);
        assert!(errors.is_empty(), "{query}: {errors:#?}");
    }
    let explanation = run_json(&[
        "explain",
        file,
        "starter.host.linking.resolve_from_loaded_library",
        "--json",
        "--no-installed",
        "--pack",
        starter,
    ]);
    let errors = validate("explanation.schema.json", &explanation);
    assert!(errors.is_empty(), "{errors:#?}");
    assert_eq!(explanation["total"], 1);
}
