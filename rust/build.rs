use serde_json::Value;
use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

fn valid_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn build_source_sha() -> String {
    for name in ["KEYMAN_BUILD_SHA", "CI_COMMIT_SHA"] {
        if let Ok(value) = env::var(name) {
            if valid_sha(&value) {
                return value;
            }
        }
    }
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| valid_sha(value))
        .unwrap_or_else(|| "unknown".to_owned())
}

fn read_json(path: &Path) -> (String, Value) {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("cannot read schema {}: {err}", path.display()));
    let value = serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("invalid JSON in {}: {err}", path.display()));
    (text, value)
}

fn required_string<'a>(value: &'a Value, field: &str, context: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("{context}: missing or invalid {field}"))
}

fn require_members(value: &Value, names: &[&str], context: &str) {
    let required = value.as_array().unwrap_or_else(|| panic!("{context}: required must be an array"));
    for name in names {
        assert!(required.iter().any(|v| v.as_str() == Some(name)), "{context}: missing required {name}");
    }
}

fn schema_files(root: &Path, directory: &Path, paths: &mut HashSet<PathBuf>) {
    for entry in fs::read_dir(directory).expect("read schema directory") {
        let entry = entry.expect("read schema directory entry");
        let path = entry.path();
        let kind = entry.file_type().expect("read schema file type");
        if kind.is_dir() {
            schema_files(root, &path, paths);
        } else if path.extension().is_some_and(|ext| ext == "json") {
            assert!(kind.is_file(), "schema must be a regular file: {}", path.display());
            let relative = path.strip_prefix(root).expect("relative schema path");
            if relative != Path::new("index.json") {
                paths.insert(relative.to_owned());
            }
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=KEYMAN_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=CI_COMMIT_SHA");
    let sha = build_source_sha();
    println!("cargo:rustc-env=KEYMAN_BUILD_SHA={sha}");
    println!("cargo:rustc-env=KEYMAN_LIVENESS_MARKER=keyman.liveness.v1{sha}");
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../schema");
    println!("cargo:rerun-if-changed=../schema");
    let (index_text, index) = read_json(&root.join("index.json"));
    let entries = index.get("schemas").and_then(Value::as_array).expect("schema index: schemas must be an array");
    let mut indexed_paths = HashSet::new();
    let mut ids = HashSet::new();
    let mut commands = HashSet::new();
    let mut found_command_parent = false;
    let mut found_receipt_parent = false;
    let mut output = String::new();
    writeln!(output, "pub const SCHEMA_INDEX_JSON: &str = {:?};", index_text).unwrap();
    output.push_str("pub struct EmbeddedSchema { pub id: &'static str, pub kind: &'static str, pub command: Option<&'static str>, pub json: &'static str, pub secret_fields: &'static [&'static str] }\n");
    output.push_str("pub static EMBEDDED_SCHEMAS: &[EmbeddedSchema] = &[\n");
    for entry in entries {
        let id = required_string(entry, "id", "schema index entry");
        let kind = required_string(entry, "kind", id);
        let path = required_string(entry, "path", id);
        assert!(ids.insert(id), "duplicate schema id: {id}");
        assert!(Path::new(path).components().all(|part| matches!(part, Component::Normal(_))), "{id}: unsafe schema path {path}");
        assert!(indexed_paths.insert(PathBuf::from(path)), "duplicate schema path: {path}");
        let (text, doc) = read_json(&root.join(path));
        assert!(doc.is_object(), "{id}: schema document must be an object");
        if id == "keyman.command.v1" {
            assert_eq!(doc.get("schema").and_then(Value::as_str), Some(id), "{id}: schema identity mismatch");
            let required = serde_json::json!(["schema", "intent_id", "transition", "version", "timestamp"]);
            assert_eq!(doc["kernel"]["required"], required, "{id}: invalid required kernel");
            assert_eq!(doc["rooms"]["kernel"]["required"], required, "{id}: invalid required kernel room");
            found_command_parent = true;
        }
        if id == "keyman.receipt.v1" {
            assert_eq!(doc.get("schema").and_then(Value::as_str), Some(id), "{id}: schema identity mismatch");
            require_members(&doc["required"], &["secret_free"], id);
            found_receipt_parent = true;
        }
        let mut secrets = Vec::new();
        let command = if kind == "command" {
            let name = required_string(&doc, "command", id);
            assert_eq!(entry.get("command").and_then(Value::as_str), Some(name), "{id}: command differs from index");
            assert!(commands.insert(name.to_owned()), "duplicate command: {name}");
            assert_eq!(doc["returns"]["receipt_schema"].as_str(), Some("keyman.receipt.v1"), "{id}: invalid receipt schema");
            for room_name in ["target", "flags"] {
                let Some(room) = doc.get(room_name) else { continue; };
                let fields = room.get("fields").and_then(Value::as_object)
                    .unwrap_or_else(|| panic!("{id}: {room_name}.fields must be an object"));
                let required = room["required"].as_array()
                    .unwrap_or_else(|| panic!("{id}: {room_name}.required must be an array"));
                for name in required {
                    assert!(name.as_str().is_some_and(|name| fields.contains_key(name)),
                            "{id}: {room_name}.required names an undeclared field");
                }
                for (field, declaration) in fields {
                    assert!(declaration.is_object(), "{id}: {room_name}.{field} must be an object");
                    if declaration.get("secret") == Some(&Value::Bool(true)) {
                        assert_eq!(room_name, "flags", "{id}: secret {field} belongs in flags");
                        secrets.push(field.as_str());
                    }
                }
            }
            secrets.sort_unstable();
            Some(name)
        } else {
            None
        };
        let command_literal = command.map(|name| format!("Some({name:?})")).unwrap_or_else(|| "None".to_owned());
        let secret_literals = secrets.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(", ");
        writeln!(output, "EmbeddedSchema {{ id: {id:?}, kind: {kind:?}, command: {command_literal}, json: {text:?}, secret_fields: &[{secret_literals}] }},").unwrap();
    }
    let mut present_paths = HashSet::new();
    schema_files(&root, &root, &mut present_paths);
    assert_eq!(present_paths, indexed_paths, "schema index must list every schema exactly once");
    assert!(found_command_parent, "schema index: missing keyman.command.v1");
    assert!(found_receipt_parent, "schema index: missing keyman.receipt.v1");
    output.push_str("];\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("embedded_schemas.rs"), output).expect("write embedded schemas");
}
