use crate::{schema::SchemaRegistry, KeymanError, Paths, SecretJson};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const REDACTED: &str = "[REDACTED]";
const LIMIT: u64 = 64 * 1024;

fn receipt(command: &str, intent: Value, envelope: Value, ok: bool, changed: Value,
           signal: Option<&str>, mut payload: Value, redacted: Vec<String>, attempted: bool) -> Value {
    let observations = payload.as_object_mut().and_then(|fields| {
        for name in ["ok", "operation", "changed", "secret_free"] {
            fields.remove(name);
        }
        // The CLI adapter retains Crown's details object; Alkahest uses it as the payload.
        fields.remove("observations").or_else(|| {
            fields.get_mut("details").and_then(Value::as_object_mut)
                .and_then(|details| details.remove("observations"))
        })
    });
    let observed = match (observations, ok) {
        (Some(rows), true) => json!({"observations": rows}),
        (Some(rows), false) => json!({"observations": rows, "blocker": signal}),
        (None, true) => json!({"witness": "native-command", "result": "completed"}),
        (None, false) => json!({"witness": "native-command", "blocker": signal}),
    };
    json!({
        "schema": "keyman.receipt.v1", "schema_version": "1.0.0", "ok": ok,
        "command": command, "intent_id": intent, "envelope": envelope,
        "observed": observed,
        "could_change_to": null,
        "attempt": {"attempted": attempted, "operation": command, "ok": ok},
        "final_receipt": {"ok": ok, "changed": changed,
            "stamps": [{"actor": "keyman", "operation": command, "ok": ok}]},
        "secret_free": true, "redacted_fields": redacted,
        "first_missing_signal": signal, "payload": payload
    })
}

fn refuse(signal: &str, envelope: Value) -> i32 {
    println!("{}", receipt("", Value::Null, envelope, false, Value::Bool(false), Some(signal), Value::Null, vec![], false));
    1
}

fn collect_strings(value: &Value, found: &mut Vec<Zeroizing<String>>) {
    match value {
        Value::String(s) => found.push(Zeroizing::new(s.clone())),
        Value::Array(a) => for item in a { collect_strings(item, found); },
        Value::Object(o) => for item in o.values() { collect_strings(item, found); },
        _ => {}
    }
}

fn collides(s: &str, secrets: &[Zeroizing<String>]) -> bool {
    secrets.iter().any(|secret| !secret.is_empty() && s.contains(secret.as_str()))
}

fn scrub(value: &mut Value, path: &str, secrets: &[Zeroizing<String>], paths: &mut Vec<String>) {
    match value {
        Value::String(text) if collides(text, secrets) => {
            text.zeroize();
            *text = REDACTED.to_owned();
            paths.push(path.to_owned());
        }
        Value::Array(items) => for (i, item) in items.iter_mut().enumerate() {
            scrub(item, &format!("{path}[{i}]"), secrets, paths);
        },
        Value::Object(map) => {
            let entries = std::mem::take(map);
            for (mut key, mut item) in entries {
                let path_key = if collides(&key, secrets) { REDACTED } else { key.as_str() };
                let child = if path.is_empty() { path_key.to_owned() } else { format!("{path}.{path_key}") };
                scrub(&mut item, &child, secrets, paths);
                if collides(&key, secrets) {
                    key.zeroize();
                    key = REDACTED.to_owned();
                    paths.push(child);
                }
                map.insert(key, item);
            }
        }
        _ => {}
    }
}

pub(crate) fn scrub_crown_receipt(
    command: &str, flags: &Map<String, Value>, receipt: &mut Value, target: Option<&mut Value>,
) {
    let mut secrets = Vec::new();
    for &name in SchemaRegistry::global().secret_fields_for(command) {
        if let Some(value) = flags.get(name) { collect_strings(value, &mut secrets); }
    }
    let mut paths = Vec::new();
    for name in ["details", "firstMissingSignal"] {
        if let Some(value) = receipt.get_mut(name) { scrub(value, name, &secrets, &mut paths); }
    }
    if let Some(target) = target { scrub(target, "target", &secrets, &mut paths); }
}

fn operand(document: &Value, room: &str, key: &str) -> Zeroizing<String> {
    Zeroizing::new(document.get(room).and_then(|v| v.get(key)).and_then(Value::as_str).unwrap_or("").to_owned())
}

fn read_zoned_target(document: &Value, key: &str, legacy: &str) -> Option<Zeroizing<String>> {
    // Resolve old addresses at ingress without rewriting the receipt envelope.
    // A present null or mistyped canonical field must not fall through to the alias.
    document.get("target").and_then(Value::as_object)
        .and_then(|target| target.get(key))
        .or_else(|| document.pointer(legacy))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
}

fn required_secret<'a>(secrets: &'a BTreeMap<String, Zeroizing<String>>, key: &str) -> crate::Result<&'a str> {
    secrets.get(key).map(|v| v.as_str()).ok_or(KeymanError::Input("required secret missing"))
}

pub(crate) fn run() -> i32 {
    let mut raw = Zeroizing::new(Vec::new());
    if std::io::stdin().lock().take(LIMIT + 1).read_to_end(&mut raw).is_err() || raw.len() as u64 > LIMIT {
        return refuse("keyman-envelope-invalid", Value::Null);
    }
    let mut input = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => SecretJson(v),
        _ => return refuse("keyman-envelope-invalid", Value::Null),
    };
    if input.0.get("schema").and_then(Value::as_str) != Some("keyman.command.v1") {
        return refuse("keyman-schema-foreign", json!({}));
    }
    if !input.0.get("intent_id").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
        return refuse("keyman-intent-id-missing", json!({"schema": "keyman.command.v1"}));
    }
    let transition = input.0.get("transition").and_then(Value::as_str).unwrap_or("");
    let Some(seat) = SchemaRegistry::global().get(transition).filter(|s| s.kind == "command") else {
        return refuse("keyman-command-unknown", json!({"schema": "keyman.command.v1"}));
    };
    let command = seat.command.unwrap_or("");
    let service = operand(&input.0, "target", "service");
    let drive = operand(&input.0, "target", "drive");
    let target_username = operand(&input.0, "target", "username");
    let zoned_target = match command {
        "create-key" => read_zoned_target(&input.0, "scope", "/target/target"),
        "newkey" => read_zoned_target(&input.0, "username", "/flags/username"),
        _ => None,
    };
    let missing_zoned_target = matches!(command, "create-key" | "newkey") && zoned_target.is_none();
    let device_present = input.0.pointer("/target/device").and_then(Value::as_str).is_some();
    let invalid_status_device = command == "key-status" && input.0.pointer("/target/device")
        .is_some_and(|value| !value.is_null() && !value.is_string());
    let invalid_upgrade_schema_fields = command == "upgrade-schema"
        && (input.0.pointer("/target/service")
            .is_some_and(|value| !value.is_null() && !value.is_string())
            || input.0.pointer("/flags/planned")
                .is_some_and(|value| !value.is_null() && !value.is_boolean()));
    let upgrade_schema_service = input.0.pointer("/target/service").and_then(Value::as_str)
        .map(|service| Zeroizing::new(service.to_owned()));
    let upgrade_schema_planned = input.0.pointer("/flags/planned").and_then(Value::as_bool).unwrap_or(false);
    let device = operand(&input.0, "target", "device");
    let strategy = operand(&input.0, "target", "strategy");
    let replace_flag = input.0.pointer("/flags/replace");
    let invalid_newkey_replace = command == "newkey"
        && replace_flag.is_some_and(|value| !value.is_null() && !value.is_boolean());
    let replace = replace_flag.and_then(Value::as_bool).unwrap_or(false);
    let mut redacted = Vec::new();
    let mut all_secrets = Vec::new();
    let mut fields = BTreeMap::new();
    // Retain the original typed flags only in a zeroizing document for Crown.
    let crown_flags = SecretJson(input.0.get("flags").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({})));
    let mut invalid_secret = false;
    if let Some(flags) = input.0.get_mut("flags").and_then(Value::as_object_mut) {
        for &name in SchemaRegistry::global().secret_fields_for(command) {
            if let Some(value) = flags.get_mut(name) {
                if let Some(s) = value.as_str() {
                    fields.insert(name.to_owned(), Zeroizing::new(s.to_owned()));
                } else if !value.is_null() && !(command == "create-key" && name == "old_device_passwords" && value.is_object()) {
                    invalid_secret = true;
                }
                collect_strings(value, &mut all_secrets);
                if command == "create-key" && name == "old_device_passwords" && value.is_object() {
                    if let Some(devices) = value.as_object_mut() {
                        for password in devices.values_mut() {
                            crate::zeroize_json_value(password);
                            *password = Value::String(REDACTED.to_owned());
                        }
                    }
                } else {
                    crate::zeroize_json_value(value);
                    *value = Value::String(REDACTED.to_owned());
                }
                redacted.push(name.to_owned());
            }
        }
    }
    // Keep operation inputs in zeroizing memory before scrubbing colliding envelope values.
    scrub(&mut input.0, "", &all_secrets, &mut redacted);
    let crown = matches!(command, "key-status" | "create-key" | "update-key" | "admin-password");
    let pre_attempt_invalid = invalid_secret || invalid_status_device
        || invalid_upgrade_schema_fields || invalid_newkey_replace || missing_zoned_target;
    let outcome = if pre_attempt_invalid {
        Err(KeymanError::Input("invalid command field"))
    } else if crown {
        let flags = crown_flags.0.as_object().expect("object flags");
        let mut result = match command {
            "key-status" => crate::crown::run_key_status(if device_present { Some(&device) } else { None }),
            "create-key" => {
                let scope = zoned_target.as_ref().expect("validated create-key scope");
                crate::crown::run_create_key(scope, &strategy, flags)
            }
            "update-key" => crate::crown::run_update_key(&device, &strategy, flags),
            "admin-password" => crate::crown::run_admin_password(flags),
            _ => unreachable!(),
        };
        scrub_crown_receipt(command, flags, &mut result, None);
        Ok(result)
    } else {
        (|| -> crate::Result<Value> {
            let paths = Paths::from_environment()?;
            match command {
                "newkey" => {
                    let username = zoned_target.as_ref().expect("validated newkey username");
                    crate::native_newkey_bytes(&paths, &service, username.as_bytes(), required_secret(&fields, "password")?.as_bytes(), replace)
                }
                "export" => crate::native_export(&paths, &service),
                "delete" => crate::native_delete(&paths, &service),
                "rotate-suite" if fields.is_empty() => crate::native_rotate_suite(&paths, None),
                "rotate-suite" => crate::native_rotate_suite_checked(&paths, fields.get("current_password").map(|s| s.as_bytes()), fields.get("new_password").map(|s| s.as_bytes())),
                "update-luks" => crate::native_update_luks(&paths, &drive, required_secret(&fields, "old_password")?, required_secret(&fields, "new_password")?),
                "update-transmission" => crate::native_update_transmission(&paths, required_secret(&fields, "new_password")?, &target_username),
                "upgrade-schema" => crate::native_upgrade_schema(
                    &paths,
                    upgrade_schema_planned,
                    upgrade_schema_service.as_ref().map(|service| service.as_str()),
                ),
                _ => Err(KeymanError::Input("keyman-command-unknown")),
            }
        })()
    };
    let (ok, changed, mut signal, mut payload) = match outcome {
        Ok(value) if crown => (
            value.get("ok").and_then(Value::as_bool).unwrap_or(false),
            value.get("changed").cloned().unwrap_or(Value::Null),
            value.get("firstMissingSignal").and_then(Value::as_str).map(str::to_owned),
            value.get("details").cloned().unwrap_or(Value::Null),
        ),
        Ok(value) => (
            true,
            value.get("changed").cloned().unwrap_or_else(|| Value::Bool(command != "export")),
            None,
            value,
        ),
        Err(KeymanError::Io("schema upgrade failed and rollback was incomplete")) => (
            false, Value::Bool(true), Some("keyman-schema-upgrade-rollback-incomplete".to_owned()),
            json!({"rollback_complete": false}),
        ),
        Err(_) if pre_attempt_invalid => (
            false, Value::Bool(false), Some("keyman-field-invalid".to_owned()), Value::Null,
        ),
        Err(_) => (false, Value::Null, Some("keyman-command-failed".to_owned()), Value::Null),
    };
    scrub(&mut payload, "payload", &all_secrets, &mut redacted);
    if let Some(text) = signal.as_mut() {
        if collides(text, &all_secrets) { text.zeroize(); *text = REDACTED.to_owned(); }
    }
    for path in &mut redacted {
        if collides(path, &all_secrets) { path.zeroize(); *path = REDACTED.to_owned(); }
    }
    redacted.sort();
    redacted.dedup();
    let intent = input.0.get("intent_id").cloned().unwrap_or(Value::Null);
    let envelope = std::mem::replace(&mut input.0, Value::Null);
    let out = receipt(command, intent, envelope, ok, changed, signal.as_deref(), payload, redacted,
                      !pre_attempt_invalid);
    println!("{out}");
    if ok { 0 } else { 1 }
}

pub(crate) fn wrap_cli_receipt(command: &str, mut legacy_receipt: Value, target: Value) -> Value {
    let epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let intent = Value::String(format!("cli:{command}:{}:{epoch}", std::process::id()));
    // Native CLI callers did not submit an Alkahest flags room.
    let envelope = json!({"schema": "keyman.command.v1", "intent_id": &intent, "transition": command,
                          "version": null, "timestamp": null, "target": target, "flags": {}});
    let ok = legacy_receipt.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let changed = legacy_receipt.get("changed").cloned().unwrap_or_else(|| Value::Bool(ok && command != "export"));
    let signal = legacy_receipt.as_object_mut().and_then(|legacy| legacy.remove("firstMissingSignal"));
    receipt(command, intent, envelope, ok, changed, signal.as_ref().and_then(Value::as_str),
            legacy_receipt, vec![], true)
}
