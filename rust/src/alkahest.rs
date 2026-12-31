use crate::{schema::SchemaRegistry, zeroize_json_value, KeymanError, Paths, SecretJson};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const REDACTED: &str = "[REDACTED]";
const LIMIT: u64 = 64 * 1024;

fn receipt(command: &str, envelope: Value, ok: bool, changed: Value,
           mut signal: Value, mut payload: Value, mut redactor: Redactor, attempted: bool) -> Value {
    let mut observations = payload.as_object_mut().and_then(|fields| {
        for name in ["ok", "operation", "changed", "secret_free"] {
            fields.remove(name);
        }
        // The CLI adapter retains Crown's details object; Alkahest uses it as the payload.
        fields.remove("observations").or_else(|| {
            fields.get_mut("details").and_then(Value::as_object_mut)
                .and_then(|details| details.remove("observations"))
        })
    });
    redactor.scrub(&mut payload, "payload");
    if attempted { redactor.scrub(&mut signal, "first_missing_signal"); }
    if let Some(rows) = &mut observations {
        redactor.scrub(rows, "observed.observations");
    }
    redactor.paths.sort_unstable();
    redactor.paths.dedup();
    let intent = envelope.get("intent_id");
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
        "secret_free": true, "redacted_fields": redactor.paths,
        "first_missing_signal": signal, "payload": payload
    })
}

fn refuse(signal: &str, envelope: Value) -> i32 {
    println!("{}", receipt("", envelope, false, Value::Bool(false), json!(signal), Value::Null, Redactor::default(), false));
    1
}

#[derive(Default)]
pub(crate) struct Redactor {
    secrets: Vec<Zeroizing<Vec<u8>>>,
    paths: Vec<String>,
    secret_fields: &'static [&'static str],
}

impl Redactor {
    pub(crate) fn from_secrets(secrets: &[&[u8]]) -> Self {
        let mut redactor = Self::default();
        for secret in secrets { redactor.add(secret); }
        redactor
    }

    fn add(&mut self, secret: &[u8]) {
        if !secret.is_empty() { self.secrets.push(Zeroizing::new(secret.to_vec())); }
    }

    fn collect(&mut self, value: &Value) {
        match value {
            Value::String(text) => self.add(text.as_bytes()),
            Value::Array(items) => { for item in items { self.collect(item); } }
            Value::Object(fields) => { for item in fields.values() { self.collect(item); } }
            _ => {}
        }
    }

    pub(crate) fn from_flags(command: &str, flags: Option<&Map<String, Value>>) -> Self {
        let mut redactor = Self {
            secret_fields: SchemaRegistry::global().secret_fields_for(command),
            ..Self::default()
        };
        if let Some(flags) = flags {
            for &name in redactor.secret_fields {
                if let Some(value) = flags.get(name) { redactor.collect(value); }
            }
        }
        redactor
    }

    fn collides(&self, text: &str) -> bool {
        self.secrets.iter().any(|secret| text.as_bytes().windows(secret.len())
            .any(|window| window == secret.as_slice()))
    }

    fn scrub(&mut self, value: &mut Value, path: &str) {
        if self.secrets.is_empty() { return; }
        match value {
            Value::String(text) if text != REDACTED && self.collides(text) => {
                text.zeroize();
                *text = REDACTED.to_owned();
                self.paths.push(path.to_owned());
            }
            Value::Array(items) => for (i, item) in items.iter_mut().enumerate() {
                self.scrub(item, &format!("{path}[{i}]"));
            },
            Value::Object(map) => {
                let mut displaced = Vec::new();
                for (mut key, mut item) in std::mem::take(map) {
                    // Protocol-owned labels are not caller data. In particular a
                    // null secret must keep its declared address even if another
                    // supplied secret happens to be a substring of that label.
                    let structural = (path == "envelope" && matches!(key.as_str(),
                        "schema" | "intent_id" | "transition" | "version" | "timestamp" | "routine" | "target" | "flags"))
                        || (path == "envelope.flags" && self.secret_fields.contains(&key.as_str()));
                    if !structural && self.collides(&key) {
                        key.zeroize();
                        displaced.push(item);
                    } else {
                        self.scrub(&mut item, &format!("{path}.{key}"));
                        map.insert(key, item);
                    }
                }
                // Reserve all unchanged keys before assigning redacted names.
                let mut index = 0;
                for mut item in displaced {
                    let key = loop {
                        let key = if index == 0 { REDACTED.to_owned() }
                            else { format!("{REDACTED}[redacted#{index}]") };
                        index += 1;
                        if !map.contains_key(&key) { break key; }
                    };
                    let child = format!("{path}.{key}");
                    self.scrub(&mut item, &child);
                    self.paths.push(child);
                    map.insert(key, item);
                }
            }
            _ => {}
        }
    }

    fn scrub_envelope(&mut self, command: &str, envelope: &mut Value) {
        if let Some(flags) = envelope.get_mut("flags") {
            if let Some(fields) = flags.as_object_mut() {
                for &name in self.secret_fields {
                    let Some(value) = fields.get_mut(name) else { continue; };
                    if value.is_null() { continue; }
                    if command == "create-key" && name == "old_device_passwords"
                        && value.as_object().is_some_and(|map| map.values().all(Value::is_string))
                    {
                        let devices = value.as_object_mut().expect("validated device map");
                        if devices.is_empty() { continue; }
                        for password in devices.values_mut() { redact_value(password); }
                    } else {
                        redact_value(value);
                    }
                    self.paths.push(format!("envelope.flags.{name}"));
                }
            } else if !flags.is_null() {
                // An invalid room has no trustworthy secret-field boundaries.
                zeroize_json_value(flags);
                envelope.as_object_mut().expect("envelope object").remove("flags");
            }
        }
        self.scrub(envelope, "envelope");
    }
}

fn redact_value(value: &mut Value) {
    zeroize_json_value(value);
    *value = Value::String(REDACTED.to_owned());
}

fn read_zoned_target<'a>(document: &'a Value, key: &str, legacy: &str) -> Option<&'a Value> {
    // An explicitly present canonical field, even if invalid, wins over the alias.
    document.get("target").and_then(Value::as_object)
        .and_then(|target| target.get(key)).or_else(|| document.pointer(legacy))
}

fn target_field<'a>(input: &'a Value, command: &str, key: &str) -> Option<&'a Value> {
    match (command, key) {
        ("create-key", "scope") => read_zoned_target(input, key, "/target/target"),
        ("newkey", "username") => read_zoned_target(input, key, "/flags/username"),
        _ => input.get("target").and_then(|room| room.get(key)),
    }
}

fn matches_type(value: &Value, kind: &Value) -> bool {
    match kind.as_str() {
        Some("string") => value.as_str().is_some_and(|text| !text.is_empty()),
        Some("object") => value.is_object(),
        Some("boolean") => value.is_boolean(),
        Some("array") => value.is_array(),
        Some("integer") => value.is_i64() || value.is_u64(),
        Some("number") => value.is_number(),
        Some("null") => value.is_null(),
        _ => false,
    }
}

fn matches_declaration(value: &Value, declaration: &Value) -> bool {
    let kind = &declaration["type"];
    let typed = kind.as_array().map_or_else(|| matches_type(value, kind), |kinds| {
        kinds.iter().any(|kind| matches_type(value, kind))
    });
    typed
        && declaration.get("enum").is_none_or(|choices| choices.as_array().is_some_and(|choices| choices.contains(value)))
        && declaration.get("additionalProperties").is_none_or(|property| {
            value.as_object().is_none_or(|map| map.values().all(|item| matches_declaration(item, property)))
        })
}

fn valid_fields(input: &Value, command: &str, schema: &Value) -> bool {
    if input.get("routine").is_some_and(|room| !room.is_null())
        || ["target", "flags"].iter().any(|name| input.get(name).is_some_and(|room| !room.is_null() && !room.is_object()))
    {
        return false;
    }
    ["target", "flags"].iter().all(|&name| {
        let Some(room) = schema.get(name) else { return true; };
        let (Some(required), Some(fields)) = (room["required"].as_array(), room["fields"].as_object()) else {
            return false;
        };
        fields.iter().all(|(key, declaration)| {
            let mandatory = required.iter().any(|name| name.as_str() == Some(key));
            let value = if name == "target" { target_field(input, command, key) }
                else { input.get(name).and_then(|room| room.get(key)) };
            match value {
                None => !mandatory,
                Some(value) if mandatory && value.is_null() && declaration["secret"] == true => false,
                Some(value) => matches_declaration(value, declaration),
            }
        })
    })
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
    let nonempty = |name| input.0.get(name).and_then(Value::as_str).filter(|s| !s.is_empty());
    if nonempty("intent_id").is_none() {
        return refuse("keyman-intent-id-missing", json!({"schema": "keyman.command.v1"}));
    }
    // Diagnostic values do not gate admission; only their string presence does.
    if nonempty("version").is_none() || nonempty("timestamp").is_none() {
        return refuse("keyman-kernel-history-invalid", json!({"schema": "keyman.command.v1"}));
    }
    let registry = SchemaRegistry::global();
    let Some(seat) = nonempty("transition").and_then(|transition| registry.get(transition)).filter(|s| s.kind == "command") else {
        return refuse("keyman-command-unknown", json!({"schema": "keyman.command.v1"}));
    };
    let Some(command) = seat.command else {
        return refuse("keyman-command-unknown", json!({"schema": "keyman.command.v1"}));
    };
    let flags = input.0.get("flags").and_then(Value::as_object);
    let mut redactor = Redactor::from_flags(command, flags);
    let valid = serde_json::from_str(seat.json).is_ok_and(|schema| valid_fields(&input.0, command, &schema));
    let (ok, changed, signal, payload) = if valid {
        dispatch(&input.0, command, flags)
    } else {
        (false, json!(false), json!("keyman-field-invalid"), Value::Null)
    };
    redactor.scrub_envelope(command, &mut input.0);
    println!("{}", receipt(command, std::mem::take(&mut input.0), ok, changed, signal, payload, redactor, valid));
    if ok { 0 } else { 1 }
}

fn dispatch(input: &Value, command: &str, flags: Option<&Map<String, Value>>) -> (bool, Value, Value, Value) {
    let empty = Map::new();
    let flags = flags.unwrap_or(&empty); // Only absent/null reached this point without an object.
    let target = |key| target_field(input, command, key).and_then(Value::as_str);
    let required = |key| target(key).expect("validated target field");
    let flag = |key| flags.get(key).and_then(Value::as_str);
    let secret = |key| flag(key).expect("validated secret field");
    let mut crown = match command {
        "key-status" => Some(crate::crown::run_key_status(target("device"))),
        "create-key" => Some(crate::crown::run_create_key(required("scope"), required("strategy"), flags)),
        "update-key" => Some(crate::crown::run_update_key(required("device"), required("strategy"), flags)),
        "admin-password" => Some(crate::crown::run_admin_password(flags)),
        _ => None,
    };
    if let Some(result) = crown.as_mut().and_then(Value::as_object_mut) {
        return (
            result.get("ok").and_then(Value::as_bool).unwrap_or(false),
            result.remove("changed").unwrap_or(Value::Null),
            result.remove("first_missing_signal").unwrap_or(Value::Null),
            result.remove("details").unwrap_or(Value::Null),
        );
    }
    let outcome = (|| -> crate::Result<Value> {
        let paths = Paths::from_environment()?;
        match command {
            "newkey" => crate::native_newkey_bytes(&paths, required("service"), required("username").as_bytes(),
                secret("password").as_bytes(), flags.get("replace").and_then(Value::as_bool).unwrap_or(false)),
            "export" => crate::native_export(&paths, required("service")),
            "delete" => crate::native_delete(&paths, required("service")),
            "rotate-suite" => crate::native_rotate_suite_checked(&paths, flag("current_password").map(str::as_bytes),
                flag("new_password").map(str::as_bytes)),
            "update-luks" => crate::native_update_luks(&paths, required("drive"), secret("old_password"), secret("new_password")),
            "update-transmission" => crate::native_update_transmission(&paths, secret("new_password"), required("username")),
            "upgrade-schema" => crate::native_upgrade_schema(&paths, flags.get("planned").and_then(Value::as_bool).unwrap_or(false),
                target("service")),
            _ => Err(KeymanError::Input("keyman-command-unknown")),
        }
    })();
    match outcome {
        Ok(value) => (true, value.get("changed").cloned().unwrap_or_else(|| json!(command != "export")), Value::Null, value),
        Err(KeymanError::Io("schema upgrade failed and rollback was incomplete")) =>
            (false, json!(true), json!("keyman-schema-upgrade-rollback-incomplete"), json!({"rollback_complete": false})),
        Err(_) => (false, Value::Null, json!("keyman-command-failed"), Value::Null),
    }
}

fn utc_timestamp(epoch_seconds: u64) -> String {
    // Convert Unix days to Gregorian civil days, shifting the start of the
    // year to March so each 400-year cycle has the same leap-day pattern.
    let days = (epoch_seconds / 86_400) as i64 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 { march_month + 3 } else { march_month - 9 };
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    let time = epoch_seconds % 86_400;
    let (hour, minute, second) = (time / 3600, time / 60 % 60, time % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(crate) fn wrap_cli_receipt(command: &str, mut legacy_receipt: Value, mut target: Value, mut redactor: Redactor) -> Value {
    let epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let intent = format!("cli:{command}:{}:{}", std::process::id(), epoch.as_nanos());
    let mut envelope = json!({"schema": "keyman.command.v1", "intent_id": intent, "transition": command,
                              "version": env!("CARGO_PKG_VERSION"), "timestamp": utc_timestamp(epoch.as_secs())});
    if target.as_object().is_some_and(|fields| !fields.is_empty()) {
        redactor.scrub(&mut target, "envelope.target");
        envelope["target"] = target;
    }
    let ok = legacy_receipt.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let changed = legacy_receipt.get("changed").cloned().unwrap_or_else(|| Value::Bool(ok && command != "export"));
    let signal = legacy_receipt.as_object_mut().and_then(|legacy| legacy.remove("first_missing_signal")).unwrap_or(Value::Null);
    receipt(command, envelope, ok, changed, signal, legacy_receipt, redactor, true)
}
