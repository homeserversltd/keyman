use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/embedded_schemas.rs"));

pub struct CookedSchema {
    pub id: &'static str,
    pub kind: &'static str,
    pub command: Option<&'static str>,
    pub json: &'static str,
    pub secret_fields: &'static [&'static str],
}

pub struct SchemaRegistry {
    schemas: Vec<CookedSchema>,
}

impl SchemaRegistry {
    pub fn global() -> &'static Self {
        static REGISTRY: OnceLock<SchemaRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| SchemaRegistry {
            schemas: EMBEDDED_SCHEMAS.iter().map(|schema| CookedSchema {
                id: schema.id,
                kind: schema.kind,
                command: schema.command,
                json: schema.json,
                secret_fields: schema.secret_fields,
            }).collect(),
        })
    }

    pub fn index_json(&self) -> &'static str {
        SCHEMA_INDEX_JSON
    }

    pub fn get(&self, key: &str) -> Option<&CookedSchema> {
        self.schemas.iter().find(|schema| schema.id == key)
            .or_else(|| self.command(key))
    }

    pub fn command(&self, name: &str) -> Option<&CookedSchema> {
        self.schemas.iter().find(|schema| schema.kind == "command" && schema.command == Some(name))
    }

    pub fn commands(&self) -> impl Iterator<Item = &CookedSchema> {
        self.schemas.iter().filter(|schema| schema.kind == "command")
    }

    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.schemas.iter().map(|schema| schema.id)
    }

    pub fn secret_fields_for(&self, command: &str) -> &'static [&'static str] {
        self.command(command).map_or(&[], |schema| schema.secret_fields)
    }
}
