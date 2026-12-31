//! Offline kernel schema foundation.
//!
//! The nine byte frozen kernel schemas are embedded from the golden
//! fixture tree and validated against the Draft 2020-12 meta schema at
//! load. All references resolve through an in memory retriever keyed by
//! `$id` plus the 1.0.0 version alias; any unknown URI is denied, so no
//! network or filesystem retrieval can ever occur. Format keywords stay
//! annotations: the oracle environment registers no format checkers.
//!
//! Error evidence strings use this kernel's own deterministic
//! `"{instance_path}: {message}"` shape. Message wording differs from the
//! Python validator library; rule, status and exit behavior are the
//! oracle exact contract.

use crate::canonical::parse_ijson;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub const SCHEMA_NAMES: [&str; 9] = [
    "artifact-envelope",
    "approval-and-rights",
    "blind-critic-packet",
    "production-bible",
    "work-journal",
    "read-receipt",
    "dispatch-manifest",
    "narrative-ledger",
    "production-plan",
];

const EMBEDDED: [(&str, &str); 9] = [
    (
        "artifact-envelope",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/artifact-envelope.schema.json"),
    ),
    (
        "approval-and-rights",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/approval-and-rights.schema.json"),
    ),
    (
        "blind-critic-packet",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/blind-critic-packet.schema.json"),
    ),
    (
        "production-bible",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/production-bible.schema.json"),
    ),
    (
        "work-journal",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/work-journal.schema.json"),
    ),
    (
        "read-receipt",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/read-receipt.schema.json"),
    ),
    (
        "dispatch-manifest",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/dispatch-manifest.schema.json"),
    ),
    (
        "narrative-ledger",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/narrative-ledger.schema.json"),
    ),
    (
        "production-plan",
        include_str!("../../../../testdata/golden-083c784/02_CORE_KERNEL/schemas/production-plan.schema.json"),
    ),
];

#[derive(Clone)]
pub struct KernelSchemas {
    by_name: Arc<HashMap<String, Value>>,
    by_uri: Arc<HashMap<String, Value>>,
}

impl jsonschema::Retrieve for KernelSchemas {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        self.by_uri
            .get(uri.as_str())
            .cloned()
            .ok_or_else(|| format!("Remote schema retrieval denied: {uri}").into())
    }
}

impl KernelSchemas {
    pub fn shared() -> &'static KernelSchemas {
        static SHARED: std::sync::OnceLock<KernelSchemas> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| {
            KernelSchemas::load().expect("frozen kernel schemas pass meta validation")
        })
    }

    pub fn load() -> Result<KernelSchemas, String> {
        let mut by_name = HashMap::new();
        let mut by_uri = HashMap::new();
        for (name, text) in EMBEDDED {
            let schema = parse_ijson(text).map_err(|e| format!("{name}: {e}"))?;
            if !jsonschema::meta::is_valid(&schema) {
                return Err(format!(
                    "{name}: schema fails Draft 2020-12 meta validation"
                ));
            }
            let id = schema["$id"]
                .as_str()
                .ok_or_else(|| format!("{name}: schema has no $id"))?
                .to_string();
            by_uri.insert(id.clone(), schema.clone());
            by_uri.insert(id.replace("/1.1.0/", "/1.0.0/"), schema.clone());
            by_name.insert(name.to_string(), schema);
        }
        Ok(KernelSchemas {
            by_name: Arc::new(by_name),
            by_uri: Arc::new(by_uri),
        })
    }

    pub fn contains(&self, schema_name: &str) -> bool {
        self.by_name.contains_key(schema_name)
    }

    pub fn schema(&self, schema_name: &str) -> Option<&Value> {
        self.by_name.get(schema_name)
    }

    pub fn validate(
        &self,
        instance: &Value,
        schema_name: &str,
        definition: Option<&str>,
    ) -> Vec<String> {
        self.validate_bounded(instance, schema_name, definition, usize::MAX)
    }

    fn target(&self, name: &str, definition: Option<&str>) -> Option<Value> {
        let schema = self.by_name.get(name)?;
        Some(match definition {
            None => schema.clone(),
            Some(definition) => json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": format!("{}#/$defs/{}", schema["$id"].as_str()?, definition),
            }),
        })
    }

    fn compile(&self, schema: &Value) -> Result<jsonschema::Validator, String> {
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .with_retriever(self.clone())
            .build(schema)
            .map_err(|error| format!("schema build failed: {error}"))
    }

    // Public schema helpers also accept raw values outside an admitted gate.
    fn within_limit(instance: &Value) -> bool {
        let mut remaining = 250_000usize;
        super::evaluation::meter_json(instance, || {
            remaining = remaining.checked_sub(1).ok_or(())?;
            Ok::<_, ()>(())
        })
        .is_ok()
    }

    pub(super) fn is_valid_value(&self, instance: &Value, schema: &Value) -> bool {
        Self::within_limit(instance)
            && self
                .compile(schema)
                .is_ok_and(|validator| validator.is_valid(instance))
    }

    pub(crate) fn is_valid(&self, instance: &Value, name: &str, def: Option<&str>) -> bool {
        Self::within_limit(instance)
            && self
                .target(name, def)
                .and_then(|schema| self.compile(&schema).ok())
                .is_some_and(|validator| validator.is_valid(instance))
    }

    // The legacy error limit is an upper bound. Only the first error is requested.
    pub fn validate_bounded(
        &self,
        instance: &Value,
        schema_name: &str,
        definition: Option<&str>,
        _max_errors: usize,
    ) -> Vec<String> {
        let Some(target) = self.target(schema_name, definition) else {
            return vec![format!("unknown kernel schema: {schema_name}")];
        };
        self.validate_value(instance, &target)
    }

    pub fn validate_value(&self, instance: &Value, schema: &Value) -> Vec<String> {
        if !Self::within_limit(instance) {
            return vec!["Schema input exceeds the structural budget".into()];
        }
        match self.compile(schema) {
            Ok(validator) => Self::first_error(&validator, instance),
            Err(error) => vec![error],
        }
    }

    fn first_error(validator: &jsonschema::Validator, instance: &Value) -> Vec<String> {
        match validator.validate(instance) {
            Ok(()) => vec![],
            Err(error) => vec![format!("{}: {}", error.instance_path(), error)],
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_stops_at_error_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let validator = jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .should_validate_formats(true)
            .with_format("counted", move |_: &str| {
                observed.fetch_add(1, Ordering::Relaxed);
                false
            })
            .build(&json!({"properties":{"rows":{"items":{"format":"counted"}}}}))
            .unwrap();
        let instance = json!({"rows": vec!["bad"; 100_000]});
        let errors = KernelSchemas::first_error(&validator, &instance);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with("/rows/0:"), "{errors:?}");
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
