// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use miette::Result;
use openshell_core::proto::{NetworkPolicyRule, SandboxPolicy};
use openshell_policy_schema::{L7Allow, L7DenyRule, L7Rule, NetworkEndpoint};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::{EndpointAmbiguity, find_endpoint_ambiguities, network_endpoint_to_proto};

/// Check runtime JSON endpoints using the same selector rules as protobuf policies.
/// Validation reads a projection of the endpoint settings so OPA-only data survives.
pub fn find_runtime_endpoint_ambiguities(data: &Value) -> Result<Vec<EndpointAmbiguity>> {
    let Some(policies) = data.get("network_policies").and_then(Value::as_object) else {
        return Ok(Vec::new());
    };
    let mut projection = SandboxPolicy::default();
    for (name, policy) in policies {
        let endpoints = array_entries(policy, "endpoints")
            .iter()
            .map(|raw| {
                let endpoint = project_runtime_endpoint(raw)
                    .map_err(|_| miette::miette!("failed to project network endpoint settings"))?;
                network_endpoint_to_proto(endpoint)
                    .map_err(|_| miette::miette!("failed to convert network endpoint settings"))
            })
            .collect::<Result<Vec<_>>>()?;
        projection.network_policies.insert(
            name.clone(),
            NetworkPolicyRule {
                endpoints,
                ..Default::default()
            },
        );
    }
    Ok(find_endpoint_ambiguities(&projection))
}

fn project_runtime_endpoint(
    raw: &Value,
) -> std::result::Result<NetworkEndpoint, serde_json::Error> {
    let mut fields = raw.as_object().cloned().unwrap_or_default();
    fields.remove("rules");
    fields.remove("deny_rules");
    let mut endpoint = NetworkEndpoint::deserialize(KnownFields(Value::Object(fields)))?;
    for rule in array_entries(raw, "rules") {
        let mut fields = rule
            .get("allow")
            .unwrap_or(rule)
            .as_object()
            .cloned()
            .unwrap_or_default();
        adapt_matchers(&mut fields);
        endpoint.rules.push(L7Rule {
            allow: L7Allow::deserialize(KnownFields(Value::Object(fields)))?,
        });
    }
    for rule in array_entries(raw, "deny_rules") {
        let mut fields = rule.as_object().cloned().unwrap_or_default();
        adapt_matchers(&mut fields);
        endpoint
            .deny_rules
            .push(L7DenyRule::deserialize(KnownFields(Value::Object(fields)))?);
    }
    if endpoint.protocol.eq_ignore_ascii_case("mcp") {
        endpoint.mcp = Some(serde_json::from_value(Value::Object(renamed_fields(
            raw,
            &[
                ("mcp_versions", "versions"),
                ("mcp_strict_tool_names", "strict_tool_names"),
                (
                    "mcp_allow_all_known_mcp_methods",
                    "allow_all_known_mcp_methods",
                ),
                ("json_rpc_max_body_bytes", "max_body_bytes"),
            ],
        )))?);
    } else if endpoint.protocol.eq_ignore_ascii_case("json-rpc") {
        endpoint.json_rpc = Some(serde_json::from_value(Value::Object(renamed_fields(
            raw,
            &[("json_rpc_max_body_bytes", "max_body_bytes")],
        )))?);
    }
    Ok(endpoint)
}

fn array_entries<'a>(object: &'a Value, field: &str) -> &'a [Value] {
    // The parent shape validator rejects malformed present arrays before this
    // traversal. Missing arrays retain the raw loader's empty default.
    object
        .get(field)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn renamed_fields(value: &Value, names: &[(&str, &str)]) -> Map<String, Value> {
    names
        .iter()
        .filter_map(|(raw, authored)| {
            value
                .get(*raw)
                .map(|value| ((*authored).to_string(), value.clone()))
        })
        .collect()
}

/// Adapt only validation copies of runtime matcher leaves.
///
/// An explicit `{glob: string}` has the same type as the authored scalar
/// matcher. Leave malformed objects intact so the canonical DTO rejects them.
/// In particular, a mixed `glob`/`any` object must not lose either selector.
fn adapt_matchers(rule: &mut Map<String, Value>) {
    // The raw query validator treats null as omission. Preserve that OPA-only
    // form in installed data while omitting it from this authored-type check.
    if rule.get("query").is_some_and(Value::is_null) {
        rule.remove("query");
    }
    for field in ["query", "params"] {
        if let Some(matchers) = rule.get_mut(field).and_then(Value::as_object_mut) {
            for matcher in matchers.values_mut() {
                adapt_matcher(matcher);
            }
        }
    }
    if let Some(tool) = rule.get_mut("tool") {
        adapt_matcher(tool);
    }
}

fn adapt_matcher(matcher: &mut Value) {
    if let Some(fields) = matcher.as_object()
        && fields.len() == 1
        && let Some(glob) = fields.get("glob").filter(|value| value.is_string())
    {
        *matcher = glob.clone();
    }
}

/// Use the canonical DTO's declared field list instead of duplicating it.
///
/// Unknown fields at this object belong to raw OPA data and remain untouched
/// in the installed document. Nested authored configuration still uses its
/// normal deserializer, including its own unknown-field restrictions.
struct KnownFields(Value);

impl<'de> Deserializer<'de> for KnownFields {
    type Error = serde_json::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_any(visitor)
    }

    fn deserialize_struct<V: serde::de::Visitor<'de>>(
        mut self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        if let Value::Object(object) = &mut self.0 {
            object.retain(|name, _| fields.contains(&name.as_str()));
        }
        self.0.deserialize_any(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes
        byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct
        map enum identifier ignored_any
    }
}
