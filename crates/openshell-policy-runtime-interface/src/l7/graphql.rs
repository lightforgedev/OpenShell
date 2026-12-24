// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use serde::Serialize;

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GraphqlRequestInfo {
    pub operations: Vec<GraphqlOperationInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GraphqlOperationInfo {
    pub operation_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
    pub fields: Vec<String>,
    pub persisted_query: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted_query_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted_query_id: Option<String>,
}

/// Fixed reason code for a GraphQL inspection diagnostic (aegis-97n03, Kiran Q1).
///
/// Diagnostics can quote request-derived text (field and parameter names, parser
/// messages that echo the document). Logs, OCSF events, policy-visible errors and
/// denial reasons use this closed set instead; an unrecognised diagnostic maps
/// to `graphql_request_invalid`.
#[must_use]
pub fn graphql_error_code(detail: &str) -> &'static str {
    const CODES: &[(&str, &str)] = &[
        ("content-encoding", "graphql_content_encoding_unsupported"),
        ("multipart", "graphql_multipart_unsupported"),
        ("Content-Type", "graphql_content_type_invalid"),
        (
            "unsupported GraphQL HTTP method",
            "graphql_method_unsupported",
        ),
        ("duplicate GraphQL", "graphql_duplicate_field"),
        ("noncanonical alias", "graphql_noncanonical_alias"),
        (
            "must not appear more than once",
            "graphql_duplicate_parameter",
        ),
        ("must be in the JSON body", "graphql_parameter_outside_body"),
        ("extensions", "graphql_extensions_invalid"),
        ("body is empty", "graphql_body_empty"),
        ("invalid GraphQL request body", "graphql_body_invalid"),
        ("batch", "graphql_batch_invalid"),
        ("envelope", "graphql_envelope_invalid"),
        ("saved-document", "graphql_selector_conflict"),
        ("persisted", "graphql_persisted_query_invalid"),
        ("no query document", "graphql_query_missing"),
        ("parse error", "graphql_parse_error"),
        ("no executable operation", "graphql_no_operation"),
        ("operationName", "graphql_operation_name_invalid"),
        ("selection set", "graphql_selection_missing"),
    ];
    CODES
        .iter()
        .find(|(needle, _)| detail.contains(needle))
        .map_or("graphql_request_invalid", |(_, code)| code)
}

/// The GraphQL request as policy sees it: operations as parsed, the inspection
/// failure only as its fixed code ([`graphql_error_code`]).
#[must_use]
pub fn graphql_policy_input(info: &GraphqlRequestInfo) -> serde_json::Value {
    let mut value = serde_json::to_value(info).unwrap_or(serde_json::Value::Null);
    if let (Some(object), Some(error)) = (value.as_object_mut(), info.error.as_deref()) {
        object.insert(
            "error".to_string(),
            serde_json::Value::String(graphql_error_code(error).to_string()),
        );
    }
    value
}
