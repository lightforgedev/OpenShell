// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use serde::Serialize;

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GraphqlRequestInfo {
    pub operations: Vec<GraphqlOperationInfo>,
    /// The inspection failure. It serializes (policy input) as its fixed code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<GraphqlInspectionError>,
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

/// Closed kind of a GraphQL inspection failure (aegis-97n03, Kiran Q1).
///
/// Every failure is classified where it is detected, never by matching its
/// diagnostic text: diagnostics can quote request-derived names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphqlErrorKind {
    ContentEncodingUnsupported,
    MultipartUnsupported,
    ContentTypeInvalid,
    MethodUnsupported,
    DuplicateField,
    NoncanonicalAlias,
    DuplicateParameter,
    ParameterOutsideBody,
    ExtensionsInvalid,
    BodyEmpty,
    BodyInvalid,
    BatchEmpty,
    EnvelopeInvalid,
    SelectorConflict,
    PersistedQueryIdInvalid,
    QueryMissing,
    ParseError,
    NoOperation,
    OperationNameNotFound,
    OperationNameRequired,
    SelectionMissing,
    WebSocketMessageInvalid,
}

impl GraphqlErrorKind {
    /// The fixed reason code used in logs, OCSF events, policy input and
    /// denial reasons.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ContentEncodingUnsupported => "graphql_content_encoding_unsupported",
            Self::MultipartUnsupported => "graphql_multipart_unsupported",
            Self::ContentTypeInvalid => "graphql_content_type_invalid",
            Self::MethodUnsupported => "graphql_method_unsupported",
            Self::DuplicateField => "graphql_duplicate_field",
            Self::NoncanonicalAlias => "graphql_noncanonical_alias",
            Self::DuplicateParameter => "graphql_duplicate_parameter",
            Self::ParameterOutsideBody => "graphql_parameter_outside_body",
            Self::ExtensionsInvalid => "graphql_extensions_invalid",
            Self::BodyEmpty => "graphql_body_empty",
            Self::BodyInvalid => "graphql_body_invalid",
            Self::BatchEmpty => "graphql_batch_empty",
            Self::EnvelopeInvalid => "graphql_envelope_invalid",
            Self::SelectorConflict => "graphql_selector_conflict",
            Self::PersistedQueryIdInvalid => "graphql_persisted_query_id_invalid",
            Self::QueryMissing => "graphql_query_missing",
            Self::ParseError => "graphql_parse_error",
            Self::NoOperation => "graphql_no_operation",
            Self::OperationNameNotFound => "graphql_operation_name_not_found",
            Self::OperationNameRequired => "graphql_operation_name_required",
            Self::SelectionMissing => "graphql_selection_missing",
            Self::WebSocketMessageInvalid => "graphql_websocket_message_invalid",
        }
    }
}

/// Typed GraphQL inspection failure: a closed kind plus a diagnostic.
///
/// The diagnostic can quote request-derived text and is for tests and local
/// debugging only. `Debug` and serialization show only the kind's code.
#[derive(Clone, PartialEq, Eq)]
pub struct GraphqlInspectionError {
    kind: GraphqlErrorKind,
    detail: String,
}

impl GraphqlInspectionError {
    pub fn new(kind: GraphqlErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub const fn kind(&self) -> GraphqlErrorKind {
        self.kind
    }

    /// The fixed reason code ([`GraphqlErrorKind::code`]).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// The request-derived diagnostic. Never log or emit it.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl std::fmt::Debug for GraphqlInspectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Serialize for GraphqlInspectionError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}
