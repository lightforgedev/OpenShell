// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fork wire contract for `ExecSandboxRequest`: `org_id` is tag 11 and
//! `request_id` is tag 13 (upstream uses 11 for `request_id`). The gateway
//! decodes both fields independently, standalone and as the
//! `ExecSandboxInteractive` start message.

use openshell_core::proto::{ExecSandboxInput, ExecSandboxRequest, exec_sandbox_input};
use prost::Message;
use prost::encoding::{WireType, decode_key, decode_varint, encode_key, encode_varint};

const ORG_ID_TAG: u32 = 11;
const REQUEST_ID_TAG: u32 = 13;
const START_TAG: u32 = 1;

fn string_field(buf: &mut Vec<u8>, tag: u32, value: &str) {
    encode_key(tag, WireType::LengthDelimited, buf);
    encode_varint(value.len() as u64, buf);
    buf.extend_from_slice(value.as_bytes());
}

/// Every length-delimited field of an encoded message as `(tag, bytes)`.
fn length_delimited_fields(mut raw: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut fields = Vec::new();
    while !raw.is_empty() {
        let (tag, wire_type) = decode_key(&mut raw).expect("field key");
        match wire_type {
            WireType::LengthDelimited => {
                let len = usize::try_from(decode_varint(&mut raw).expect("length")).unwrap();
                fields.push((tag, raw[..len].to_vec()));
                raw = &raw[len..];
            }
            WireType::Varint => {
                decode_varint(&mut raw).expect("varint");
            }
            other => panic!("unexpected wire type {other:?} for tag {tag}"),
        }
    }
    fields
}

fn values_for(fields: &[(u32, Vec<u8>)], tag: u32) -> Vec<String> {
    fields
        .iter()
        .filter(|(field, _)| *field == tag)
        .map(|(_, value)| String::from_utf8(value.clone()).unwrap())
        .collect()
}

#[test]
fn hand_encoded_tags_decode_into_distinct_exec_fields() {
    let mut raw = Vec::new();
    string_field(&mut raw, 1, "sbx");
    string_field(&mut raw, ORG_ID_TAG, "org-a");
    string_field(&mut raw, REQUEST_ID_TAG, "req-a");

    let decoded = ExecSandboxRequest::decode(raw.as_slice()).expect("decode");
    assert_eq!(decoded.sandbox, "sbx");
    assert_eq!(decoded.org_id, "org-a");
    assert_eq!(decoded.request_id, "req-a");

    // Each field alone leaves the other empty.
    let mut org_only = Vec::new();
    string_field(&mut org_only, ORG_ID_TAG, "org-only");
    let decoded = ExecSandboxRequest::decode(org_only.as_slice()).expect("decode");
    assert_eq!(
        (decoded.org_id.as_str(), decoded.request_id.as_str()),
        ("org-only", "")
    );

    let mut request_only = Vec::new();
    string_field(&mut request_only, REQUEST_ID_TAG, "req-only");
    let decoded = ExecSandboxRequest::decode(request_only.as_slice()).expect("decode");
    assert_eq!(
        (decoded.org_id.as_str(), decoded.request_id.as_str()),
        ("", "req-only")
    );
}

#[test]
fn exec_request_encodes_org_id_and_request_id_on_fork_tags() {
    let raw = ExecSandboxRequest {
        sandbox: "sbx".to_string(),
        org_id: "org-a".to_string(),
        request_id: "req-a".to_string(),
        ..Default::default()
    }
    .encode_to_vec();

    let fields = length_delimited_fields(&raw);
    assert_eq!(values_for(&fields, ORG_ID_TAG), ["org-a"]);
    assert_eq!(values_for(&fields, REQUEST_ID_TAG), ["req-a"]);
}

#[test]
fn interactive_start_decodes_org_id_and_request_id_independently() {
    let mut start = Vec::new();
    string_field(&mut start, 1, "sbx");
    string_field(&mut start, ORG_ID_TAG, "org-b");
    string_field(&mut start, REQUEST_ID_TAG, "req-b");
    let mut raw = Vec::new();
    encode_key(START_TAG, WireType::LengthDelimited, &mut raw);
    encode_varint(start.len() as u64, &mut raw);
    raw.extend_from_slice(&start);

    let decoded = ExecSandboxInput::decode(raw.as_slice()).expect("decode");
    let Some(exec_sandbox_input::Payload::Start(request)) = decoded.payload else {
        panic!("expected the start payload");
    };
    assert_eq!(request.org_id, "org-b");
    assert_eq!(request.request_id, "req-b");

    // Re-encoding keeps the nested fields on the same tags.
    let reencoded = ExecSandboxInput {
        payload: Some(exec_sandbox_input::Payload::Start(request)),
    }
    .encode_to_vec();
    let outer = length_delimited_fields(&reencoded);
    let nested = values_for(&outer, START_TAG);
    assert_eq!(nested.len(), 1);
    let inner = length_delimited_fields(nested[0].as_bytes());
    assert_eq!(values_for(&inner, ORG_ID_TAG), ["org-b"]);
    assert_eq!(values_for(&inner, REQUEST_ID_TAG), ["req-b"]);
}
