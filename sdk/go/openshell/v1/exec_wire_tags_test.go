// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"testing"

	pb "github.com/NVIDIA/OpenShell/sdk/go/proto/openshellv1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Fork wire contract: ExecSandboxRequest.org_id is tag 11 and request_id is
// tag 13 (upstream uses 11 for request_id). The two fields must encode on
// their own tags and decode independently, both standalone and as the start
// message of ExecSandboxInteractive.
const (
	execRequestOrgIDTag     protowire.Number = 11
	execRequestRequestIDTag protowire.Number = 13
	execInputStartTag       protowire.Number = 1
)

// stringFields returns every length-delimited field of a message as tag -> values.
func stringFields(t *testing.T, raw []byte) map[protowire.Number][]string {
	t.Helper()
	fields := map[protowire.Number][]string{}
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		require.GreaterOrEqual(t, n, 0, "malformed tag")
		raw = raw[n:]
		if typ == protowire.BytesType {
			value, m := protowire.ConsumeBytes(raw)
			require.GreaterOrEqual(t, m, 0, "malformed bytes field")
			fields[num] = append(fields[num], string(value))
			raw = raw[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, raw)
		require.GreaterOrEqual(t, m, 0, "malformed field")
		raw = raw[m:]
	}
	return fields
}

func assertExecRequestTags(t *testing.T, raw []byte, orgID, requestID string) {
	t.Helper()
	fields := stringFields(t, raw)
	require.Equal(t, []string{orgID}, fields[execRequestOrgIDTag], "org_id must be on tag 11")
	require.Equal(t, []string{requestID}, fields[execRequestRequestIDTag], "request_id must be on tag 13")
}

func TestExecSandboxRequestOrgIDAndRequestIDUseDistinctTags(t *testing.T) {
	const orgID = "org-a"
	const requestID = "0f8fad5b-d9cb-469f-a165-70867728950e"

	for _, tc := range []struct {
		name      string
		orgID     string
		requestID string
	}{
		{"both", orgID, requestID},
		{"org only", orgID, ""},
		{"request only", "", requestID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := proto.Marshal(&pb.ExecSandboxRequest{
				Sandbox:   "sbx",
				OrgId:     tc.orgID,
				RequestId: tc.requestID,
			})
			require.NoError(t, err)

			fields := stringFields(t, raw)
			if tc.orgID == "" {
				require.Empty(t, fields[execRequestOrgIDTag])
			} else {
				require.Equal(t, []string{tc.orgID}, fields[execRequestOrgIDTag])
			}
			if tc.requestID == "" {
				require.Empty(t, fields[execRequestRequestIDTag])
			} else {
				require.Equal(t, []string{tc.requestID}, fields[execRequestRequestIDTag])
			}

			var decoded pb.ExecSandboxRequest
			require.NoError(t, proto.Unmarshal(raw, &decoded))
			require.Equal(t, tc.orgID, decoded.GetOrgId())
			require.Equal(t, tc.requestID, decoded.GetRequestId())
		})
	}
}

func TestExecSandboxInteractiveStartCarriesOrgIDAndRequestIDOnDistinctTags(t *testing.T) {
	const orgID = "org-b"
	const requestID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"

	raw, err := proto.Marshal(&pb.ExecSandboxInput{
		Payload: &pb.ExecSandboxInput_Start{Start: &pb.ExecSandboxRequest{
			Sandbox:   "sbx",
			OrgId:     orgID,
			RequestId: requestID,
		}},
	})
	require.NoError(t, err)

	outer := stringFields(t, raw)
	require.Len(t, outer[execInputStartTag], 1, "start must be ExecSandboxInput tag 1")
	assertExecRequestTags(t, []byte(outer[execInputStartTag][0]), orgID, requestID)

	var decoded pb.ExecSandboxInput
	require.NoError(t, proto.Unmarshal(raw, &decoded))
	require.Equal(t, orgID, decoded.GetStart().GetOrgId())
	require.Equal(t, requestID, decoded.GetStart().GetRequestId())
}
