package main

import (
	"regexp"
	"testing"
)

func TestCutoverReference(t *testing.T) {
	rows, err := cutoverReports("reference")
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][3]string{
		"known-good-a":     {"verified", "A", "delivered"},
		"overlap-a":        {"verified", "A", "delivered"},
		"overlap-b":        {"verified", "B", "delivered"},
		"cutover-b":        {"verified", "B", "delivered"},
		"retained-b":       {"verified", "B", "delivered"},
		"retired-a":        {"untrusted-chain", "", "gateway-error"},
		"wrong-name":       {"identity-mismatch", "", "gateway-error"},
		"disallowed-group": {"disallowed-group", "B", "gateway-error"},
		"http-denial":      {"verified", "B", "access-denied"},
		"bad-receipt":      {"verified", "B", "integrity-failed"},
	}
	if len(rows) != len(expected) {
		t.Fatalf("got %d rows, want %d", len(rows), len(expected))
	}
	digest := regexp.MustCompile("^[a-f0-9]{64}$")
	for _, row := range rows {
		want, exists := expected[row.ID]
		delete(expected, row.ID)
		if !exists || row.Upstream == nil || row.Upstream.Outcome != want[0] ||
			row.Upstream.Anchor != want[1] || row.Workload.Outcome != want[2] {
			t.Fatalf("row %s: upstream %+v workload %+v, want %v", row.ID, row.Upstream, row.Workload, want)
		}
		if row.Client.Outcome != "verified" || row.Client.Group != "X25519MLKEM768" ||
			row.Client.AttemptID != row.Attempt || row.Upstream.AttemptID != row.Attempt ||
			!row.Client.Fresh || row.Client.Version != "TLS 1.3" || row.Upstream.Revision == "" {
			t.Fatalf("uncorrelated or incomplete cutover evidence: %+v", row)
		}
		if row.Upstream.Anchor != "" && (!digest.MatchString(row.Upstream.AnchorSHA) || !row.Upstream.Fresh) {
			t.Fatalf("missing verified anchor: %+v", row.Upstream)
		}
		if row.ID == "disallowed-group" && row.Upstream.Group != "X25519" {
			t.Fatalf("missing measured classical group: %+v", row.Upstream)
		}
		if row.Workload.Outcome == "delivered" && (!row.Workload.Receipt || row.Workload.Bytes != 41 ||
			row.Workload.Digest != "f661585ca8843bd0ed89a3a7aa4d4dd8b20ea88971d647fa59a449710bfee999") {
			t.Fatalf("missing verified workload: %+v", row.Workload)
		}
	}
}

func TestCutoverCandidates(t *testing.T) {
	lab, err := newCutoverLab()
	if err != nil {
		t.Fatal(err)
	}
	tc := cutoverCase{"cutover-b", "a-and-b", "B", "normal", false}
	stale, err := lab.run(tc, "stale-origin-trust")
	if err != nil || stale.Upstream == nil || stale.Client.Outcome != "verified" ||
		stale.Upstream.Outcome != "untrusted-chain" || stale.Upstream.Revision != "a-only" ||
		stale.Workload.Outcome != "gateway-error" || stale.Workload.Receipt {
		t.Fatalf("stale cutover: %+v upstream %+v err %v", stale, stale.Upstream, err)
	}
	recovery, err := lab.run(tc, "approved-origin-trust")
	if err != nil || recovery.Upstream == nil || recovery.Prior == nil ||
		recovery.Prior.Outcome != "untrusted-chain" || recovery.Prior.AttemptID == recovery.Attempt ||
		recovery.Upstream.Outcome != "verified" || recovery.Upstream.Revision != "a-and-b" ||
		recovery.Upstream.Leaf != stale.Upstream.Leaf || recovery.Prior.Leaf != recovery.Upstream.Leaf ||
		recovery.Workload.Outcome != "delivered" || recovery.Attempt == stale.Attempt {
		t.Fatalf("recovered cutover: %+v upstream %+v err %v", recovery, recovery.Upstream, err)
	}
	hidden, err := lab.run(tc, "missing-upstream-evidence")
	if err != nil || hidden.Upstream != nil || hidden.Client.Outcome != "verified" || hidden.Workload.Outcome != "delivered" {
		t.Fatalf("hidden hop: %+v err %v", hidden, err)
	}
}

