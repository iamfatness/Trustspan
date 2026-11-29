package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestStagingMatrix(t *testing.T) {
	reports, err := referenceReports()
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][4]string{
		"hybrid": {"pass", "delivered", hybridGroup, hybridGroup},
		"permitted-fallback": {"pass", "delivered", classicalGroup, classicalGroup},
		"strict-classical-rejected": {"fail", "no-response", "", ""},
		"http-access-blocked": {"unknown", "access-blocked", hybridGroup, ""},
		"strict-classical-origin": {"fail", "delivered", hybridGroup, classicalGroup},
		"unobserved-tunnel-transit": {"unknown", "delivered", hybridGroup, hybridGroup},
	}
	for _, observation := range reports {
		r := observation.Report
		got := [4]string{r.Verdict, r.HTTPOutcome, r.Edge.Group, r.Origin.Group}
		if want, ok := expected[observation.ID]; !ok || got != want {
			t.Errorf("%s: got %v, want %v", observation.ID, got, want)
		}
		if r.Origin.Group != "" && (r.Origin.CertSHA256 == "" || r.Origin.CertSHA256 == r.Edge.CertSHA256) {
			t.Error("independent origin identity missing")
		}
		delete(expected, observation.ID)
	}
	if len(expected) > 0 {
		t.Errorf("missing scenarios: %v", expected)
	}
	if statusCode("pass") != 0 || statusCode("fail") != 1 || statusCode("unknown") != 2 {
		t.Fatal("CI exit codes do not match the documented contract")
	}
}

func TestCorrelationAndAuthentication(t *testing.T) {
	name := "origin.trustspan.test"
	pair, _, err := referenceCredential(name)
	if err != nil {
		t.Fatal(err)
	}
	cert := pair.Leaf
	key := bytes.Repeat([]byte{42}, 32)
	ev := originEvidence{Probe: "expected", ServerName: name, CertSHA256: fingerprint(cert), ObservedAt: time.Now()}
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(envelope{Evidence: data, MAC: hex.EncodeToString(signature(key, data))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOrigin(body, key, "expected", name, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOrigin(body, key, "wrong-request", name, cert); err == nil {
		t.Fatal("accepted origin evidence from another request")
	}
	if _, err := verifyOrigin(body, bytes.Repeat([]byte{3}, 32), "expected", name, cert); err == nil {
		t.Fatal("accepted origin evidence from an unauthenticated signer")
	}
}
