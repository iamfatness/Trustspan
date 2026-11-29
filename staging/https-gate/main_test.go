package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func certificate(t *testing.T, name string) (*x509.Certificate, tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return cert, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, roots
}

func stagingServer(t *testing.T, handler http.Handler, pair tls.Certificate, groups ...tls.CurveID) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
		CurvePreferences: groups, SessionTicketsDisabled: true,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestStagingMatrix(t *testing.T) {
	const originName = "origin.trustspan.test"
	key := bytes.Repeat([]byte{13}, 32)
	origin, originPair, originRoots := certificate(t, originName)
	_, edgePair, edgeRoots := certificate(t, "edge.trustspan.test")
	backend := stagingServer(t, originHandler(origin, key), originPair, tls.X25519MLKEM768, tls.X25519)

	for _, tc := range []struct {
		name, policy, client, route, want, wantHTTP, edgeGroup, originGroup string
		upstream tls.CurveID
		block bool
	}{
		{"hybrid on both hops", "strict", "hybrid", "direct", "pass", "delivered", hybridGroup, hybridGroup, tls.X25519MLKEM768, false},
		{"permitted classical fallback", "fallback", "classical", "direct", "pass", "delivered", classicalGroup, classicalGroup, tls.X25519, false},
		{"classical peer rejected under strict policy", "strict", "classical", "direct", "fail", "no-response", "", "", tls.X25519MLKEM768, false},
		{"hybrid negotiation with HTTP access blocked", "strict", "hybrid", "direct", "unknown", "access-blocked", hybridGroup, "", tls.X25519MLKEM768, true},
		{"classical origin violates strict policy", "strict", "hybrid", "direct", "fail", "delivered", hybridGroup, classicalGroup, tls.X25519, false},
		{"two observed hops with an unobserved tunnel transit", "strict", "hybrid", "tunnel", "unknown", "delivered", hybridGroup, hybridGroup, tls.X25519MLKEM768, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
				ServerName: originName, RootCAs: originRoots, MinVersion: tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.upstream},
			}}
			defer transport.CloseIdleConnections()
			forward := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			edgeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.block {
					w.Header().Set("CF-Mitigated", "challenge")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				result, err := forward.Get(backend.URL + r.URL.RequestURI())
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				defer result.Body.Close()
				w.WriteHeader(result.StatusCode)
				io.Copy(w, result.Body)
			})
			groups := []tls.CurveID{tls.X25519MLKEM768}
			if tc.policy == "fallback" {
				groups = append(groups, tls.X25519)
			}
			edge := stagingServer(t, edgeHandler, edgePair, groups...)
			u, err := url.Parse(edge.URL + evidencePath)
			if err != nil {
				t.Fatal(err)
			}
			result := check(checkConfig{URL: u, EdgeRoots: edgeRoots, Origin: origin, OriginName: originName,
				Key: key, Policy: tc.policy, Client: tc.client, Route: tc.route})
			if result.Verdict != tc.want || result.HTTPOutcome != tc.wantHTTP ||
				result.Edge.Group != tc.edgeGroup || result.Origin.Group != tc.originGroup {
				t.Fatalf("unexpected evidence %#v", result)
			}
			if result.Origin.Group != "" && result.Origin.CertSHA256 != fingerprint(origin) {
				t.Fatal("correlated origin certificate identity missing")
			}
			t.Logf("%s | %s | %s | %s", result.Verdict, result.HTTPOutcome, result.Edge.Group, result.Origin.Group)
		})
	}
	if statusCode("pass") != 0 || statusCode("fail") != 1 || statusCode("unknown") != 2 {
		t.Fatal("CI exit codes do not match the documented contract")
	}
}

func TestCorrelationAndAuthentication(t *testing.T) {
	name := "origin.trustspan.test"
	cert, _, _ := certificate(t, name)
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
