package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
	"time"
)

const cutoverOriginName = "origin.trustspan.test"
const cutoverProxyName = "proxy.trustspan.test"
const cutoverPayload = "Trustspan trust-chain cutover fixture v1\n"
const cutoverChallenge = "X-Trustspan-Request"

type cutoverTLS struct {
	AttemptID   string `json:"attemptId"`
	Source      string `json:"source"`
	Identity    string `json:"expectedIdentity"`
	Outcome     string `json:"outcome"`
	Version     string `json:"tlsVersion,omitempty"`
	Group       string `json:"group,omitempty"`
	Fresh       bool   `json:"fresh"`
	Leaf        string `json:"leafSha256,omitempty"`
	Anchor      string `json:"anchor,omitempty"`
	AnchorSHA   string `json:"anchorSha256,omitempty"`
}

type cutoverUpstream struct {
	cutoverTLS
	Revision string `json:"trustRevision"`
}

type cutoverWorkload struct {
	Outcome      string `json:"outcome"`
	Status       int    `json:"httpStatus,omitempty"`
	Receipt      bool   `json:"receiptVerified"`
	Bytes        int    `json:"bytes,omitempty"`
	Digest       string `json:"sha256,omitempty"`
	ElapsedMS    int64  `json:"elapsedMs"`
}

type cutoverObservation struct {
	ID       string            `json:"scenarioId"`
	Go       string            `json:"goVersion"`
	Attempt  string            `json:"attemptId"`
	Client   cutoverTLS        `json:"clientToProxy"`
	Upstream *cutoverUpstream  `json:"proxyToOrigin"`
	Workload cutoverWorkload   `json:"workload"`
	Prior    *cutoverUpstream  `json:"priorUpstream,omitempty"`
}

type cutoverCase struct {
	id, revision, leaf, response string
	classical                    bool
}

var cutoverCases = []cutoverCase{
	{"known-good-a", "a-only", "A", "normal", false},
	{"overlap-a", "a-and-b", "A", "normal", false},
	{"overlap-b", "a-and-b", "B", "normal", false},
	{"cutover-b", "a-and-b", "B", "normal", false},
	{"retained-b", "b-only", "B", "normal", false},
	{"retired-a", "b-only", "A", "normal", false},
	{"wrong-name", "b-only", "wrong", "normal", false},
	{"disallowed-group", "b-only", "B", "normal", true},
	{"http-denial", "b-only", "B", "denial", false},
	{"bad-receipt", "b-only", "B", "bad-body", false},
}

type cutoverLab struct {
	proxy   tls.Certificate
	client  *x509.CertPool
	leaves  map[string]tls.Certificate
	roots   map[string]*x509.Certificate
	bundles map[string]*x509.CertPool
}

func cutoverCredential(name string, issuer *tls.Certificate) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	parent, signer := cert, key
	if issuer == nil {
		cert.IsCA, cert.MaxPathLenZero = true, true
		cert.KeyUsage = x509.KeyUsageCertSign
	} else {
		cert.DNSNames = []string{name}
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		parent, signer = issuer.Leaf, issuer.PrivateKey.(*ecdsa.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, parent, key.Public(), signer)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, err
}

func newCutoverLab() (cutoverLab, error) {
	lab := cutoverLab{leaves: map[string]tls.Certificate{}, roots: map[string]*x509.Certificate{}}
	var err error
	lab.proxy, lab.client, err = referenceCredential(cutoverProxyName)
	if err != nil {
		return lab, err
	}
	for _, role := range []string{"A", "B"} {
		root, err := cutoverCredential("Trustspan origin root "+role, nil)
		if err != nil {
			return lab, err
		}
		lab.roots[role] = root.Leaf
		lab.leaves[role], err = cutoverCredential(cutoverOriginName, &root)
		if err != nil {
			return lab, err
		}
		if role == "B" {
			lab.leaves["wrong"], err = cutoverCredential("different.trustspan.test", &root)
			if err != nil {
				return lab, err
			}
		}
	}
	lab.bundles = map[string]*x509.CertPool{
		"a-only": x509.NewCertPool(), "a-and-b": x509.NewCertPool(), "b-only": x509.NewCertPool(),
	}
	lab.bundles["a-only"].AddCert(lab.roots["A"])
	lab.bundles["a-and-b"].AddCert(lab.roots["A"])
	lab.bundles["a-and-b"].AddCert(lab.roots["B"])
	lab.bundles["b-only"].AddCert(lab.roots["B"])
	return lab, nil
}

func cutoverRequest(ctx context.Context, endpoint, attempt, source, identity string, roots *x509.CertPool,
	groups []tls.CurveID, knownRoots map[string]*x509.Certificate, enforceGroup bool) (cutoverTLS, *http.Response, error) {
	observation := cutoverTLS{AttemptID: attempt, Source: source, Identity: identity, Outcome: "unknown"}
	result := make(chan cutoverTLS, 1)
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{
		ServerName: identity, RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: groups,
	}}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			obs := observation
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				var verifyErr *tls.CertificateVerificationError
				var unknown x509.UnknownAuthorityError
				var hostname x509.HostnameError
				verifiedRejection := errors.As(err, &verifyErr)
				switch {
				case errors.As(err, &unknown):
					obs.Outcome = "untrusted-chain"
				case errors.As(err, &hostname):
					obs.Outcome = "identity-mismatch"
				case verifiedRejection:
					obs.Outcome = "certificate-rejected"
				}
				if verifiedRejection && len(verifyErr.UnverifiedCertificates) != 0 {
					obs.Leaf = fingerprint(verifyErr.UnverifiedCertificates[0])
				}
				result <- obs
				return nil, err
			}
			state := conn.(*tls.Conn).ConnectionState()
			obs.Outcome, obs.Fresh = "verified", !state.DidResume
			obs.Version, obs.Group = tls.VersionName(state.Version), state.CurveID.String()
			obs.Leaf = fingerprint(state.PeerCertificates[0])
			if len(state.VerifiedChains) == 1 {
				chain := state.VerifiedChains[0]
				anchor := chain[len(chain)-1]
				for role, root := range knownRoots {
					if anchor.Equal(root) {
						obs.Anchor, obs.AnchorSHA = role, fingerprint(anchor)
						break
					}
				}
			}
			if enforceGroup && state.CurveID != tls.X25519MLKEM768 {
				obs.Outcome = "disallowed-group"
				result <- obs
				conn.Close()
				return nil, errors.New("upstream group blocked by staging policy")
			}
			result <- obs
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return observation, nil, err
	}
	req.Header.Set(cutoverChallenge, attempt)
	res, err := client.Do(req)
	select {
	case seen := <-result:
		return seen, res, err
	default:
		return observation, res, err
	}
}

func cutoverOrigin(response string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/fixture" || len(r.Header.Get(cutoverChallenge)) != 32 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if response == "denial" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set(cutoverChallenge, r.Header.Get(cutoverChallenge))
		w.Header().Set("Cache-Control", "no-store")
		if response == "bad-body" {
			io.WriteString(w, cutoverPayload+"changed")
			return
		}
		io.WriteString(w, cutoverPayload)
	}
}

func (lab cutoverLab) run(tc cutoverCase, fixture string) (cutoverObservation, error) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return cutoverObservation{}, err
	}
	obs := cutoverObservation{ID: tc.id, Attempt: hex.EncodeToString(token), Go: runtime.Version()}
	hybrid := []tls.CurveID{tls.X25519MLKEM768}
	originGroups := hybrid
	upstreamOffer := hybrid
	if tc.classical {
		originGroups = []tls.CurveID{tls.X25519}
		upstreamOffer = []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
	}
	origin, closeOrigin, err := referenceServer(cutoverOrigin(tc.response), lab.leaves[tc.leaf], originGroups)
	if err != nil {
		return obs, err
	}
	defer closeOrigin()

	revision, priorAttempt := tc.revision, ""
	if tc.id == "cutover-b" {
		switch fixture {
		case "stale-origin-trust":
			revision = "a-only"
		case "approved-origin-trust":
			priorToken := make([]byte, 16)
			if _, err := rand.Read(priorToken); err != nil {
				return obs, err
			}
			priorAttempt = hex.EncodeToString(priorToken)
		}
	}

	var approved atomic.Bool
	approved.Store(priorAttempt == "")
	upstream := make(chan cutoverUpstream, 1)
	proxy, closeProxy, err := referenceServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := r.Header.Get(cutoverChallenge)
		if r.Method != http.MethodGet || r.URL.Path != "/fixture" ||
			(attempt != obs.Attempt && (priorAttempt == "" || attempt != priorAttempt)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		applied := revision
		if !approved.Load() {
			applied = "a-only"
		}
		tlsObs, res, err := cutoverRequest(r.Context(), origin+"/fixture", attempt, "proxy", cutoverOriginName,
			lab.bundles[applied], upstreamOffer, lab.roots, true)
		select {
		case upstream <- cutoverUpstream{cutoverTLS: tlsObs, Revision: applied}:
		default:
		}
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		w.Header().Set(cutoverChallenge, res.Header.Get(cutoverChallenge))
		w.WriteHeader(res.StatusCode)
		io.Copy(w, io.LimitReader(res.Body, 4097))
	}), lab.proxy, hybrid)
	if err != nil {
		return obs, err
	}
	defer closeProxy()
	if priorAttempt != "" {
		priorClient, priorResponse, err := cutoverRequest(context.Background(), proxy+"/fixture", priorAttempt,
			"client", cutoverProxyName, lab.client, hybrid, nil, false)
		if err != nil {
			return obs, err
		}
		priorResponse.Body.Close()
		select {
		case seen := <-upstream:
			obs.Prior = &seen
		default:
		}
		if obs.Prior == nil || obs.Prior.AttemptID != priorAttempt || obs.Prior.Outcome != "untrusted-chain" ||
			priorClient.Outcome != "verified" || priorResponse.StatusCode != http.StatusBadGateway {
			return obs, errors.New("the recovery rehearsal did not observe the stale-chain rejection")
		}
		approved.Store(true)
	}

	start := time.Now()
	var response *http.Response
	obs.Client, response, err = cutoverRequest(context.Background(), proxy+"/fixture", obs.Attempt, "client",
		cutoverProxyName, lab.client, hybrid, nil, false)
	obs.Workload = cutoverWorkload{Outcome: "no-response"}
	if err == nil {
		defer response.Body.Close()
		obs.Workload.Status = response.StatusCode
		switch response.StatusCode {
		case http.StatusOK:
			body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
			digest := sha256.Sum256(body)
			obs.Workload.Receipt = response.Header.Get(cutoverChallenge) == obs.Attempt
			obs.Workload.Bytes, obs.Workload.Digest = len(body), hex.EncodeToString(digest[:])
			obs.Workload.Outcome = "integrity-failed"
			if err == nil && obs.Workload.Receipt && bytes.Equal(body, []byte(cutoverPayload)) {
				obs.Workload.Outcome = "delivered"
			}
		case http.StatusForbidden:
			obs.Workload.Outcome = "access-denied"
		case http.StatusBadGateway:
			obs.Workload.Outcome = "gateway-error"
		default:
			obs.Workload.Outcome = "unexpected-status"
		}
	}
	obs.Workload.ElapsedMS = time.Since(start).Milliseconds()
	select {
	case seen := <-upstream:
		if tc.id != "cutover-b" || fixture != "missing-upstream-evidence" {
			obs.Upstream = &seen
		}
	default:
	}
	return obs, nil
}

func cutoverReports(fixture string) ([]cutoverObservation, error) {
	lab, err := newCutoverLab()
	if err != nil {
		return nil, err
	}
	observations := make([]cutoverObservation, 0, len(cutoverCases))
	for _, tc := range cutoverCases {
		obs, err := lab.run(tc, fixture)
		if err != nil {
			return nil, fmt.Errorf("cutover scenario %s: %w", tc.id, err)
		}
		observations = append(observations, obs)
	}
	return observations, nil
}

func cutover(args []string) error {
	flags := flag.NewFlagSet("cutover", flag.ContinueOnError)
	fixture := flags.String("fixture", "reference", "cutover reference or seeded evidence variation")
	envoy := flags.Bool("envoy", false, "run the controlled fixture through Envoy")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected argument to cutover")
	}
	switch *fixture {
	case "reference", "stale-origin-trust", "approved-origin-trust", "missing-upstream-evidence":
	default:
		return errors.New("unknown cutover fixture")
	}
	collect := cutoverReports
	if *envoy {
		collect = envoyCutoverReports
	}
	rows, err := collect(*fixture)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(rows)
}

