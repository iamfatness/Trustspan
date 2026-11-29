package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type checkConfig struct {
	URL         *url.URL
	EdgeRoots   *x509.CertPool
	Origin      *x509.Certificate
	OriginName  string
	Key         []byte
	Policy      string
	Client      string
	Route       string
}

func check(c checkConfig) report {
	probe := make([]byte, 16)
	_, err := rand.Read(probe)
	if err != nil {
		return report{SchemaVersion: 1, Verdict: "unknown", TLSError: "could not generate request challenge"}
	}
	target := *c.URL
	target.RawQuery = url.Values{"probe": {hex.EncodeToString(probe)}}.Encode()
	r := report{
		SchemaVersion: 1, RecordedAt: time.Now().UTC(), URL: c.URL.String(), Probe: hex.EncodeToString(probe),
		Policy: c.Policy, Client: c.Client, Route: c.Route,
		Edge: hop{Verdict: "unknown", Detail: "No client-side TLS observation"},
		Origin: hop{Verdict: "unknown", Detail: "No authenticated origin evidence"},
		HTTPOutcome: "no-response",
	}
	if c.Route == "tunnel" {
		r.Transit = &hop{Verdict: "unknown", Detail: "Negotiated group and certificate unavailable on the Cloudflare-to-connector span"}
	}
	curve := tls.X25519MLKEM768
	if c.Client == "classical" {
		curve = tls.X25519
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curve}, RootCAs: c.EdgeRoots,
	}}
	var state tls.ConnectionState
	var stateLock sync.Mutex
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				stateLock.Lock()
				state = conn.(*tls.Conn).ConnectionState()
				stateLock.Unlock()
			}
			return conn, err
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Get(target.String())
	stateLock.Lock()
	observed := state
	stateLock.Unlock()
	if len(observed.VerifiedChains) > 0 {
		leaf := observed.PeerCertificates[0]
		r.Edge = hop{
			Group: observed.CurveID.String(), CertSHA256: fingerprint(leaf),
			ServerName: c.URL.Hostname(), Subject: leaf.Subject.String(),
		}
		r.Edge.Verdict, r.Edge.Detail = evaluateGroup(observed.Version, r.Edge.Group, c.Policy)
	}
	if err != nil {
		var verifyErr *tls.CertificateVerificationError
		switch {
		case errors.As(err, &verifyErr):
			r.Edge.Verdict, r.Edge.Detail = "fail", "Edge certificate verification rejected the peer"
		case strings.Contains(err.Error(), "remote error: tls: handshake failure"):
			r.Edge.Verdict, r.Edge.Detail = "fail", "The peer rejected the TLS handshake before HTTP"
		}
		r.TLSError = err.Error()
		return finish(r)
	}
	defer response.Body.Close()
	r.HTTPStatus = response.StatusCode
	r.CFRay = response.Header.Get("CF-Ray")
	r.CFMitigated = response.Header.Get("CF-Mitigated")
	if response.StatusCode != http.StatusOK {
		r.HTTPOutcome = "unexpected-status"
		if response.StatusCode == http.StatusForbidden || r.CFMitigated == "challenge" {
			r.HTTPOutcome = "access-blocked"
		}
		return finish(r)
	}
	r.HTTPOutcome = "uncorrelated-response"
	data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || len(data) > 8192 {
		r.Origin.Detail = "Could not read the bounded origin evidence response"
		return finish(r)
	}
	ev, err := verifyOrigin(data, c.Key, r.Probe, c.OriginName, c.Origin)
	if err != nil {
		r.Origin.Detail = err.Error()
		if errors.Is(err, errOriginIdentity) {
			r.Origin.Verdict = "fail"
		}
		return finish(r)
	}
	r.HTTPOutcome = "delivered"
	r.Origin = hop{Group: ev.Group, CertSHA256: ev.CertSHA256, ServerName: ev.ServerName, Subject: c.Origin.Subject.String()}
	r.Origin.Verdict, r.Origin.Detail = evaluateGroup(ev.TLSVersion, ev.Group, c.Policy)
	return finish(r)
}

func evidenceKey() ([]byte, error) {
	key, err := hex.DecodeString(os.Getenv("TRUSTSPAN_ORIGIN_EVIDENCE_KEY"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("TRUSTSPAN_ORIGIN_EVIDENCE_KEY must contain 32 random bytes encoded as hex")
	}
	return key, nil
}

func serve(args []string) error {
	flags := flag.NewFlagSet("origin", flag.ContinueOnError)
	addr := flags.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	certPath := flags.String("cert", "", "PEM certificate chain")
	keyPath := flags.String("key", "", "PEM certificate private key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	key, err := evidenceKey()
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: *addr, Handler: originHandler(pair.Leaf, key),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 7 * time.Second,
		WriteTimeout: 7 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
			SessionTicketsDisabled: true, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
	}
	return server.ListenAndServeTLS("", "")
}

func gate(args []string) (int, error) {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	target := flags.String("url", "", "Staging HTTPS URL ending in "+evidencePath)
	policy := flags.String("policy", "strict", "strict or fallback")
	client := flags.String("client", "hybrid", "hybrid or classical TLS offer")
	route := flags.String("route", "direct", "direct or tunnel")
	certPath := flags.String("origin-cert", "", "Pinned origin leaf certificate in PEM")
	originName := flags.String("origin-name", "", "Expected origin SNI")
	edgeCA := flags.String("edge-ca", "", "Optional edge trust roots in PEM, replacing system roots")
	output := flags.String("output", "artifacts/https-gate.json", "JSON report file")
	summary := flags.String("summary", "artifacts/https-gate.md", "Markdown report file")
	if err := flags.Parse(args); err != nil {
		return 2, err
	}
	u, err := url.Parse(*target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != evidencePath || u.RawQuery != "" || u.Fragment != "" {
		return 2, errors.New("-url must be an HTTPS staging URL ending in " + evidencePath)
	}
	if (*policy != "strict" && *policy != "fallback") || (*client != "hybrid" && *client != "classical") ||
		(*route != "direct" && *route != "tunnel") {
		return 2, errors.New("invalid policy, client, or route")
	}
	certPEM, err := os.ReadFile(*certPath)
	if err != nil {
		return 2, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return 2, errors.New("origin leaf certificate is not PEM encoded")
	}
	origin, err := x509.ParseCertificate(block.Bytes)
	if err != nil || origin.VerifyHostname(*originName) != nil {
		return 2, errors.New("pinned origin certificate does not cover the expected name")
	}
	var roots *x509.CertPool
	if *edgeCA != "" {
		caPEM, err := os.ReadFile(*edgeCA)
		if err != nil {
			return 2, err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return 2, errors.New("edge CA file contains no PEM certificate")
		}
	}
	key, err := evidenceKey()
	if err != nil {
		return 2, err
	}
	r := check(checkConfig{
		URL: u, EdgeRoots: roots, Origin: origin, OriginName: *originName, Key: key,
		Policy: *policy, Client: *client, Route: *route,
	})
	jsonData, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return 2, err
	}
	jsonData = append(jsonData, '\n')
	if err := writeReport(*output, jsonData); err != nil {
		return 2, err
	}
	if err := writeReport(*summary, []byte(r.summary())); err != nil {
		return 2, err
	}
	os.Stdout.Write(jsonData)
	return statusCode(r.Verdict), nil
}

func statusCode(verdict string) int {
	switch verdict {
	case "pass":
		return 0
	case "fail":
		return 1
	default:
		return 2
	}
}

func writeReport(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func main() {
	code := 2
	var err error
	switch {
	case len(os.Args) < 2:
		err = errors.New("usage: https-gate origin|check|reference|cutover|operator-fixture|operator-template|operator-origin [flags]")
	case os.Args[1] == "origin":
		err = serve(os.Args[2:])
	case os.Args[1] == "check":
		code, err = gate(os.Args[2:])
	case os.Args[1] == "reference" && len(os.Args) == 2:
		err = reference()
		if err == nil {
			code = 0
		}
	case os.Args[1] == "operator-fixture":
		err = operatorFixture(os.Args[2:])
		if err == nil { code = 0 }
	case os.Args[1] == "operator-template":
		err = operatorTemplate(os.Args[2:])
		if err == nil { code = 0 }
	case os.Args[1] == "operator-origin":
		err = operatorOrigin(os.Args[2:])
	case os.Args[1] == "cutover":
		err = cutover(os.Args[2:])
		if err == nil {
			code = 0
		}
	default:
		err = errors.New("unknown https-gate command or invalid arguments")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}
