package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

type referenceCase struct {
	ID, Policy, Client, Route string
	Upstream tls.CurveID
	Block bool
}

var referenceCases = []referenceCase{
	{"hybrid", "strict", "hybrid", "direct", tls.X25519MLKEM768, false},
	{"permitted-fallback", "fallback", "classical", "direct", tls.X25519, false},
	{"strict-classical-rejected", "strict", "classical", "direct", tls.X25519MLKEM768, false},
	{"http-access-blocked", "strict", "hybrid", "direct", tls.X25519MLKEM768, true},
	{"strict-classical-origin", "strict", "hybrid", "direct", tls.X25519, false},
	{"unobserved-tunnel-transit", "strict", "hybrid", "tunnel", tls.X25519MLKEM768, false},
}

type referenceObservation struct {
	ID string `json:"id"`
	Report report `json:"report"`
}

func referenceCredential(name string) (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, roots, nil
}

func referenceServer(handler http.Handler, pair tls.Certificate, groups []tls.CurveID) (string, func(), error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
			CurvePreferences: groups, SessionTicketsDisabled: true,
		},
	}
	go server.ServeTLS(listener, "", "")
	return "https://" + listener.Addr().String(), func() { server.Close() }, nil
}

func runReferenceCase(tc referenceCase, originURL, originName string, origin, edge tls.Certificate,
	originRoots, edgeRoots *x509.CertPool, key []byte) (report, error) {
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		ServerName: originName, RootCAs: originRoots, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tc.Upstream},
	}}
	defer transport.CloseIdleConnections()
	upstream := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	edgeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tc.Block {
			w.Header().Set("CF-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		result, err := upstream.Get(originURL + r.URL.RequestURI())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer result.Body.Close()
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(result.StatusCode)
		io.Copy(w, result.Body)
	})
	groups := []tls.CurveID{tls.X25519MLKEM768}
	if tc.Policy == "fallback" {
		groups = append(groups, tls.X25519)
	}
	edgeURL, closeEdge, err := referenceServer(edgeHandler, edge, groups)
	if err != nil {
		return report{}, err
	}
	defer closeEdge()
	target, err := url.Parse(edgeURL + evidencePath)
	if err != nil {
		return report{}, err
	}
	return check(checkConfig{URL: target, EdgeRoots: edgeRoots, Origin: origin.Leaf, OriginName: originName,
		Key: key, Policy: tc.Policy, Client: tc.Client, Route: tc.Route}), nil
}

func referenceReports() ([]referenceObservation, error) {
	const originName = "origin.trustspan.test"
	origin, originRoots, err := referenceCredential(originName)
	if err != nil {
		return nil, err
	}
	edge, edgeRoots, err := referenceCredential("edge.trustspan.test")
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	originURL, closeOrigin, err := referenceServer(originHandler(origin.Leaf, key), origin, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	if err != nil {
		return nil, err
	}
	defer closeOrigin()
	reports := make([]referenceObservation, 0, len(referenceCases))
	for _, tc := range referenceCases {
		result, err := runReferenceCase(tc, originURL, originName, origin, edge, originRoots, edgeRoots, key)
		if err != nil {
			return nil, err
		}
		reports = append(reports, referenceObservation{ID: tc.ID, Report: result})
	}
	return reports, nil
}

func reference() error {
	reports, err := referenceReports()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(reports)
}
