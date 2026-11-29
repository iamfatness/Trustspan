package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed envoy-image.txt
var envoyImage string

const envoyConfig = `{
  "admin": {"address":{"socket_address":{"address":"127.0.0.1","port_value":%d}}},
  "static_resources": {
    "listeners": [{
      "name":"gateway","address":{"socket_address":{"address":"127.0.0.1","port_value":%d}},
      "filter_chains":[{
        "transport_socket":{"name":"envoy.transport_sockets.tls","typed_config":{
          "@type":"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
          "common_tls_context":{
            "tls_params":{"tls_minimum_protocol_version":"TLSv1_3","tls_maximum_protocol_version":"TLSv1_3","ecdh_curves":["X25519MLKEM768"]},
            "tls_certificates":[{"certificate_chain":{"filename":"/fixture/gateway.pem"},"private_key":{"filename":"/fixture/gateway.key"}}]
          }
        }},
        "filters":[{"name":"envoy.filters.network.http_connection_manager","typed_config":{
          "@type":"type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
          "stat_prefix":"fixture","generate_request_id":false,
          "route_config":{"virtual_hosts":[{"name":"fixture","domains":["*"],"routes":[
            {"match":{"path":"/fixture"},"route":{"cluster":"origin","timeout":"3s","retry_policy":{"num_retries":0}}}
          ]}]},
          "local_reply_config":{"mappers":[{"filter":{"status_code_filter":{"comparison":{"op":"EQ","value":{"default_value":503,"runtime_key":"fixture.gateway_error"}}}},"status_code":502}]},
          "http_filters":[{"name":"envoy.filters.http.router","typed_config":{"@type":"type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}],
          "access_log":[{"name":"envoy.access_loggers.file","typed_config":{
            "@type":"type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog","path":"/fixture/access.jsonl",
            "log_format":{"json_format":{
              "attempt":"%%REQ(X-TRUSTSPAN-REQUEST)%%","version":"%%UPSTREAM_TLS_VERSION%%",
              "group":"%%UPSTREAM_TLS_GROUP%%","certificate":"%%UPSTREAM_PEER_CERT%%",
              "failure":"%%UPSTREAM_TRANSPORT_FAILURE_REASON%%"
            }}
          }}]
        }}]
      }]
    }],
    "clusters":[{
      "name":"origin","type":"STATIC","connect_timeout":"2s","max_requests_per_connection":1,
      "load_assignment":{"cluster_name":"origin","endpoints":[{"lb_endpoints":[
        {"endpoint":{"address":{"socket_address":{"address":"127.0.0.1","port_value":%s}}}}
      ]}]},
      "transport_socket":{"name":"envoy.transport_sockets.tls","typed_config":{
        "@type":"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext","sni":"origin.trustspan.test",
        "max_session_keys":0,
        "common_tls_context":{
          "tls_params":{"tls_minimum_protocol_version":"TLSv1_3","tls_maximum_protocol_version":"TLSv1_3","ecdh_curves":["X25519MLKEM768"]},
          "validation_context":{"trusted_ca":{"filename":"/fixture/roots.pem"},
            "match_typed_subject_alt_names":[{"san_type":"DNS","matcher":{"exact":"origin.trustspan.test"}}]}
        }
      }}
    }]
  }
}`

type envoyLog struct {
	Attempt string `json:"attempt"`
	Version string `json:"version"`
	Group string `json:"group"`
	Certificate string `json:"certificate"`
	Failure string `json:"failure"`
}

func envoyPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	return port, listener.Close()
}

func envoyStats(endpoint string, path string) ([]byte, error) {
	client := &http.Client{Timeout: time.Second}
	res, err := client.Get(endpoint + path)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Envoy admin returned %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 1024*1024))
}

func envoyCounters(admin string) (map[string]int, error) {
	data, err := envoyStats(admin, "/stats?format=json&filter=^cluster.origin.ssl.")
	if err != nil {
		return nil, err
	}
	var response struct {
		Stats []struct {
			Name  string
			Value int
		}
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return nil, err
	}
	values := make(map[string]int, len(response.Stats))
	for _, stat := range response.Stats {
		values[stat.Name] = stat.Value
	}
	return values, nil
}

func envoyAccess(path, attempt string) (envoyLog, error) {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return envoyLog{}, err
		}
		var match envoyLog
		for _, line := range bytes.Split(data, []byte("\n")) {
			var row envoyLog
			if json.Unmarshal(line, &row) == nil && row.Attempt == attempt {
				if match.Attempt != "" {
					return envoyLog{}, errors.New("duplicated Envoy access record")
				}
				match = row
			}
		}
		if match.Attempt != "" {
			return match, nil
		}
	}
	return envoyLog{}, nil
}

func (lab cutoverLab) envoyAttempt(origin, attempt, revision string, leaf *x509.Certificate, presented *atomic.Int32) (cutoverTLS, *cutoverUpstream, cutoverWorkload, error) {
	dir, err := os.MkdirTemp("", "trustspan-envoy-")
	if err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}
	defer os.RemoveAll(dir)
	write := func(name string, data []byte) error { return os.WriteFile(filepath.Join(dir, name), data, 0600) }
	adminPort, err := envoyPort()
	if err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}
	port, err := envoyPort()
	if err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}
	if adminPort == port {
		return cutoverTLS{}, nil, cutoverWorkload{}, errors.New("Envoy requires distinct listener ports")
	}
	_, originPort, err := net.SplitHostPort(strings.TrimPrefix(origin, "https://"))
	if err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}

	var roots []byte
	for _, role := range []string{"A", "B"} {
		if revision == "a-and-b" || strings.EqualFold(revision, role+"-only") {
			roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lab.roots[role].Raw})...)
		}
	}
	key, err := x509.MarshalPKCS8PrivateKey(lab.proxy.PrivateKey)
	if err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}
	files := map[string][]byte{
		"envoy.json":[]byte(fmt.Sprintf(envoyConfig, adminPort, port, originPort)),
		"gateway.pem":pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lab.proxy.Leaf.Raw}),
		"gateway.key":pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		"roots.pem":roots,
	}
	for name, data := range files {
		if err := write(name, data); err != nil {
			return cutoverTLS{}, nil, cutoverWorkload{}, err
		}
	}
	image := os.Getenv("TRUSTSPAN_ENVOY_IMAGE")
	if image == "" {
		image = strings.TrimSpace(envoyImage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20 * time.Second)
	defer cancel()
	name := "trustspan-" + attempt
	var output bytes.Buffer
	command := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull", "never",
		"--network", "host", "--name", name, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-v", dir+":/fixture",
		"--entrypoint", "/usr/local/bin/envoy", image, "-c", "/fixture/envoy.json",
		"--concurrency", "1", "--disable-hot-restart", "--file-flush-interval-msec", "25", "--log-level", "warning")
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait(); close(done) }()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 4 * time.Second)
		defer cancel()
		exec.CommandContext(cleanup, "docker", "rm", "-f", name).Run()
		command.Process.Kill()
		<-done
	}()
	admin := fmt.Sprintf("http://127.0.0.1:%d", adminPort)
	for {
		if _, err := envoyStats(admin, "/ready"); err == nil { break }
		select {
		case err := <-done:
			return cutoverTLS{}, nil, cutoverWorkload{}, fmt.Errorf("Envoy failed to start: %v: %s", err, output.String())
		case <-ctx.Done():
			return cutoverTLS{}, nil, cutoverWorkload{}, errors.New("Envoy readiness timed out")
		case <-time.After(60 * time.Millisecond):
		}
	}
	before, err := envoyCounters(admin)
	if err != nil {
		return cutoverTLS{}, nil, cutoverWorkload{}, err
	}

	start := time.Now()
	client, response, err := cutoverRequest(ctx, fmt.Sprintf("https://127.0.0.1:%d/fixture", port),
		attempt, "client", cutoverProxyName, lab.client, []tls.CurveID{tls.X25519MLKEM768}, nil, false)
	work := cutoverWorkload{Outcome: "no-response"}
	if err == nil {
		defer response.Body.Close()
		work.Status = response.StatusCode
		switch work.Status {
		case http.StatusOK:
			body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
			digest := sha256.Sum256(body)
			work.Receipt = response.Header.Get(cutoverChallenge) == attempt
			work.Bytes, work.Digest = len(body), hex.EncodeToString(digest[:])
			work.Outcome = "integrity-failed"
			if err == nil && work.Receipt && bytes.Equal(body, []byte(cutoverPayload)) {
				work.Outcome = "delivered"
			}
		case http.StatusBadGateway: work.Outcome = "gateway-error"
		case http.StatusForbidden: work.Outcome = "access-denied"
		default: work.Outcome = "unexpected-status"
		}
	}
	work.ElapsedMS = time.Since(start).Milliseconds()
	log, err := envoyAccess(filepath.Join(dir, "access.jsonl"), attempt)
	if err != nil {
		return client, nil, work, err
	}
	if log.Attempt == "" {
		return client, nil, work, nil
	}
	after, err := envoyCounters(admin)
	if err != nil {
		return client, nil, work, err
	}
	delta := func(name string) int { return after["cluster.origin.ssl."+name] - before["cluster.origin.ssl."+name] }
	seen := cutoverTLS{AttemptID: attempt, Source: "proxy", Identity: cutoverOriginName, Outcome: "unknown"}
	if delta("fail_verify_error") == 1 && strings.Contains(strings.ToUpper(log.Failure), "CERTIFICATE_VERIFY_FAILED") && presented.Load() == 1 {
		seen.Outcome = "untrusted-chain"
		seen.Leaf = fingerprint(leaf)
	}
	if delta("handshake") == 1 && delta("session_reused") == 0 && log.Group != "" && log.Group != "-" {
		unescaped, err := url.QueryUnescape(log.Certificate)
		peer, _ := pem.Decode([]byte(unescaped))
		if err == nil && peer != nil && bytes.Equal(peer.Bytes, leaf.Raw) &&
			(log.Version == "TLSv1.3" || log.Version == "TLS 1.3") {
			seen.Outcome, seen.Version, seen.Group, seen.Fresh = "verified", "TLSv1.3", log.Group, true
			seen.Leaf = fingerprint(leaf)
			chains, err := leaf.Verify(x509.VerifyOptions{DNSName:cutoverOriginName, Roots:lab.bundles[revision]})
			if err == nil && len(chains) == 1 {
				anchor := chains[0][len(chains[0])-1]
				for role, root := range lab.roots {
					if anchor.Equal(root) {
						seen.Anchor, seen.AnchorSHA = role, fingerprint(anchor)
					}
				}
			}
		}
	}
	return client, &cutoverUpstream{cutoverTLS:seen, Revision: revision}, work, nil
}

func envoyCutoverReports(fixture string) ([]cutoverObservation, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("the Envoy fixture requires a Linux Docker runner")
	}
	lab, err := newCutoverLab()
	if err != nil {
		return nil, err
	}
	rows := make([]cutoverObservation, 0, 8)
	for _, tc := range cutoverCases {
		if tc.classical || tc.id == "wrong-name" { continue }
		pair := lab.leaves[tc.leaf]
		var presented atomic.Int32
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		server := &http.Server{Handler: cutoverOrigin(tc.response), ReadHeaderTimeout: 3 * time.Second,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				SessionTicketsDisabled: true, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate,error) {
					presented.Add(1)
					return &pair, nil
				}}}
		go server.ServeTLS(listener, "", "")
		origin := "https://"+listener.Addr().String()
		nonce := func() string {
			var data [16]byte
			rand.Read(data[:])
			return hex.EncodeToString(data[:])
		}
		obs := cutoverObservation{ID: tc.id, Attempt: nonce(), Go: runtime.Version()}
		revision := tc.revision
		if tc.id == "cutover-b" && fixture == "stale-origin-trust" {
			revision = "a-only"
		}
		if tc.id == "cutover-b" && fixture == "approved-origin-trust" {
			var priorClient cutoverTLS
			var priorWorkload cutoverWorkload
			priorClient, obs.Prior, priorWorkload, err = lab.envoyAttempt(origin, nonce(), "a-only", pair.Leaf, &presented)
			if err == nil && (priorClient.Outcome != "verified" || priorWorkload.Outcome != "gateway-error" ||
				obs.Prior == nil || obs.Prior.Outcome != "untrusted-chain") {
				err = errors.New("the Envoy recovery rehearsal did not verify a stale upstream rejection")
			}
			presented.Store(0)
		}
		if err == nil {
			obs.Client, obs.Upstream, obs.Workload, err = lab.envoyAttempt(origin, obs.Attempt, revision, pair.Leaf, &presented)
		}
		server.Close()
		if err != nil {
			return nil, fmt.Errorf("Envoy %s: %w", tc.id, err)
		}
		if tc.id == "cutover-b" && fixture == "missing-upstream-evidence" {
			obs.Upstream = nil
		}
		rows = append(rows, obs)
	}
	return rows,nil
}
