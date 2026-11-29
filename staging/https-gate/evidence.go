package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const evidencePath = "/__trustspan/tls"
const hybridGroup = "X25519MLKEM768"
const classicalGroup = "X25519"

var probePattern = regexp.MustCompile("^[0-9a-f]{32}$")
var errOriginIdentity = errors.New("origin certificate or SNI did not match the pinned, currently valid identity")

type originEvidence struct {
	Probe			string // One random challenge per HTTP request.
	TLSVersion		uint16
	Group			string
	ServerName		string
	CertSHA256		string
	ObservedAt		time.Time
}

type envelope struct {
	Evidence	json.RawMessage		`json:"evidence"`
	MAC		string			`json:"mac"`
}

type hop struct {
	Group		string		`json:"keyExchangeGroup,omitempty"`
	CertSHA256	string		`json:"certificateSha256,omitempty"`
	ServerName	string		`json:"serverName,omitempty"`
	Subject		string		`json:"certificateSubject,omitempty"`
	Verdict		string		`json:"verdict"`
	Detail		string		`json:"detail"`
}

type report struct {
	SchemaVersion	int		`json:"schemaVersion"`
	RecordedAt	time.Time	`json:"recordedAt"`
	URL		string		`json:"url"`
	Probe		string		`json:"probe"`
	Policy		string		`json:"policy"`
	Client		string		`json:"client"`
	Route		string		`json:"route"`
	Verdict		string		`json:"verdict"`
	Edge		hop		`json:"clientToEdge"`
	Origin		hop		`json:"originTLS"`
	Transit		*hop		`json:"cdnTunnelTransit,omitempty"`
	HTTPStatus	int		`json:"httpStatus,omitempty"`
	HTTPOutcome	string		`json:"httpOutcome"`
	CFRay		string		`json:"cfRay,omitempty"`
	CFMitigated	string		`json:"cfMitigated,omitempty"`
	TLSError	string		`json:"connectionError,omitempty"`
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func signature(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("trustspan-origin-evidence-v1\n"))
	mac.Write(data)
	return mac.Sum(nil)
}

func originHandler(cert *x509.Certificate, evidenceKey []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != evidencePath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		probe := r.URL.Query().Get("probe")
		if !probePattern.MatchString(probe) || r.TLS == nil || r.TLS.DidResume {
			http.Error(w, "A fresh TLS connection and a valid challenge are required", http.StatusBadRequest)
			return
		}
		ev := originEvidence{
			Probe: probe, TLSVersion: r.TLS.Version, Group: r.TLS.CurveID.String(),
			ServerName: r.TLS.ServerName, CertSHA256: fingerprint(cert), ObservedAt: time.Now().UTC(),
		}
		data, err := json.Marshal(ev)
		if err != nil {
			http.Error(w, "Could not assemble TLS evidence", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(envelope{Evidence: data, MAC: hex.EncodeToString(signature(evidenceKey, data))})
	})
}

func verifyOrigin(data, key []byte, probe, name string, cert *x509.Certificate) (originEvidence, error) {
	var signed envelope
	var ev originEvidence
	if err := json.Unmarshal(data, &signed); err != nil {
		return ev, errors.New("response did not contain an origin evidence envelope")
	}
	proof, err := hex.DecodeString(signed.MAC)
	if err != nil || !hmac.Equal(proof, signature(key, signed.Evidence)) {
		return ev, errors.New("origin evidence authentication failed")
	}
	if err := json.Unmarshal(signed.Evidence, &ev); err != nil || ev.Probe != probe {
		return ev, errors.New("authenticated response did not match this request's challenge")
	}
	if age := time.Since(ev.ObservedAt); age < -time.Minute || age > 2*time.Minute {
		return ev, errors.New("authenticated origin observation is outside the freshness window")
	}
	if ev.CertSHA256 != fingerprint(cert) || ev.ServerName != name || cert.VerifyHostname(name) != nil ||
		ev.ObservedAt.Before(cert.NotBefore) || ev.ObservedAt.After(cert.NotAfter) {
		return ev, errOriginIdentity
	}
	return ev, nil
}

func evaluateGroup(version uint16, group, policy string) (string, string) {
	if group == "" || version == 0 || strings.HasPrefix(group, "CurveID(") {
		return "unknown", "The negotiated group or TLS version was unavailable"
	}
	if version != tls.VersionTLS13 {
		return "fail", "The connection used a TLS version outside policy"
	}
	switch {
	case group == hybridGroup:
		return "pass", "Hybrid key exchange observed"
	case group == classicalGroup && policy == "fallback":
		return "pass", "Classical X25519 fallback was explicitly permitted"
	default:
		return "fail", "The observed key exchange was outside policy"
	}
}

func finish(r report) report {
	r.Verdict = "unknown"
	if r.Edge.Verdict == "fail" || r.Origin.Verdict == "fail" {
		r.Verdict = "fail"
	} else if r.Edge.Verdict == "pass" && r.Origin.Verdict == "pass" && r.Transit == nil && r.HTTPOutcome == "delivered" {
		r.Verdict = "pass"
	}
	return r
}

func (r report) summary() string {
	rows := []struct {
		name string
		hop
	}{{"Client to edge", r.Edge}, {"Origin TLS", r.Origin}}
	if r.Transit != nil {
		rows = append(rows, struct {
			name string
			hop
		}{"Cloudflare to Tunnel connector", *r.Transit})
	}
	table := "| Hop | Group | Certificate SHA-256 | Verdict |\n| --- | --- | --- | --- |\n"
	for _, row := range rows {
		table += fmt.Sprintf("| %s | %s | %s | %s |\n", row.name, orUnknown(row.Group), orUnknown(row.CertSHA256), row.Verdict)
	}
	status := ""
	if r.HTTPStatus != 0 {
		status = fmt.Sprintf(" (HTTP %d)", r.HTTPStatus)
	}
	return fmt.Sprintf("# Trustspan HTTPS migration gate\n\n**%s** · %s policy · %s route\n\n%s\nHTTP outcome **%s**%s. Request ID %s.\n\n- Client to edge · %s\n- Origin TLS · %s\n",
		r.Verdict, r.Policy, r.Route, table, r.HTTPOutcome, status, r.Probe, r.Edge.Detail, r.Origin.Detail)
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
