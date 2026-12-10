package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func operatorFixture(args []string) error {
	flags := flag.NewFlagSet("operator-fixture", flag.ContinueOnError)
	output := flags.String("output", "", "private fixture directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *output == "" || flags.NArg() != 0 {
		return errors.New("operator-fixture needs an output directory")
	}
	if err := os.MkdirAll(*output, 0700); err != nil {
		return err
	}
	lab, err := newCutoverLab()
	if err != nil {
		return err
	}
	write := func(name string, block *pem.Block) error {
		return os.WriteFile(filepath.Join(*output, name), pem.EncodeToMemory(block), 0600)
	}
	pair := func(name string, material tls.Certificate) error {
		key, err := x509.MarshalPKCS8PrivateKey(material.PrivateKey)
		if err != nil {
			return err
		}
		if err = write(name+".pem", &pem.Block{Type: "CERTIFICATE", Bytes: material.Leaf.Raw}); err != nil {
			return err
		}
		return write(name+".key", &pem.Block{Type: "PRIVATE KEY", Bytes: key})
	}
	if err := pair("gateway", lab.proxy); err != nil {
		return err
	}
	for _, root := range []string{"A", "B"} {
		role := strings.ToLower(root)
		if err := pair("origin-"+role, lab.leaves[root]); err != nil {
			return err
		}
		if err := write("root-"+role+".pem", &pem.Block{Type: "CERTIFICATE", Bytes: lab.roots[root].Raw}); err != nil {
			return err
		}
	}
	return nil
}

func operatorOrigin(args []string) error {
	flags := flag.NewFlagSet("operator-origin", flag.ContinueOnError)
	addr := flags.String("listen", ":8443", "fixture listener")
	cert := flags.String("cert", "", "origin certificate")
	key := flags.String("key", "", "origin key")
	checkout := flags.Bool("checkout-ledger", false, "enable the staged order ledger")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments to operator-origin")
	}
	var handler http.Handler = cutoverOrigin("normal")
	if *checkout {
		mux := http.NewServeMux()
		mux.Handle("/fixture", handler)
		mux.Handle("/checkout/{order}", checkoutLedger())
		handler = mux
	}
	server := http.Server{
		Addr: *addr, Handler: handler, ReadHeaderTimeout: 4 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			SessionTicketsDisabled: true, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
	}
	// Each signed observation requires a new upstream handshake, including after rollback.
	server.SetKeepAlivesEnabled(false)
	return server.ListenAndServeTLS(*cert, *key)
}

func checkoutLedger() http.Handler {
	var orders sync.Map
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order := r.PathValue("order")
		if decoded, err := hex.DecodeString(order); err != nil || len(decoded) != sha256.Size {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodPost:
			orders.Store(order, struct{}{})
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			if _, exists := orders.Load(order); !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			json.NewEncoder(w).Encode(map[string]string{"order": order, "status": "recorded"})
		default:
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func operatorTemplate(args []string) error {
	flags := flag.NewFlagSet("operator-template", flag.ContinueOnError)
	ca := flags.String("ca", "", "origin CA PEM")
	origin := flags.String("origin", "", "origin service DNS name")
	digestOnly := flags.Bool("revision", false, "print the scoped revision")
	checkout := flags.Bool("checkout-ledger", false, "route staged order requests")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *origin == "" || *ca == "" {
		return errors.New("operator-template needs an origin DNS name and CA")
	}
	root, err := os.ReadFile(*ca)
	if err != nil {
		return err
	}
	if *digestOnly {
		revision := sha256.Sum256([]byte(*origin + "\n8443\n" + string(root)))
		fmt.Println(hex.EncodeToString(revision[:]))
		return nil
	}
	// The operator layout keeps the framing and log fields of the controlled fixture.
	rendered := fmt.Sprintf(envoyConfig, 9901, 8444, "8443")
	var config map[string]any
	if err := json.Unmarshal([]byte(rendered), &config); err != nil {
		return err
	}
	admin := config["admin"].(map[string]any)
	admin["address"].(map[string]any)["socket_address"].(map[string]any)["address"] = "0.0.0.0"
	resource := config["static_resources"].(map[string]any)
	listener := resource["listeners"].([]any)[0].(map[string]any)
	listener["address"].(map[string]any)["socket_address"].(map[string]any)["address"] = "0.0.0.0"
	chain := listener["filter_chains"].([]any)[0].(map[string]any)
	manager := chain["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	if *checkout {
		host := manager["route_config"].(map[string]any)["virtual_hosts"].([]any)[0].(map[string]any)
		host["routes"] = append(host["routes"].([]any), map[string]any{
			"match": map[string]any{"prefix": "/checkout/"},
			"route": map[string]any{"cluster": "origin", "timeout": "3s"},
		})
	}
	log := manager["access_log"].([]any)[0].(map[string]any)
	log["name"] = "envoy.access_loggers.stdout"
	format := log["typed_config"].(map[string]any)["log_format"]
	log["typed_config"] = map[string]any{
		"@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
		"log_format": format,
	}
	cluster := resource["clusters"].([]any)[0].(map[string]any)
	cluster["type"] = "STRICT_DNS"
	cluster["dns_lookup_family"] = "V4_ONLY"
	assignment := cluster["load_assignment"].(map[string]any)
	endpoints := assignment["endpoints"].([]any)[0].(map[string]any)["lb_endpoints"].([]any)
	endpoint := endpoints[0].(map[string]any)["endpoint"].(map[string]any)
	endpoint["address"].(map[string]any)["socket_address"].(map[string]any)["address"] = *origin
	tlsConfig := cluster["transport_socket"].(map[string]any)["typed_config"].(map[string]any)
	context := tlsConfig["common_tls_context"].(map[string]any)["validation_context"].(map[string]any)
	context["trusted_ca"] = map[string]any{"inline_string": string(root)}
	return json.NewEncoder(os.Stdout).Encode(config)
}
