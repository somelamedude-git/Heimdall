// CA/cmd/main.go
//
// Generates the root CA and issues server + client certificates for local
// mTLS. All files are written to the project root (one directory up).
//
// Usage:
//   go run ./CA/cmd
//
// Output files (written to the project root):
//   rootCA.pem        — root CA certificate (add to trust stores / TLS config)
//   rootCA-key.pem    — root CA private key  (keep secret, used only for signing)
//   cert.pem          — server certificate   (loaded by ListenAndServeTLS)
//   key.pem           — server private key   (loaded by ListenAndServeTLS)
//   client-cert.pem   — client certificate   (presented by HTTP clients)
//   client-key.pem    — client private key   (used by HTTP clients)
//
// Re-run any time you need to rotate certificates. The server and client must
// both be restarted after rotation.

package main

import (
	ca "Heimdall/CA"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

func main() {
	// Write all files relative to the project root (parent of CA/cmd).
	_, thisFile, _, _ := runtime.Caller(0)
	projectRoot := filepath.Join(filepath.Dir(thisFile), "..", "..")

	// --- Root CA ---
	root, err := ca.CreateRootCA(
		"Heimdall",   // organisation
		"US",         // country
		"",           // street address
		"",           // postal code
		"",           // locality
		"",           // province
	)
	if err != nil {
		log.Fatalf("create root CA: %v", err)
	}

	write(projectRoot, "rootCA.pem", root.CertificatePEM.Bytes(), 0644)
	write(projectRoot, "rootCA-key.pem", root.PrivateKeyPEM.Bytes(), 0600)
	log.Println("wrote rootCA.pem and rootCA-key.pem")

	// --- Server certificate ---
	// SANs: localhost + 127.0.0.1 cover all local connections.
	serverCert, serverKey, err := root.IssueAndEncode(
		"heimdall-server",
		"Heimdall",
		ca.ServerCert,
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		2*365*24*time.Hour, // 2 years
	)
	if err != nil {
		log.Fatalf("issue server cert: %v", err)
	}

	write(projectRoot, "cert.pem", serverCert, 0644)
	write(projectRoot, "key.pem", serverKey, 0600)
	log.Println("wrote cert.pem and key.pem")

	// --- Client certificate ---
	clientCert, clientKey, err := root.IssueAndEncode(
		"heimdall-client",
		"Heimdall",
		ca.ClientCert,
		nil, // client certs don't need SANs for mTLS
		nil,
		2*365*24*time.Hour,
	)
	if err != nil {
		log.Fatalf("issue client cert: %v", err)
	}

	write(projectRoot, "client-cert.pem", clientCert, 0644)
	write(projectRoot, "client-key.pem", clientKey, 0600)
	log.Println("wrote client-cert.pem and client-key.pem")

	log.Println("done — restart the server to pick up the new certificates")
}

func write(dir, name string, data []byte, perm os.FileMode) {
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, perm); err != nil {
		log.Fatalf("write %s: %v", path, err)
	}
}
