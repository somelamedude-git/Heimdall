package tests

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ca "Heimdall/CA"
	"Heimdall/middleware"
)

// makeTestCerts generates a root CA, a server cert, and a client cert for
// middleware tests. All in-memory — nothing written to disk.
func makeTestCerts(t *testing.T) (rootPool *x509.CertPool, clientTLSCert tls.Certificate) {
	t.Helper()

	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}

	clientCertPEM, clientKeyPEM, err := root.IssueAndEncode(
		"test-client", "TestOrg", ca.ClientCert,
		nil, nil, time.Hour,
	)
	if err != nil {
		t.Fatalf("IssueAndEncode client: %v", err)
	}

	clientTLSCert, err = tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	rootPool = x509.NewCertPool()
	rootPool.AppendCertsFromPEM(root.CertificatePEM.Bytes())
	return
}

// makeTLSRequest builds an *http.Request whose TLS field is populated with a
// verified chain, simulating what the Go TLS stack sets after a successful
// mTLS handshake.
func makeTLSRequest(t *testing.T, clientTLSCert tls.Certificate, rootPool *x509.CertPool) *http.Request {
	t.Helper()

	leaf, err := x509.ParseCertificate(clientTLSCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	// Build a verified chain as the TLS stack would.
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:     rootPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatalf("verify client cert: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/get/test", nil)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   chains,
	}
	return req
}

// =============================================================================
// IdentityMiddleware — happy path
// =============================================================================

func TestIdentityMiddleware_PopulatesContextWithIdentity(t *testing.T) {
	rootPool, clientCert := makeTestCerts(t)
	req := makeTLSRequest(t, clientCert, rootPool)

	var capturedCN string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := middleware.IdentityFromContext(r.Context())
		if !ok {
			t.Error("identity not found in context")
			return
		}
		capturedCN = id.CommonName
	})

	w := httptest.NewRecorder()
	middleware.IdentityMiddleware(inner).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if capturedCN != "test-client" {
		t.Errorf("expected CommonName %q, got %q", "test-client", capturedCN)
	}
}

func TestIdentityMiddleware_SetsCorrectDNSNames(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, keyPEM, _ := root.IssueAndEncode(
		"named-client", "TestOrg", ca.ClientCert,
		[]string{"client.local"}, nil, time.Hour,
	)
	clientCert, _ := tls.X509KeyPair(certPEM, keyPEM)

	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(root.CertificatePEM.Bytes())
	req := makeTLSRequest(t, clientCert, rootPool)

	var capturedDNS []string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := middleware.IdentityFromContext(r.Context())
		capturedDNS = id.DNSNames
	})
	middleware.IdentityMiddleware(inner).ServeHTTP(httptest.NewRecorder(), req)

	if len(capturedDNS) == 0 || capturedDNS[0] != "client.local" {
		t.Errorf("expected DNS name client.local, got %v", capturedDNS)
	}
}

func TestIdentityMiddleware_SetsNotBeforeAndNotAfter(t *testing.T) {
	rootPool, clientCert := makeTestCerts(t)
	req := makeTLSRequest(t, clientCert, rootPool)

	var id middleware.Identity
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ = middleware.IdentityFromContext(r.Context())
	})
	middleware.IdentityMiddleware(inner).ServeHTTP(httptest.NewRecorder(), req)

	if id.NotBefore.IsZero() {
		t.Error("NotBefore is zero")
	}
	if id.NotAfter.IsZero() {
		t.Error("NotAfter is zero")
	}
	if !id.NotBefore.Before(id.NotAfter) {
		t.Error("NotBefore is not before NotAfter")
	}
}

// =============================================================================
// IdentityMiddleware — rejection cases
// =============================================================================

func TestIdentityMiddleware_NoTLS_Returns401(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/get/test", nil)
	// req.TLS is nil — simulates a plain HTTP connection
	w := httptest.NewRecorder()
	middleware.IdentityMiddleware(inner).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for non-TLS request, got %d", w.Code)
	}
}

func TestIdentityMiddleware_NoPeerCertificates_Returns401(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "/get/test", nil)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{}, // empty — no client cert
	}
	w := httptest.NewRecorder()
	middleware.IdentityMiddleware(inner).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for missing client cert, got %d", w.Code)
	}
}

func TestIdentityMiddleware_InnerHandlerReceivesOriginalPath(t *testing.T) {
	rootPool, clientCert := makeTestCerts(t)
	req := makeTLSRequest(t, clientCert, rootPool)
	req.URL.Path = "/get/my-secret"

	var gotPath string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
	})
	middleware.IdentityMiddleware(inner).ServeHTTP(httptest.NewRecorder(), req)

	if gotPath != "/get/my-secret" {
		t.Errorf("expected path /get/my-secret, got %s", gotPath)
	}
}

// =============================================================================
// CA + mTLS integration: full TLS handshake using httptest.NewTLSServer
// =============================================================================

func TestMTLS_ValidClientCertAccepted(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}

	// Issue server cert
	serverCertPEM, serverKeyPEM, err := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"127.0.0.1", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")},
		time.Hour,
	)
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	serverTLSCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("server X509KeyPair: %v", err)
	}

	// Issue client cert
	clientCertPEM, clientKeyPEM, err := root.IssueAndEncode(
		"test-client", "TestOrg", ca.ClientCert,
		nil, nil, time.Hour,
	)
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}
	clientTLSCert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		t.Fatalf("client X509KeyPair: %v", err)
	}

	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(root.CertificatePEM.Bytes())

	// Start a TLS server that requires client certs.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewUnstartedServer(middleware.IdentityMiddleware(handler))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    rootPool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	// Client with valid cert.
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{clientTLSCert},
				RootCAs:      rootPool,
			},
		},
	}
	resp, err := client.Get(srv.URL + "/get/test")
	if err != nil {
		t.Fatalf("request with valid client cert failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
}

func TestMTLS_NoClientCertRejected(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")

	serverCertPEM, serverKeyPEM, _ := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"127.0.0.1", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")},
		time.Hour,
	)
	serverTLSCert, _ := tls.X509KeyPair(serverCertPEM, serverKeyPEM)

	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(root.CertificatePEM.Bytes())

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    rootPool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	// Client with no client cert — handshake must fail.
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: rootPool,
				// No Certificates field — client presents nothing
			},
		},
	}
	_, err := client.Get(srv.URL + "/get/test")
	if err == nil {
		t.Fatal("expected TLS handshake to fail without client cert, but request succeeded")
	}
}

func TestMTLS_WrongCACertRejected(t *testing.T) {
	root1, _ := ca.CreateRootCA("OrgA", "US", "", "", "", "")
	root2, _ := ca.CreateRootCA("OrgB", "US", "", "", "", "")

	serverCertPEM, serverKeyPEM, _ := root1.IssueAndEncode(
		"test-server", "OrgA", ca.ServerCert,
		[]string{"127.0.0.1", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")},
		time.Hour,
	)
	serverTLSCert, _ := tls.X509KeyPair(serverCertPEM, serverKeyPEM)

	root1Pool := x509.NewCertPool()
	root1Pool.AppendCertsFromPEM(root1.CertificatePEM.Bytes())

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    root1Pool, // server trusts root1 only
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	// Client cert issued by root2 — server must reject it.
	clientCertPEM, clientKeyPEM, _ := root2.IssueAndEncode(
		"test-client", "OrgB", ca.ClientCert, nil, nil, time.Hour,
	)
	clientTLSCert, _ := tls.X509KeyPair(clientCertPEM, clientKeyPEM)

	root2Pool := x509.NewCertPool()
	root2Pool.AppendCertsFromPEM(root2.CertificatePEM.Bytes())

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{clientTLSCert},
				RootCAs:      root2Pool,
			},
		},
	}
	_, err := client.Get(srv.URL + "/get/test")
	if err == nil {
		t.Fatal("expected TLS handshake to fail with cert from wrong CA")
	}
}
