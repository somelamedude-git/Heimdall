package tests

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	ca "Heimdall/CA"
)

// parsePEMCert decodes the first PEM block and parses it as an X.509 certificate.
func parsePEMCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("failed to decode PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

// =============================================================================
// RootCA creation
// =============================================================================

func TestCreateRootCA_ReturnsValidCA(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "NYC", "NY")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	if root.Certificate == nil {
		t.Fatal("Certificate is nil")
	}
	if root.PrivateKey == nil {
		t.Fatal("PrivateKey is nil")
	}
	if root.CertificatePEM.Len() == 0 {
		t.Fatal("CertificatePEM is empty")
	}
	if root.PrivateKeyPEM.Len() == 0 {
		t.Fatal("PrivateKeyPEM is empty")
	}
}

func TestCreateRootCA_IsSelfSigned(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	if root.Certificate.Subject.String() != root.Certificate.Issuer.String() {
		t.Errorf("expected Subject == Issuer for self-signed CA\nSubject: %s\nIssuer:  %s",
			root.Certificate.Subject, root.Certificate.Issuer)
	}
}

func TestCreateRootCA_IsCAFlag(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	if !root.Certificate.IsCA {
		t.Fatal("expected IsCA to be true")
	}
	if !root.Certificate.BasicConstraintsValid {
		t.Fatal("expected BasicConstraintsValid to be true")
	}
}

func TestCreateRootCA_KeyUsage(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	want := x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if root.Certificate.KeyUsage&want != want {
		t.Errorf("missing required KeyUsage bits: got %v", root.Certificate.KeyUsage)
	}
}

func TestCreateRootCA_NotBeforeIsInPast(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	if !root.Certificate.NotBefore.Before(time.Now()) {
		t.Errorf("expected NotBefore to be in the past (clock-skew guard), got %v", root.Certificate.NotBefore)
	}
}

func TestCreateRootCA_NotAfterIsTenYears(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	expectedExpiry := time.Now().AddDate(10, 0, 0)
	diff := root.Certificate.NotAfter.Sub(expectedExpiry)
	if diff > time.Minute || diff < -time.Minute {
		t.Errorf("expected ~10 year expiry, got NotAfter=%v", root.Certificate.NotAfter)
	}
}

func TestCreateRootCA_RandomSerial(t *testing.T) {
	root1, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	root2, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if root1.Certificate.SerialNumber.Cmp(root2.Certificate.SerialNumber) == 0 {
		t.Fatal("two root CAs produced identical serial numbers")
	}
}

func TestCreateRootCA_UsesECDSAP256(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	ecKey, ok := root.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected ECDSA public key")
	}
	if ecKey.Curve.Params().Name != "P-256" {
		t.Errorf("expected P-256, got %s", ecKey.Curve.Params().Name)
	}
}

func TestCreateRootCA_PEMRoundTrip(t *testing.T) {
	root, err := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root.CertificatePEM.Bytes()) {
		t.Fatal("failed to parse CertificatePEM into cert pool")
	}
}

// =============================================================================
// Leaf certificate issuance
// =============================================================================

func TestIssueAndEncode_ServerCert(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, keyPEM, err := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")},
		365*24*time.Hour,
	)
	if err != nil {
		t.Fatalf("IssueAndEncode server: %v", err)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("empty PEM output")
	}
}

func TestIssueAndEncode_ClientCert(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, keyPEM, err := root.IssueAndEncode(
		"test-client", "TestOrg", ca.ClientCert,
		nil, nil, 365*24*time.Hour,
	)
	if err != nil {
		t.Fatalf("IssueAndEncode client: %v", err)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("empty PEM output")
	}
}

func TestIssueAndEncode_ServerCert_HasServerAuthUsage(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"localhost"}, nil, 365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)
	for _, u := range cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth {
			return
		}
	}
	t.Fatal("server cert missing ExtKeyUsageServerAuth")
}

func TestIssueAndEncode_ClientCert_HasClientAuthUsage(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode(
		"test-client", "TestOrg", ca.ClientCert,
		nil, nil, 365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)
	for _, u := range cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			return
		}
	}
	t.Fatal("client cert missing ExtKeyUsageClientAuth")
}

func TestIssueAndEncode_ServerCert_HasSANs(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")},
		365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)
	if len(cert.DNSNames) == 0 || cert.DNSNames[0] != "localhost" {
		t.Errorf("expected DNS SAN localhost, got %v", cert.DNSNames)
	}
	if len(cert.IPAddresses) == 0 {
		t.Fatal("expected IP SAN 127.0.0.1")
	}
}

func TestIssueAndEncode_LeafIsNotCA(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"localhost"}, nil, 365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)
	if cert.IsCA {
		t.Fatal("leaf certificate must not have IsCA=true")
	}
}

func TestIssueAndEncode_ServerCertVerifiesAgainstRoot(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode(
		"test-server", "TestOrg", ca.ServerCert,
		[]string{"localhost"}, nil, 365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(root.CertificatePEM.Bytes())

	_, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		t.Fatalf("server cert chain verification failed: %v", err)
	}
}

func TestIssueAndEncode_ClientCertVerifiesAgainstRoot(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode(
		"test-client", "TestOrg", ca.ClientCert,
		nil, nil, 365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(root.CertificatePEM.Bytes())

	_, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatalf("client cert chain verification failed: %v", err)
	}
}

func TestIssueAndEncode_RandomSerialPerLeaf(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM1, _, _ := root.IssueAndEncode("a", "TestOrg", ca.ServerCert, nil, nil, time.Hour)
	certPEM2, _, _ := root.IssueAndEncode("b", "TestOrg", ca.ServerCert, nil, nil, time.Hour)
	c1 := parsePEMCert(t, certPEM1)
	c2 := parsePEMCert(t, certPEM2)
	if c1.SerialNumber.Cmp(c2.SerialNumber) == 0 {
		t.Fatal("two leaf certs have identical serial numbers")
	}
}

func TestIssueAndEncode_ForeignCertDoesNotVerify(t *testing.T) {
	root1, _ := ca.CreateRootCA("OrgA", "US", "", "", "", "")
	root2, _ := ca.CreateRootCA("OrgB", "US", "", "", "", "")

	certPEM, _, _ := root2.IssueAndEncode(
		"test-server", "OrgB", ca.ServerCert,
		[]string{"localhost"}, nil, 365*24*time.Hour,
	)
	cert := parsePEMCert(t, certPEM)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(root1.CertificatePEM.Bytes())

	_, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err == nil {
		t.Fatal("expected verification to fail for cert issued by a different CA")
	}
}

func TestIssueAndEncode_NotBeforeIsInPast(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	certPEM, _, _ := root.IssueAndEncode("s", "TestOrg", ca.ServerCert, nil, nil, time.Hour)
	cert := parsePEMCert(t, certPEM)
	if !cert.NotBefore.Before(time.Now()) {
		t.Errorf("expected NotBefore in past (clock-skew guard), got %v", cert.NotBefore)
	}
}

// =============================================================================
// SaveToDisk
// =============================================================================

func TestSaveToDisk_WritesFiles(t *testing.T) {
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err := root.SaveToDisk(); err != nil {
		t.Fatalf("SaveToDisk: %v", err)
	}
	defer os.Remove("rootCA.pem")
	defer os.Remove("rootCA-key.pem")

	for _, name := range []string{"rootCA.pem", "rootCA-key.pem"} {
		info, err := os.Stat(name)
		if err != nil {
			t.Errorf("%s not found after SaveToDisk: %v", name, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("%s is empty", name)
		}
	}
}

func TestSaveToDisk_KeyFileIsRestrictedPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce Unix file permission bits")
	}
	root, _ := ca.CreateRootCA("TestOrg", "US", "", "", "", "")
	if err := root.SaveToDisk(); err != nil {
		t.Fatalf("SaveToDisk: %v", err)
	}
	defer os.Remove("rootCA.pem")
	defer os.Remove("rootCA-key.pem")

	info, err := os.Stat("rootCA-key.pem")
	if err != nil {
		t.Fatalf("stat rootCA-key.pem: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("expected 0600 permissions on key file, got %v", info.Mode().Perm())
	}
}
