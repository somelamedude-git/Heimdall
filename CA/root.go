package CA

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"
)

type RootCA struct {
	PrivateKey  *ecdsa.PrivateKey
	Certificate *x509.Certificate
}

func NewRootCertificateTemplate() *x509.Certificate {
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(2026),
		Subject: pkix.Name{
			Organization:  []string{"Root cert"},
			Country:       []string{"India"},
			Province:      []string{},
			Locality:      []string{"Mohali"},
			StreetAddress: []string{"placeholder"},
			PostalCode:    []string{"140603"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}

	return ca
}

func KeyGenerator() (*rsa.PrivateKey, error) {
	caPrivKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}
	return caPrivKey, nil
}

func CreateCertificate() ([]byte, error) {
	caPrivKey, err := KeyGenerator()
	if err != nil {
		return nil, err
	}

	ca := NewRootCertificateTemplate()

	caBytes, err := x509.CreateCertificate(rand.Reader, ca, ca, &caPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return nil, err
	}

	return caBytes, nil
}

func PemEncode(caBytes []byte, certPrivKey *rsa.PrivateKey) (*bytes.Buffer, *bytes.Buffer) {
	certPem := new(bytes.Buffer)
	pem.Encode(certPem, &pem.Block{
		Type:  "Certificate",
		Bytes: caBytes,
	})

	certPrivKeyPem := new(bytes.Buffer)
	pem.Encode(certPrivKeyPem, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(certPrivKey),
	})

	return certPem, certPrivKeyPem
}
