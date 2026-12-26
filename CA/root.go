package CA

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
			Country:       []string{"IN"},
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

func KeyGenerator() (*ecdsa.PrivateKey, error) {
	caPrivKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

func PemEncode(caBytes []byte, certPrivKey *ecdsa.PrivateKey) (*bytes.Buffer, *bytes.Buffer, error) {
	certPem := new(bytes.Buffer)
	err := pem.Encode(certPem, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caBytes,
	})
	if err != nil {
		return nil, nil, err
	}

	certPrivKeyPem := new(bytes.Buffer)
	keyBytes, err := x509.MarshalECPrivateKey(certPrivKey)
	if err != nil {
		return nil, nil, err
	}

	err = pem.Encode(certPrivKeyPem, &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})
	if err != nil {
		return nil, nil, err
	}

	return certPem, certPrivKeyPem, nil
}
