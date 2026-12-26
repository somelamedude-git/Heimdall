package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"time"
)

type RootCA struct {
	PrivateKey     *ecdsa.PrivateKey
	Certificate    *x509.Certificate
	CertificatePEM *bytes.Buffer
	PrivateKeyPEM  *bytes.Buffer
}

func randSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return serial, nil
}

func NewRootCertificateTemplate(organisation, country, streetAddress, postalCode, locality, province string) (*x509.Certificate, error) {
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()

	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization:  []string{organisation},
			Country:       []string{country},
			Province:      []string{province},
			Locality:      []string{locality},
			StreetAddress: []string{streetAddress},
			PostalCode:    []string{postalCode},
		},
		NotBefore: now.Add(-1 * time.Minute), // clock-skew guard
		NotAfter:  now.AddDate(10, 0, 0),
		IsCA:      true,
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}, nil
}

func KeyGenerator() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func CreateRootCA(organisation, country, streetAddress, postalCode, locality, province string) (*RootCA, error) {
	privKey, err := KeyGenerator()
	if err != nil {
		return nil, err
	}

	template, err := NewRootCertificateTemplate(organisation, country, streetAddress, postalCode, locality, province)
	if err != nil {
		return nil, err
	}

	caBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, err
	}

	certificate, err := x509.ParseCertificate(caBytes)
	if err != nil {
		return nil, err
	}

	certPEM, keyPEM, err := PemEncode(caBytes, privKey)
	if err != nil {
		return nil, err
	}

	return &RootCA{
		PrivateKey:     privKey,
		Certificate:    certificate,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
	}, nil
}

func PemEncode(certDER []byte, privKey *ecdsa.PrivateKey) (*bytes.Buffer, *bytes.Buffer, error) {
	certPEM := new(bytes.Buffer)
	if err := pem.Encode(certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		return nil, nil, err
	}

	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, nil, err
	}

	keyPEM := new(bytes.Buffer)
	if err := pem.Encode(keyPEM, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return nil, nil, err
	}

	return certPEM, keyPEM, nil
}

func (ca *RootCA) SaveToDisk() error {
	certPEM, keyPEM, err := PemEncode(ca.Certificate.Raw, ca.PrivateKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile("rootCA.pem", certPEM.Bytes(), 0644); err != nil {
		return err
	}
	return os.WriteFile("rootCA-key.pem", keyPEM.Bytes(), 0600)
}
