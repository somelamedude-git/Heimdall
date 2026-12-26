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

// Creating a certificate template

func NewRootCertificateTemplate(organisation string, country string, StreetAddress string, postalCode string, locality string, province string) *x509.Certificate {
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(2026),
		Subject: pkix.Name{
			Organization:  []string{organisation},
			Country:       []string{country},
			Province:      []string{province},
			Locality:      []string{locality},
			StreetAddress: []string{StreetAddress},
			PostalCode:    []string{postalCode},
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

// 

func CreateCertificate(organisation string, country string, StreetAddress string, postalCode string, locality string, province string) (*RootCA, error) {
	caPrivKey, err := KeyGenerator()
	if err != nil {
		return nil, err
	}

	caTemplate := NewRootCertificateTemplate(organisation, country, StreetAddress, postalCode, locality, province)

	caBytes, err := x509.CreateCertificate(
		rand.Reader,
		caTemplate,
		caTemplate,
		&caPrivKey.PublicKey,
		caPrivKey,
	)
	if err != nil {
		return nil, err
	}

	certificate, err := x509.ParseCertificate(caBytes)
	if err != nil {
		return nil, err
	}

	certPEM, keyPEM, err := PemEncode(caBytes, caPrivKey)
	if err != nil {
		return nil, err
	}

	return &RootCA{
		PrivateKey:     caPrivKey,
		Certificate:    certificate,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
	}, nil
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

func (ca *RootCA) SaveToDisk() error {
	certPem, keyPem, err := PemEncode(ca.Certificate.Raw, ca.PrivateKey)

	if err != nil {
		return err
	}

	if err := os.WriteFile("rootCA.pem", certPem.Bytes(), 0664); err != nil {
		return err
	}

	if err := os.WriteFile("rootCA-key.pem", keyPem.Bytes(), 0600); err != nil {
		return err
	}
	return nil
}
