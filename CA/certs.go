package ca

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
)

func (ca *RootCA) IssueCertificate(cert *x509.Certificate, certPublicKey ecdsa.PublicKey) ([]byte, error) {
	certBytes, err := x509.CreateCertificate(rand.Reader, cert, ca.Certificate, &certPublicKey, ca.PrivateKey)
	if err != nil {
		return nil, err
	}

	return certBytes, nil
}
