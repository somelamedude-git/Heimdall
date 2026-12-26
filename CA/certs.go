package ca

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"time"
)

type CertType int

const (
	ServerCert CertType = iota
	ClientCert
)

func NewLeafCertificateTemplate(
	commonName string,
	organisation string,
	certType CertType,
	dnsNames []string,
	ipAddresses []net.IP,
	validity time.Duration,
) (*x509.Certificate, error) {
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()

	var extKeyUsage []x509.ExtKeyUsage
	switch certType {
	case ServerCert:
		extKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case ClientCert:
		extKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{organisation},
		},
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
		NotBefore:   now.Add(-1 * time.Minute), // clock-skew guard
		NotAfter:    now.Add(validity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: extKeyUsage,
	}, nil
}

func (ca *RootCA) IssueCertificate(template *x509.Certificate, leafPublicKey *ecdsa.PublicKey) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, template, ca.Certificate, leafPublicKey, ca.PrivateKey)
}

func (ca *RootCA) IssueAndEncode(
	commonName string,
	organisation string,
	certType CertType,
	dnsNames []string,
	ipAddresses []net.IP,
	validity time.Duration,
) (certPEM []byte, keyPEM []byte, err error) {
	privKey, err := KeyGenerator()
	if err != nil {
		return nil, nil, err
	}

	template, err := NewLeafCertificateTemplate(commonName, organisation, certType, dnsNames, ipAddresses, validity)
	if err != nil {
		return nil, nil, err
	}

	certDER, err := ca.IssueCertificate(template, &privKey.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	certBuf, keyBuf, err := PemEncode(certDER, privKey)
	if err != nil {
		return nil, nil, err
	}

	return certBuf.Bytes(), keyBuf.Bytes(), nil
}
