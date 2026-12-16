package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// NewServerTLSConfig builds a mutual TLS 1.3 server configuration enforcing
// hybrid post-quantum key exchange (X25519MLKEM768) and verified client certs.
func NewServerTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	cert, caPool, err := loadCertAndCA(caPath, certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("server TLS config: %w", err)
	}

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        caPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}, nil
}

// NewClientTLSConfig builds a mutual TLS 1.3 client configuration enforcing
// hybrid post-quantum key exchange (X25519MLKEM768), presenting the client
// certificate, and verifying the server against the given CA bundle.
func NewClientTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	cert, caPool, err := loadCertAndCA(caPath, certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("client TLS config: %w", err)
	}

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
		RootCAs:          caPool,
	}, nil
}

func loadCertAndCA(caPath, certPath, keyPath string) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load keypair (%s, %s): %w", certPath, keyPath, err)
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("read CA certificate %s: %w", caPath, err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, fmt.Errorf("parse CA certificate %s: no valid certificates found", caPath)
	}

	return cert, caPool, nil
}
