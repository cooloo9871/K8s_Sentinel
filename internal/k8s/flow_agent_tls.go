package k8s

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The flow agents run on the host network, where a NetworkPolicy cannot tell
// them from anything else on a node. So the collector port asks every caller
// for a certificate, and the only ones it accepts are signed by an authority
// Sentinel makes for itself and shares with nobody but the agents.
const (
	// The authority and the collector's certificate. Sentinel's alone.
	flowTLSSecret = "sentinel-flow-tls"
	// What the agents mount: the authority's certificate, and the one
	// certificate every agent presents. Not the authority's key.
	FlowAgentTLSSecret = "sentinel-flow-agent-tls"

	flowCertLifetime = 10 * 365 * 24 * time.Hour
)

func newFlowKeyPair(tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(flowCertLifetime)
	if parent == nil { // self-signed: the authority itself
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

// newFlowAuthority makes the authority and the collector's certificate, as the
// data of the Secret that keeps them. serverName is what the agents dial.
func newFlowAuthority(serverName string) (map[string][]byte, error) {
	caCert, caKey, err := newFlowKeyPair(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "sentinel-flow-ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, nil)
	if err != nil {
		return nil, err
	}
	ca, key, err := parseFlowAuthority(caCert, caKey)
	if err != nil {
		return nil, err
	}
	cert, certKey, err := newFlowKeyPair(&x509.Certificate{
		Subject:     pkix.Name{CommonName: serverName},
		DNSNames:    []string{serverName, serverName + ".cluster.local"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, key)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"ca.crt": caCert, "ca.key": caKey, "tls.crt": cert, "tls.key": certKey}, nil
}

func parseFlowAuthority(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, nil, fmt.Errorf("the flow authority is not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// flowServerTLS returns what the collector port serves with, making the
// authority on first use and keeping it in a Secret so that a restart of
// Sentinel does not leave every agent holding a certificate nothing accepts.
// It also puts the agents' certificate where they mount it.
func (s *Store) flowServerTLS(ctx context.Context, ownNs string) (*tls.Config, error) {
	secrets := s.typed.CoreV1().Secrets(ownNs)
	sec, err := secrets.Get(ctx, flowTLSSecret, metav1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		data, genErr := newFlowAuthority("sentinel-flows." + ownNs + ".svc")
		if genErr != nil {
			return nil, fmt.Errorf("make the flow authority: %w", genErr)
		}
		sec, err = secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: flowTLSSecret, Namespace: ownNs},
			Data:       data,
		}, metav1.CreateOptions{})
	}
	if err != nil {
		return nil, fmt.Errorf("secret %s/%s: %w", ownNs, flowTLSSecret, err)
	}
	ca, caKey, err := parseFlowAuthority(sec.Data["ca.crt"], sec.Data["ca.key"])
	if err != nil {
		return nil, fmt.Errorf("secret %s/%s: %w", ownNs, flowTLSSecret, err)
	}
	server, err := tls.X509KeyPair(sec.Data["tls.crt"], sec.Data["tls.key"])
	if err != nil {
		return nil, fmt.Errorf("secret %s/%s: %w", ownNs, flowTLSSecret, err)
	}

	// The agents' copy. Written again only when it is missing or was signed
	// by another authority, so agents are not handed a new certificate, and a
	// reconnect, for nothing.
	agents := secrets
	have, err := agents.Get(ctx, FlowAgentTLSSecret, metav1.GetOptions{})
	if err != nil && !k8serrors.IsNotFound(err) {
		return nil, fmt.Errorf("secret %s/%s: %w", ownNs, FlowAgentTLSSecret, err)
	}
	if err != nil || !bytes.Equal(have.Data["ca.crt"], sec.Data["ca.crt"]) {
		cert, key, genErr := newFlowKeyPair(&x509.Certificate{
			Subject:     pkix.Name{CommonName: "sentinel-flow-agent"},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, ca, caKey)
		if genErr != nil {
			return nil, fmt.Errorf("make the agents' certificate: %w", genErr)
		}
		want := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: FlowAgentTLSSecret, Namespace: ownNs},
			Data:       map[string][]byte{"ca.crt": sec.Data["ca.crt"], "tls.crt": cert, "tls.key": key},
		}
		if err != nil {
			_, err = agents.Create(ctx, want, metav1.CreateOptions{})
		} else {
			_, err = agents.Update(ctx, want, metav1.UpdateOptions{})
		}
		if err != nil {
			return nil, fmt.Errorf("secret %s/%s: %w", ownNs, FlowAgentTLSSecret, err)
		}
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &tls.Config{
		Certificates: []tls.Certificate{server},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
