package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/btf"
	k8sclient "github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// reportDropCauses runs in a container beside each flow agent. The agent
// reports a dropped packet's cause as a number, and the kernel numbers its
// causes as it was built: the same cause is one number on one node and another
// on the next. The node's own kernel says which, in /sys/kernel/btf, and this
// reads it and tells Sentinel.
//
// It reports again every fifteen seconds. Sentinel keeps the answer in memory,
// and until a restarted Sentinel has it back, no drop on this node can be told
// from noise. The kernel is read again only now and then: its numbering does
// not change while it runs, but the openvswitch module, which defines the
// causes that matter most, may load after this starts.
func reportDropCauses(ctx context.Context) {
	agentIP := os.Getenv("AGENT_IP")
	target := fmt.Sprintf("https://%s:%s%s", os.Getenv("TARGET_HOST"), os.Getenv("TARGET_PORT"), k8sclient.DropCausesPath)
	btfDir := envOr("BTF_DIR", "/sys/kernel/btf")

	var (
		causes   map[string]uint32
		readAt   time.Time
		reported bool
	)
	for {
		err := func() error {
			if causes == nil || time.Since(readAt) > time.Minute {
				fresh, err := readDropCauses(btfDir)
				if err != nil {
					return err
				}
				causes, readAt = fresh, time.Now()
			}
			client, err := dropCausesClient()
			if err != nil {
				return err
			}
			body, _ := json.Marshal(k8sclient.DropCauses{AgentIP: agentIP, Causes: causes})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
			if err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				return fmt.Errorf("%s answered %s", target, resp.Status)
			}
			if !reported {
				log.Printf("drop-causes: reported %d causes for %s to %s", len(causes), agentIP, target)
				reported = true
			}
			return nil
		}()
		if err != nil {
			log.Printf("drop-causes: %v", err)
			reported = false
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}

// readDropCauses returns every drop cause the kernel defines, name to number:
// its own, and openvswitch's where that module is loaded.
func readDropCauses(dir string) (map[string]uint32, error) {
	data, err := os.ReadFile(dir + "/vmlinux")
	if err != nil {
		return nil, fmt.Errorf("this kernel serves no type information: %w", err)
	}
	kernel, err := btf.Parse(data, nil)
	if err != nil {
		return nil, err
	}
	out, _, err := kernel.Enum("skb_drop_reason")
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]uint32{}
	}
	if data, err := os.ReadFile(dir + "/openvswitch"); err == nil {
		mod, err := btf.Parse(data, kernel)
		if err != nil {
			return nil, err
		}
		ovs, _, err := mod.Enum("ovs_drop_reason")
		if err != nil {
			return nil, err
		}
		for name, n := range ovs {
			out[name] = n
		}
	}
	return out, nil
}

// dropCausesClient presents the agents' certificate, read again on every use
// since Sentinel may replace it.
func dropCausesClient() (*http.Client, error) {
	ca, err := os.ReadFile(os.Getenv("TARGET_TLS_CA_CERT_PATH"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%s holds no certificate", os.Getenv("TARGET_TLS_CA_CERT_PATH"))
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("TARGET_TLS_USER_CERT_PATH"), os.Getenv("TARGET_TLS_USER_KEY_PATH"))
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		// One request a minute: a connection kept open between them is only
		// one more thing to go stale.
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
			RootCAs:      pool,
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		}},
	}, nil
}
