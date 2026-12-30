package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/alert"
	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/handler"
	k8sclient "github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/registry"
	"github.com/cooloo9871/K8s_Sentinel/internal/rsyslog"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
	"github.com/cooloo9871/K8s_Sentinel/internal/vulngate"
	sentinelweb "github.com/cooloo9871/K8s_Sentinel/web"
)

func main() {
	keepWithinMemoryLimit()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The same image runs beside each flow agent, where all it does is tell
	// Sentinel how that node's kernel numbers its drop causes.
	if len(os.Args) > 1 && os.Args[1] == "report-drop-causes" {
		reportDropCauses(ctx)
		return
	}
	// And on the control-plane nodes of a cluster whose API server cannot be
	// given an audit webhook, where it reads the audit log and passes on what
	// the admission policies refused.
	if len(os.Args) > 1 && os.Args[1] == "forward-audit-log" {
		forwardAuditLog(ctx)
		return
	}

	dynClient, typedClient, restCfg, err := k8sclient.NewClients()
	if err != nil {
		log.Fatalf("k8s clients: %v", err)
	}

	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "/data/sentinel"
	}
	// Warn early if the data directory is not writable — events would silently
	// exist only in memory and be lost on restart without this notice.
	// Read before anything is written there: when a Sentinel last ran here.
	lastRun := k8sclient.LastWrite(dataDir)
	if err := os.MkdirAll(dataDir, 0750); err != nil {
		log.Printf("WARNING: cannot create data directory %s: %v — data will not be persisted", dataDir, err)
	} else {
		probe := dataDir + "/.write-probe"
		if err := os.WriteFile(probe, []byte{}, 0600); err != nil {
			log.Printf("WARNING: data directory %s is not writable: %v — data will not be persisted", dataDir, err)
		} else {
			_ = os.Remove(probe)
		}
	}
	data := func(name string) string { return dataDir + "/" + name }

	store := k8sclient.NewStore(dynClient, typedClient, restCfg, data("templates.json"))
	securityStore := security.NewStore(data("security-events.json"))
	// When each node's agent was not being read: kept with the events, and for
	// as long.
	store.LoadUnrecorded(data("unrecorded.json"), lastRun)
	store.KeepUnrecordedFor(func() time.Duration {
		return time.Duration(securityStore.GetRetention().TTLDays) * 24 * time.Hour
	})
	store.KeepPolicyLoads(ctx)
	store.StartDiscoveryLoop(ctx)
	store.StartImageLockLoop(ctx)
	// What each Tracing Policy has selected, so that a workload one stops
	// selecting is reported.
	store.StartCoverage(ctx, data("coverage.json"), securityStore.LostRecalled())
	// The same look tells a rollout a policy blocks, from what was killed:
	// what the events stored before this start say of that is not lost.
	securityStore.Recall(store)
	// Single Tetragon stream — the security store reads it, and the alert and
	// rsyslog dispatchers the store, rather than opening independent streams.
	store.StartTetragonBroadcast(ctx)
	store.StartTetragonLossWatch(ctx)
	// Cilium/Hubble flow broadcast — no-op if Cilium CNI is not detected.
	store.StartCiliumBroadcast(ctx)
	// Every connection by the hour, so the topology can be drawn for the past.
	store.StartTopologyHistory(ctx, data("topology-history"))
	store.LoadInternalNetworks(data("internal-networks.json"))
	// Who opens connections from the host network, for naming those flows.
	store.StartHostConnectionTracking(ctx)

	users := auth.NewUserStore(data("users.json"))
	secret, err := auth.LoadOrCreateSecret(data(".jwt-secret"))
	if err != nil {
		log.Fatalf("jwt secret: %v", err)
	}

	admissionStore := admission.NewStore(data("admission-events.json"))
	go admissionStore.Run(ctx, typedClient)
	// The port Sentinel's own agents report to: flows, and audit events.
	store.Ingestion().LoadAuditPositions(data("audit-forwarders.json"))
	store.Ingestion().LoadAuditWebhook(data("audit-webhook.json"))
	store.StartAPIServerWatch(ctx)
	store.SetAuditHandler(handler.AgentAuditHandler(admissionStore, store.Ingestion()))
	store.StartAgentListener(ctx)

	securityStopped := make(chan struct{})
	go func() {
		defer close(securityStopped)
		securityStore.Run(ctx, store)
	}()

	alerts := alert.NewStore(data("alerts.json"))
	auditStore := audit.NewStoreWith(data("audit.json"), audit.Options{Old: handler.DescribeOldAuditEntry})
	// The proof of a temporary policy is made with a key that outlives this
	// pod and is the same for every Sentinel of the install: the Secret the
	// installers make. Without it, one of this pod's own.
	store.SetBridgeKeys(bridgeKeyFiles(data)...)
	store.StartBridges(ctx, handler.BridgeAudit(auditStore), handler.BridgeAudited(auditStore))
	setAllFinished := make(chan struct{})
	go func() {
		defer close(setAllFinished)
		handler.FinishSetAll(ctx, store, auditStore, data("set-all-monitoring.json"))
	}()
	go auditStore.Keep(ctx)
	dispatcher := alert.NewDispatcher(alerts, securityStore, admissionStore)
	go dispatcher.Run(ctx)

	rsyslogs := rsyslog.NewStore(data("rsyslog.json"))
	rsyslogDispatch := rsyslog.NewDispatcher(rsyslogs, securityStore, admissionStore)
	go rsyslogDispatch.Run(ctx)
	auditForward := rsyslog.NewAuditForwarder(rsyslogs, auditStore, data("audit-forward.json"))
	go auditForward.Run(ctx)

	// Registry scanning: Trivy in a Job per image, in Sentinel's own namespace.
	registries := registry.NewStore(data("registries.json"))
	scanJobs := &registry.JobRunner{
		Client:           typedClient,
		Namespace:        ownNamespace(),
		TrivyImage:       envOr("TRIVY_IMAGE", "mirror.gcr.io/aquasec/trivy:0.76.1"),
		DBRepository:     os.Getenv("TRIVY_DB_REPOSITORY"),
		JavaDBRepository: os.Getenv("TRIVY_JAVA_DB_REPOSITORY"),
		Insecure:         os.Getenv("TRIVY_INSECURE") == "true",
	}
	scanJobs.CleanupStale(ctx)
	registryScans := registry.NewScanner(registries, data("registry-scans"), scanJobs.Scan)

	// The counts the vulnerability policies made on the Admission Policy page
	// compare with their limits, from the workload reports and the registry
	// scans alike.
	// Findings of registry images, read from disk once per scan of an image
	// rather than every time the list is worked out.
	registryIDs := map[string][]k8sclient.VulnRef{}
	vulnGate := vulngate.New(typedClient, dynClient, ownNamespace(),
		func(ctx context.Context, named map[string]bool) ([]vulngate.ScannedImage, bool) {
			// How often each named vulnerability was counted in one image.
			has := func(findings []k8sclient.VulnRef) map[string]vulngate.Counts {
				var out map[string]vulngate.Counts
				for _, f := range findings {
					if named[f.ID] {
						if out == nil {
							out = map[string]vulngate.Counts{}
						}
						c := out[f.ID]
						c.Add(f.Severity, f.Fixable)
						out[f.ID] = c
					}
				}
				return out
			}
			var out []vulngate.ScannedImage
			overview := store.VulnerabilityOverview(ctx, false)
			if overview.Status == "error" || overview.Status == "forbidden" {
				// Not "no workload has a vulnerability": nothing was read.
				return nil, false
			}
			for _, w := range overview.Workloads {
				for _, img := range w.Images {
					if img.Scanned {
						out = append(out, vulngate.ScannedImage{Ref: img.Image, Found: has(img.Findings), Counts: vulngate.Counts{
							Critical: img.Counts.Critical, High: img.Counts.High,
							FixableCritical: img.FixableCritical, FixableHigh: img.FixableHigh,
						}})
					}
				}
			}
			seen := map[string][]k8sclient.VulnRef{}
			for _, c := range registries.List() {
				for _, img := range registryScans.Report(c.ID).Images {
					if !img.Scanned {
						continue
					}
					var ids map[string]vulngate.Counts
					if len(named) > 0 {
						key := c.ID + "|" + img.Image + "|" + img.ScannedAt
						cached, ok := registryIDs[key]
						if !ok {
							findings, _ := registryScans.Findings(c.ID, img.Image)
							for _, f := range findings {
								cached = append(cached, k8sclient.VulnRef{ID: f.ID, Severity: f.Severity, Fixable: f.FixedVersion != ""})
							}
						}
						seen[key] = cached
						ids = has(cached)
					}
					out = append(out, vulngate.ScannedImage{Ref: img.Image, Found: ids, Counts: vulngate.Counts{
						Critical: img.Counts.Critical, High: img.Counts.High,
						FixableCritical: img.FixableCritical, FixableHigh: img.FixableHigh,
					}})
				}
			}
			registryIDs = seen
			return out, true
		})
	// v0.65.0 kept the gate's settings here; the policies hold them now.
	_ = os.Remove(data("vulnerability-gate.json"))
	// A scan that just finished is in the list at once, not at the next pass.
	registryScans.OnResult = vulnGate.Refresh
	go registryScans.Run(ctx)
	go vulnGate.Run(ctx)

	cfg := handler.Config{
		Store:           store,
		SetAllMark:      data("set-all-monitoring.json"),
		Users:           users,
		Roles:           auth.NewRoleStore(data("roles.json")),
		Secret:          secret,
		Alerts:          alerts,
		Dispatcher:      dispatcher,
		Rsyslog:         rsyslogs,
		RsyslogDispatch: rsyslogDispatch,
		AuditForward:    auditForward,
		Admission:       admissionStore,
		Security:        securityStore,
		Audit:           auditStore,
		Registries:      registries,
		RegistryScans:   registryScans,
		VulnGate:        vulnGate,
		// Handler builds the directory itself from where its settings are kept.
		DirectorySettings: auth.NewDirectoryStore(data("directory.json")),
		LDAPSettings:      auth.NewLDAPStore(data("ldap.json")),
		// The audit webhook's token: where the manifest mounts the Secret
		// sentinel-audit-webhook, and as it was set before that Secret was
		// mounted. With neither the endpoint is closed.
		AuditWebhookToken:     os.Getenv("AUDIT_WEBHOOK_TOKEN"),
		AuditWebhookTokenFile: auditWebhookTokenFile,
	}

	mux := http.NewServeMux()
	mux.Handle("/api/", handler.New(cfg))
	// What the kubelet asks: that the process answers. It says nothing of the
	// cluster behind it, which a restart would not mend.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	staticFS, err := fs.Sub(sentinelweb.StaticFiles, "dist")
	if err != nil {
		log.Fatalf("embed sub: %v", err)
	}
	mux.Handle("/", handler.SecurityHeaders(spaHandler(http.FS(staticFS))))

	srv := &http.Server{
		Addr:    ":8080",
		Handler: mux,
		// Bounds how long a connection may take to send its headers, so an idle or
		// deliberately slow client cannot hold one open indefinitely. Read and
		// write timeouts are deliberately not set: the event streams are
		// long-lived by design and either one would cut them off.
		ReadHeaderTimeout: 15 * time.Second,
		// A connection kept open between requests is given up after this long:
		// one that asks for nothing holds a file descriptor all the same. It
		// does not touch a stream, which is a request still being answered.
		IdleTimeout: 2 * time.Minute,
	}
	ln, err := listen(ctx, srv.Addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	few := ln.(*fewListener)
	srv.Handler, srv.ConnState = few.served(mux), few.state
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if p, ok := c.(*placedConn); ok {
			return handler.WithConn(ctx, p)
		}
		return ctx
	}
	go func() {
		log.Printf("starting sentinel on :8080")
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown error: %v", err)
	}
	// A Set all to Monitoring that is being finished after a kill is waited
	// for, as one that a request started is by the shutdown above. One that
	// takes longer keeps its mark, and the next Sentinel carries on.
	select {
	case <-setAllFinished:
	case <-shutdownCtx.Done():
	}
	// The events received and not yet stored or written: the lists are
	// written a second behind what arrives.
	<-securityStopped
	admissionStore.Flush()
	// What the audit log has counted and not yet written.
	auditStore.Flush()
	// Last: what is written to the data directory after this was not written
	// by this Sentinel.
	store.ExitUnrecorded()
	log.Printf("shutdown complete")
}

// auditWebhookTokenFile is the key token of the Secret sentinel-audit-webhook,
// where deploy/sentinel.yaml mounts it.
const auditWebhookTokenFile = "/etc/sentinel/audit-webhook/token"

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// ownNamespace is the namespace Sentinel runs in, which is where it starts its
// scan Jobs: the one place its Role lets it.
func ownNamespace() string { return k8sclient.OwnNamespace() }

// spaHandler serves the built UI, compressed. The build puts a hash of the
// content in the name of everything under /assets, so such a file never
// changes and a browser keeps it; the page that names them is asked for again
// every time, which is how a new release is picked up.
func spaHandler(fsys http.FileSystem) http.Handler {
	fileServer := http.FileServer(fsys)
	return middleware.Compress(5)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cache := "no-cache"
		f, err := fsys.Open(r.URL.Path)
		if err != nil {
			r.URL.Path = "/"
		} else {
			f.Close()
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				cache = "public, max-age=31536000, immutable"
			}
		}
		w.Header().Set("Cache-Control", cache)
		fileServer.ServeHTTP(w, r)
	}))
}

// bridgeKeySecretFile is the key of the Secret sentinel-bridge-key, as
// deploy/sentinel.yaml mounts it: the key the proofs of temporary policies are
// made with. A key of its own: the audit webhook's token is given to every
// API server and sent in a URL.
const bridgeKeySecretFile = "/etc/sentinel/bridge-key/key"

// bridgeKeyFiles are the files the key is read from, the first that has one
// being the one new proofs are made with: the Secret, and after it a file of
// the data directory, for an install without the Secret.
func bridgeKeyFiles(data func(string) string) []string {
	return []string{bridgeKeySecretFile, bridgeKeyFile(data("bridge.key"))}
}

// bridgeKeyFile makes the file with this install's own key material for the
// proofs of temporary policies, when it is not there, and returns its path.
func bridgeKeyFile(path string) string {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err == nil {
			if err := os.WriteFile(path, []byte(hex.EncodeToString(key)), 0o600); err != nil {
				log.Printf("bridge key: %v", err)
			}
		}
	}
	return path
}
