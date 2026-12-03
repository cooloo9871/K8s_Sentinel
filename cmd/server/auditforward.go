package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	k8sclient "github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// forwardAuditLog runs on the control-plane nodes of a cluster whose API
// server cannot be pointed at Sentinel: OpenShift, where its settings are the
// platform's. The API server writes its audit log to the node all the same,
// and this reads it and passes on the requests an admission policy had
// something to say about. Everything else, which is nearly all of it, stays
// on the node.
//
// It starts at the end of each log: what was written before is not sent
// again, and not sent at all if nothing was running to send it.
func forwardAuditLog(ctx context.Context) {
	paths := strings.Split(envOr("AUDIT_LOG_PATHS", "/var/log/kube-apiserver/audit.log"), ",")
	target := fmt.Sprintf("https://%s:%s%s", os.Getenv("TARGET_HOST"), os.Getenv("TARGET_PORT"), k8sclient.AuditEventsPath)

	tails := make([]*logTail, len(paths))
	for i, p := range paths {
		tails[i] = &logTail{path: strings.TrimSpace(p), fromEnd: true}
	}
	var (
		pending [][]byte
		said    string
		// An empty post first: that Sentinel is reached is worth knowing
		// before the first refusal, which may be days away.
		reached bool
	)
	for {
		for _, t := range tails {
			err := t.read(func(line []byte) {
				if auditLineMatters(line) {
					pending = append(pending, append([]byte(nil), line...))
				}
			})
			// Once per reason: a log that is not there is said, not repeated.
			if msg := ""; err != nil {
				if msg = t.path + ": " + err.Error(); msg != said {
					log.Printf("audit-forwarder: %s", msg)
					said = msg
				}
			}
		}
		// Kept while Sentinel cannot be reached, up to a point: the newest
		// are the ones still worth having.
		if over := len(pending) - auditPendingMax; over > 0 {
			log.Printf("audit-forwarder: %d events dropped, Sentinel could not be reached", over)
			pending = pending[over:]
		}
		if len(pending) > 0 || !reached {
			n := min(len(pending), auditBatchMax)
			if err := postAuditLines(ctx, target, pending[:n]); err != nil {
				if msg := err.Error(); msg != said {
					log.Printf("audit-forwarder: %s", msg)
					said = msg
				}
				reached = false
			} else {
				if !reached {
					log.Printf("audit-forwarder: forwarding %s to %s", strings.Join(paths, ", "), target)
				}
				reached, said = true, ""
				pending = pending[n:]
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

const (
	auditBatchMax   = 200
	auditPendingMax = 5000
)

// auditLineMatters reports whether a line of the audit log may be a request
// an admission policy refused or warned about. Looked for in the text rather
// than parsed: the log is hundreds of lines a second, and Sentinel reads the
// few that pass properly.
func auditLineMatters(line []byte) bool {
	return bytes.Contains(line, []byte("ValidatingAdmissionPolicy")) ||
		bytes.Contains(line, []byte("validation.policy.admission.k8s.io/validation_failure"))
}

// postAuditLines sends events one to a line, which Sentinel reads as it does
// the API server's own batches.
func postAuditLines(ctx context.Context, target string, lines [][]byte) error {
	client, err := agentClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(bytes.Join(lines, []byte("\n"))))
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
	return nil
}

// logTail follows a log file that is rotated by renaming: the file at the
// path is read to its end, and when another file has taken its place, that
// one is read from its start.
type logTail struct {
	path string
	// Start at the end of the file found first; every later one is read whole.
	fromEnd bool

	f       *os.File
	r       *bufio.Reader
	partial []byte
}

// read gives emit every complete line written since the last call.
func (t *logTail) read(emit func(line []byte)) error {
	for {
		if t.f == nil {
			f, err := os.Open(t.path)
			if err != nil {
				return err
			}
			if t.fromEnd {
				if _, err := f.Seek(0, io.SeekEnd); err != nil {
					f.Close()
					return err
				}
			}
			t.fromEnd = false
			t.f, t.r, t.partial = f, bufio.NewReaderSize(f, 1<<20), nil
		}
		for {
			chunk, err := t.r.ReadBytes('\n')
			t.partial = append(t.partial, chunk...)
			if err != nil {
				break // the end for now; a line half written waits for the rest
			}
			emit(t.partial[:len(t.partial)-1])
			t.partial = t.partial[:0]
		}
		// At the end of this file. If the path is still this file, wait for
		// more; if another has taken its place, go on with that one.
		held, err := t.f.Stat()
		if err != nil {
			return err
		}
		now, err := os.Stat(t.path)
		if err != nil {
			return nil // between the rename and the new file
		}
		if os.SameFile(held, now) {
			return nil
		}
		t.f.Close()
		t.f = nil
	}
}
