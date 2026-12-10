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
	"strconv"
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
// What it could not send is not kept for ever, and Sentinel is told how many
// events that was. It says with every post how far it has read, and when it
// starts again it is told that back and goes on from there: the events of the
// time it was not running are still in the log. Only when Sentinel has nothing
// down for this node does it start at the end of each log.
func forwardAuditLog(ctx context.Context) {
	paths := strings.Split(envOr("AUDIT_LOG_PATHS", "/var/log/kube-apiserver/audit.log"), ",")
	target := fmt.Sprintf("https://%s:%s%s", os.Getenv("TARGET_HOST"), os.Getenv("TARGET_PORT"), k8sclient.AuditEventsPath)
	node := os.Getenv("NODE_NAME")
	if node == "" {
		node, _ = os.Hostname()
	}

	var said string
	// Once per reason: a log that is not there is said, not repeated.
	say := func(msg string) {
		if msg != said {
			log.Printf("audit-forwarder: %s", msg)
			said = msg
		}
	}

	// Where to go on from, before a line is read.
	var since string
	for {
		resume, err := postAuditLines(ctx, target, node, nil, "", 0)
		if err == nil {
			since = resume
			break
		}
		say(err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	if since == "" {
		log.Printf("audit-forwarder: forwarding %s to %s, from now", strings.Join(paths, ", "), target)
	} else {
		log.Printf("audit-forwarder: forwarding %s to %s, from %s", strings.Join(paths, ", "), target, since)
	}
	said = ""

	tails := make([]*logTail, len(paths))
	for i, p := range paths {
		tails[i] = &logTail{path: strings.TrimSpace(p), fromEnd: since == ""}
	}
	var (
		pending  [][]byte
		readTo   = since // the time of the last event read
		dropped  uint64  // given up on, and not yet said to Sentinel
		lastPost = time.Now()
	)
	for {
		for _, t := range tails {
			err := t.read(func(line []byte) {
				stamp := auditLineStamp(line)
				if stamp != "" && stamp <= since {
					return // passed on before this start
				}
				if stamp > readTo {
					readTo = stamp
				}
				if auditLineMatters(line) {
					pending = append(pending, append([]byte(nil), line...))
				}
			})
			if err != nil {
				say(t.path + ": " + err.Error())
			}
		}
		// Kept while Sentinel cannot be reached, up to a point: the newest
		// are the ones still worth having.
		if over := len(pending) - auditPendingMax; over > 0 {
			log.Printf("audit-forwarder: %d events dropped, Sentinel could not be reached", over)
			pending = pending[over:]
			dropped += uint64(over)
		}
		// With nothing to send, a word now and then that this is still here.
		if len(pending) > 0 || time.Since(lastPost) >= auditHeartbeat {
			n := min(len(pending), auditBatchMax)
			upTo := readTo
			if n < len(pending) {
				upTo = auditLineStamp(pending[n-1])
			}
			if _, err := postAuditLines(ctx, target, node, pending[:n], upTo, dropped); err != nil {
				say(err.Error())
			} else {
				if said != "" {
					log.Printf("audit-forwarder: Sentinel is reached again")
					said = ""
				}
				pending, dropped = pending[n:], 0
			}
			lastPost = time.Now()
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
	auditHeartbeat  = 15 * time.Second
)

// auditLineStamp is the time an audit event was written at, as the log spells
// it: always to the microsecond and in UTC, so two of them compare as text.
func auditLineStamp(line []byte) string {
	const key = `"stageTimestamp":"`
	i := bytes.Index(line, []byte(key))
	if i < 0 {
		return ""
	}
	rest := line[i+len(key):]
	j := bytes.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return string(rest[:j])
}

// auditLineMatters reports whether a line of the audit log may be a request
// an admission policy refused or warned about. Looked for in the text rather
// than parsed: the log is hundreds of lines a second, and Sentinel reads the
// few that pass properly.
func auditLineMatters(line []byte) bool {
	return bytes.Contains(line, []byte("ValidatingAdmissionPolicy")) ||
		bytes.Contains(line, []byte("validation.policy.admission.k8s.io/validation_failure"))
}

// postAuditLines sends events one to a line, which Sentinel reads as it does
// the API server's own batches, with what this forwarder has to say of itself:
// its node, how far the log is read once these are taken, and how many events
// it has dropped. The answer is how far Sentinel had it down as having read.
func postAuditLines(ctx context.Context, target, node string, lines [][]byte, readTo string, dropped uint64) (string, error) {
	client, err := agentClient()
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(bytes.Join(lines, []byte("\n"))))
	if err != nil {
		return "", err
	}
	req.Header.Set(k8sclient.AuditNodeHeader, node)
	if readTo != "" {
		req.Header.Set(k8sclient.AuditReadToHeader, readTo)
	}
	if dropped > 0 {
		req.Header.Set(k8sclient.AuditDroppedHeader, strconv.FormatUint(dropped, 10))
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("%s answered %s", target, resp.Status)
	}
	return resp.Header.Get(k8sclient.AuditResumeHeader), nil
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
