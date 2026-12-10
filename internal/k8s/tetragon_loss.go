package k8s

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// tetragonMetricsPort is where the Tetragon agent serves its metrics, the
// chart's default.
func tetragonMetricsPort() string {
	return envOr("TETRAGON_METRICS_PORT", "2112")
}

// tetragonLossMetrics are the counters by which an agent says it dropped
// events: the kernel's buffer filled before the agent read it, the agent's own
// queue filled, or a listener, which Sentinel is, was read too slowly. None of
// this is said on the event stream, which carries on as if nothing happened.
var tetragonLossMetrics = []string{
	"tetragon_observer_ringbuf_events_lost_total",
	"tetragon_observer_ringbuf_queue_events_lost_total",
	"tetragon_notify_overflowed_events_total",
}

// parseTetragonLost adds up the loss counters in an agent's metrics.
func parseTetragonLost(r io.Reader) uint64 {
	var total uint64
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		for _, name := range tetragonLossMetrics {
			rest, ok := strings.CutPrefix(line, name)
			if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '{') {
				continue
			}
			fields := strings.Fields(rest[strings.LastIndex(rest, "}")+1:])
			if len(fields) == 0 {
				continue
			}
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil && v > 0 {
				total += uint64(v)
			}
		}
	}
	return total
}

// StartTetragonLossWatch reads each agent's loss counters twice a minute and
// records what they grew by. An agent whose metrics cannot be read is left
// without a count.
func (s *Store) StartTetragonLossWatch(ctx context.Context) {
	if s.typed == nil {
		return
	}
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		seen := map[string]uint64{} // by pod: a restarted agent counts from zero
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			pods, err := s.findAllTetragonPods(ctx)
			if err != nil {
				continue
			}
			alive := make(map[string]bool, len(pods))
			for _, p := range pods {
				alive[p.Name] = true
				now, ok := scrapeTetragonLost(ctx, client, p.IP)
				if !ok {
					continue
				}
				if before, known := seen[p.Name]; known && now > before {
					s.ingestion.AddTetragonLost(p.Node, now-before)
				}
				seen[p.Name] = now
			}
			for name := range seen {
				if !alive[name] {
					delete(seen, name)
				}
			}
		}
	}()
}

func scrapeTetragonLost(ctx context.Context, client *http.Client, ip string) (uint64, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ip, tetragonMetricsPort())+"/metrics", nil)
	if err != nil {
		return 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	return parseTetragonLost(resp.Body), true
}
