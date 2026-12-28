// recorder is a stand-in collector: it takes what the flow agents send and
// writes every record as one JSON line, in a file per agent address.
// usage: recorder <listen addr> <out dir>
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/cooloo9871/K8s_Sentinel/internal/pbflow"
)

type collector struct {
	pbflow.UnimplementedCollectorServer
	dir   string
	mu    sync.Mutex
	files map[string]*os.File
}

func addr(ip *pbflow.IP) string {
	if v6 := ip.GetIpv6(); len(v6) == 16 {
		return net.IP(v6).String()
	}
	n := ip.GetIpv4()
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).String()
}

func (c *collector) Send(_ context.Context, recs *pbflow.Records) (*pbflow.CollectorReply, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range recs.GetEntries() {
		a := addr(r.GetAgentIp())
		f := c.files[a]
		if f == nil {
			var err error
			if f, err = os.OpenFile(filepath.Join(c.dir, a+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err != nil {
				log.Fatal(err)
			}
			c.files[a] = f
		}
		b, _ := protojson.Marshal(r)
		fmt.Fprintf(f, "{\"received\":%q,\"record\":%s}\n", now, b)
	}
	return &pbflow.CollectorReply{}, nil
}

func main() {
	ln, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer()
	pbflow.RegisterCollectorServer(g, &collector{dir: os.Args[2], files: map[string]*os.File{}})
	log.Fatal(g.Serve(ln))
}
