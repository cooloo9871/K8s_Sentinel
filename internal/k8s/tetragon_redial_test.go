package k8s

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// standInAgent is a Tetragon agent as Sentinel sees one: a gRPC server whose
// GetEvents stream stays open until it is told to drop it.
type standInAgent struct {
	tetragon.UnimplementedFineGuidanceSensorsServer
	mu      sync.Mutex
	opened  []time.Time
	drop    chan struct{}
	dropAll bool // every stream is ended as soon as it opens
	speaks  bool // every stream begins with a message, as a real agent's soon has one
	server  *grpc.Server
}

func (a *standInAgent) GetEvents(_ *tetragon.GetEventsRequest, stream tetragon.FineGuidanceSensors_GetEventsServer) error {
	a.mu.Lock()
	a.opened = append(a.opened, time.Now())
	drop, dropAll, speaks := a.drop, a.dropAll, a.speaks
	a.mu.Unlock()
	if dropAll {
		return errors.New("dropped")
	}
	if speaks {
		stream.Send(&tetragon.GetEventsResponse{})
	}
	select {
	case <-drop:
		return errors.New("dropped")
	case <-stream.Context().Done():
		return nil
	}
}

// dropStreams ends every stream that is open; the agent keeps listening.
func (a *standInAgent) dropStreams() {
	a.mu.Lock()
	close(a.drop)
	a.drop = make(chan struct{})
	a.mu.Unlock()
}

func (a *standInAgent) streams() []time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Time(nil), a.opened...)
}

// waitStreams waits until the agent has been sent n streams, and fails when
// that takes longer than within.
func (a *standInAgent) waitStreams(t *testing.T, n int, within time.Duration) time.Time {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if s := a.streams(); len(s) >= n {
			return s[n-1]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the agent was sent %d streams within %s, want %d", len(a.streams()), within, n)
	return time.Time{}
}

// The stand-ins listen on loopback addresses, each its own, on the one port
// every agent is dialled at.
func agentPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	t.Setenv("TETRAGON_GRPC_PORT", port)
	return port
}

func startStandIn(t *testing.T, ip, port string) *standInAgent {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(ip, port))
	if err != nil {
		t.Fatal(err)
	}
	a := &standInAgent{drop: make(chan struct{}), server: grpc.NewServer()}
	tetragon.RegisterFineGuidanceSensorsServer(a.server, a)
	go a.server.Serve(l)
	t.Cleanup(a.server.Stop)
	return a
}

func tetragonPod(name, node, ip string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "sentinel-system",
			Labels: map[string]string{"app.kubernetes.io/name": "tetragon"}},
		Spec: corev1.PodSpec{NodeName: node},
	}
	if ip != "" {
		p.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip}
	}
	return p
}

// streamStore starts the agents' streams of a store over these objects, and
// stops them when the test ends.
func streamStore(t *testing.T, objs ...runtime.Object) *Store {
	t.Helper()
	t.Setenv("TETRAGON_NAMESPACE", "sentinel-system")
	return streamStoreOf(t, k8sfake.NewSimpleClientset(objs...))
}

func streamStoreOf(t *testing.T, typed *k8sfake.Clientset) *Store {
	t.Helper()
	s := NewStore(nil, typed, nil, "")
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan TetragonEvent, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.streamTetragonEvents(ctx, out, s.unrecorded)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return s
}

func set[T any](t *testing.T, v *T, to T) {
	t.Helper()
	prev := *v
	*v = to
	t.Cleanup(func() { *v = prev })
}

// An agent that restarts in place keeps its address: its stream ends, and the
// events it sends from then on reach nobody until it is dialled again. That
// was ten seconds later, whatever the agent did.
func TestAStreamThatEndsIsRedialledAtOnce(t *testing.T) {
	set(t, &streamLasted, 20*time.Millisecond)
	agent := startStandIn(t, "127.0.0.1", agentPort(t))
	streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))

	agent.waitStreams(t, 1, 2*time.Second)
	time.Sleep(50 * time.Millisecond)
	dropped := time.Now()
	agent.dropStreams()
	again := agent.waitStreams(t, 2, time.Second)
	if took := again.Sub(dropped); took > 300*time.Millisecond {
		t.Errorf("redialled %s after the stream ended, want at once", took)
	}
}

// A restarted agent is a new pod with a new address. Nothing reached it until
// the agents were listed again, up to thirty seconds later.
func TestAnAgentUnderANewAddressIsDialledWhenItRuns(t *testing.T) {
	port := agentPort(t)
	old := startStandIn(t, "127.0.0.1", port)
	s := streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))
	pods := s.typed.CoreV1().Pods("sentinel-system")
	ctx := context.Background()

	old.waitStreams(t, 1, 2*time.Second)
	time.Sleep(50 * time.Millisecond)
	ended := time.Now()
	old.server.Stop()
	pods.Delete(ctx, "tetragon-a", metav1.DeleteOptions{})

	// The new pod is there before it runs, and runs before it is ready.
	if _, err := pods.Create(ctx, tetragonPod("tetragon-b", "w1", ""), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	next := startStandIn(t, "127.0.0.2", port)
	running := time.Now()
	if _, err := pods.Update(ctx, tetragonPod("tetragon-b", "w1", "127.0.0.2"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	opened := next.waitStreams(t, 1, 2*time.Second)
	if took := opened.Sub(running); took > 500*time.Millisecond {
		t.Errorf("dialled %s after the pod was running, want at once", took)
	}

	// What was not recorded in between is one period of the node.
	var periods []Unrecorded
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if periods = s.UnrecordedPeriods(); len(periods) == 1 && periods[0].To != nil {
			break
		}
	}
	if len(periods) != 1 || periods[0].Node != "w1" || periods[0].To == nil {
		t.Fatalf("periods = %+v, want one of w1 that has ended", periods)
	}
	if d := periods[0].From.Sub(ended).Abs(); d > 200*time.Millisecond {
		t.Errorf("the period begins %s from where the stream ended", d)
	}
	if d := periods[0].To.Sub(opened).Abs(); d > 200*time.Millisecond {
		t.Errorf("the period ends %s from where the new stream opened", d)
	}
}

// A pod that is running is not an agent that listens yet.
func TestAnAgentThatDoesNotAcceptYetIsRetriedSoon(t *testing.T) {
	port := agentPort(t)
	streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))
	time.Sleep(700 * time.Millisecond)
	listening := time.Now()
	agent := startStandIn(t, "127.0.0.1", port)
	opened := agent.waitStreams(t, 1, 3*time.Second)
	// Dialled at 0, 0.5 and 1.5 s: the third finds it.
	if took := opened.Sub(listening); took > time.Second {
		t.Errorf("dialled %s after the agent listened, want within a second", took)
	}
}

// An agent that takes the stream and drops it, over and over, is dialled on
// the schedule and no faster, and is one period for as long as it goes on.
func TestAnAgentThatKeepsDroppingIsNotDialledInAStorm(t *testing.T) {
	agent := startStandIn(t, "127.0.0.1", agentPort(t))
	agent.dropAll = true
	s := streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))

	time.Sleep(2500 * time.Millisecond)
	// At 0, 0.5, 1.5 and 2.5 s.
	if n := len(agent.streams()); n < 2 || n > 4 {
		t.Errorf("dialled %d times in 2.5 s, want 3 or 4", n)
	}
	periods := s.UnrecordedPeriods()
	if len(periods) != 1 || periods[0].To != nil {
		t.Errorf("periods = %+v, want one that has not ended", periods)
	}
}

// The watch is what makes it fast, and is not all there is: refused, or
// broken, the agents are still listed.
func TestAnAgentIsStillFoundWhenTheWatchIsRefused(t *testing.T) {
	set(t, &agentRelistEvery, 200*time.Millisecond)
	t.Setenv("TETRAGON_NAMESPACE", "sentinel-system")
	port := agentPort(t)
	startStandIn(t, "127.0.0.1", port)
	next := startStandIn(t, "127.0.0.2", port)
	typed := k8sfake.NewSimpleClientset(tetragonPod("tetragon-a", "w1", "127.0.0.1"))
	typed.PrependWatchReactor("pods", func(k8stesting.Action) (bool, watch.Interface, error) {
		return true, nil, errors.New("watch refused")
	})
	s := streamStoreOf(t, typed)
	if _, err := s.typed.CoreV1().Pods("sentinel-system").Create(context.Background(),
		tetragonPod("tetragon-b", "w2", "127.0.0.2"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	next.waitStreams(t, 1, 2*time.Second)
}

// A node taken out of the cluster for good has nothing left to record, and
// its period ends; one that is only without its agent keeps it.
func TestAPeriodEndsWhenItsNodeIsGone(t *testing.T) {
	s := NewStore(nil, k8sfake.NewSimpleClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w2"}},
	), nil, "")
	for _, node := range []string{"w1", "w2", "w3"} {
		s.unrecorded.opened(node, "a")
		s.unrecorded.ended(node, "a", time.Now())
	}
	// w2 has an agent again, which has not been reached yet.
	s.closeGoneNodes(context.Background(), s.unrecorded, map[string]podEndpoint{"tetragon-b": {Name: "tetragon-b", Node: "w2"}})
	open := map[string]bool{}
	for _, p := range s.UnrecordedPeriods() {
		open[p.Node] = p.To == nil
	}
	if !open["w1"] || !open["w2"] || open["w3"] {
		t.Errorf("open = %v, want w1 and w2 open and w3 ended", open)
	}
}

// Every agent of a larger cluster replaced in the same moment: each new one is
// dialled when it runs, once, and each node has its own period.
func TestEveryAgentReplacedAtOnce(t *testing.T) {
	const nodes = 100
	// The fake cluster's watch holds 100 changes and panics ("channel full") at
	// the next one, where a real one makes the sender wait. This test sends 200
	// faster than a busy machine reads them: room for all of them.
	set(t, &watch.DefaultChanSize, 4*nodes)
	port := agentPort(t)
	var objs []runtime.Object
	olds := make([]*standInAgent, nodes)
	for i := range olds {
		olds[i] = startStandIn(t, fmt.Sprintf("127.0.1.%d", i+1), port)
		objs = append(objs, tetragonPod(fmt.Sprintf("tetragon-a%d", i), fmt.Sprintf("w%d", i), fmt.Sprintf("127.0.1.%d", i+1)))
	}
	s := streamStore(t, objs...)
	pods := s.typed.CoreV1().Pods("sentinel-system")
	ctx := context.Background()
	for _, a := range olds {
		a.waitStreams(t, 1, 5*time.Second)
	}

	news := make([]*standInAgent, nodes)
	for i := range olds {
		olds[i].server.Stop()
		pods.Delete(ctx, fmt.Sprintf("tetragon-a%d", i), metav1.DeleteOptions{})
		news[i] = startStandIn(t, fmt.Sprintf("127.0.2.%d", i+1), port)
	}
	replaced := time.Now()
	for i := range news {
		if _, err := pods.Create(ctx, tetragonPod(fmt.Sprintf("tetragon-b%d", i), fmt.Sprintf("w%d", i), fmt.Sprintf("127.0.2.%d", i+1)), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range news {
		a.waitStreams(t, 1, 3*time.Second)
	}
	t.Logf("%d new agents streamed from %s after they ran", nodes, time.Since(replaced).Round(time.Millisecond))
	time.Sleep(300 * time.Millisecond)
	for i, a := range news {
		if n := len(a.streams()); n != 1 {
			t.Errorf("the new agent of w%d was dialled %d times, want once", i, n)
		}
	}
	perNode := map[string]int{}
	for _, p := range s.UnrecordedPeriods() {
		if p.To == nil {
			t.Errorf("the period of %s has not ended", p.Node)
		}
		perNode[p.Node]++
	}
	if len(perNode) != nodes {
		t.Errorf("%d nodes have a period, want %d", len(perNode), nodes)
	}
	for node, n := range perNode {
		if n != 1 {
			t.Errorf("%s has %d periods, want one", node, n)
		}
	}
}

// An agent takes seconds to load its programs before it listens, and its pod
// has no readiness probe to say when it does: the dials stay a second apart
// for as long as an agent takes to start.
func TestAnAgentThatIsSlowToListenIsFoundWithinASecond(t *testing.T) {
	port := agentPort(t)
	streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))
	time.Sleep(4200 * time.Millisecond)
	listening := time.Now()
	agent := startStandIn(t, "127.0.0.1", port)
	opened := agent.waitStreams(t, 1, 6*time.Second)
	if took := opened.Sub(listening); took > 1100*time.Millisecond {
		t.Errorf("dialled %s after the agent listened, want within a second", took)
	}
}

// Behavior Discovery, and a page that follows the events live, read the
// agents by streams of their own, opened and ended in the same moments. They
// say nothing about what was stored: the periods are of the streams that are
// stored from, and an agent that keeps dropping is one period with a viewer
// there as without.
func TestOnlyTheStoredStreamsMakePeriods(t *testing.T) {
	agent := startStandIn(t, "127.0.0.1", agentPort(t))
	s := streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))
	agent.waitStreams(t, 1, 2*time.Second)

	ctx, leave := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.StreamTetragonEvents(ctx, make(chan TetragonEvent, 16))
	}()
	agent.waitStreams(t, 2, 2*time.Second)
	time.Sleep(50 * time.Millisecond)
	agent.mu.Lock()
	agent.dropAll = true
	agent.mu.Unlock()
	agent.dropStreams()
	time.Sleep(1800 * time.Millisecond)
	leave()
	<-done

	periods := s.UnrecordedPeriods()
	if len(periods) != 1 || periods[0].To != nil {
		t.Fatalf("periods = %+v, want one that has not ended", periods)
	}
}

// An agent whose container is started again in place, after the kubelet has
// held it back for a while, is by then dialled every ten seconds. Its pod
// changes when the container starts, which is before it listens: the dials
// are close together again from that change on.
func TestAnAgentStartedAgainInPlaceIsDialledSoonAgain(t *testing.T) {
	step := 100 * time.Millisecond
	set(t, &redialAfter, []time.Duration{0, step, step, step, step, 5 * time.Second})
	port := agentPort(t)
	s := streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))
	time.Sleep(700 * time.Millisecond) // refused five times: the next dial is 5 s away

	started := tetragonPod("tetragon-a", "w1", "127.0.0.1")
	started.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "tetragon", RestartCount: 1}}
	if _, err := s.typed.CoreV1().Pods("sentinel-system").Update(context.Background(), started, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	listening := time.Now()
	agent := startStandIn(t, "127.0.0.1", port)
	opened := agent.waitStreams(t, 1, 2*time.Second)
	if took := opened.Sub(listening); took > 300*time.Millisecond {
		t.Errorf("dialled %s after the agent listened, want on the short schedule", took)
	}
}

// An agent that runs and has never been read is as unrecorded as one whose
// stream ended, and no stream ever ended to say so.
func TestAnAgentThatWasNeverReadHasAPeriod(t *testing.T) {
	agentPort(t) // nothing listens there
	started := time.Now()
	s := streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))

	var periods []Unrecorded
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && len(periods) == 0; time.Sleep(10 * time.Millisecond) {
		periods = s.UnrecordedPeriods()
	}
	if len(periods) != 1 || periods[0].Node != "w1" || periods[0].To != nil {
		t.Fatalf("periods = %+v, want one of w1 that has not ended", periods)
	}
	if d := periods[0].From.Sub(started).Abs(); d > 200*time.Millisecond {
		t.Errorf("the period begins %s from where Sentinel began to look", d)
	}

	// One that appears later, on another node, as well.
	if _, err := s.typed.CoreV1().Pods("sentinel-system").Create(context.Background(),
		tetragonPod("tetragon-b", "w2", "127.0.0.2"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && len(periods) < 2; time.Sleep(10 * time.Millisecond) {
		periods = s.UnrecordedPeriods()
	}
	if len(periods) != 2 || periods[0].Node != "w2" || periods[0].To != nil {
		t.Fatalf("periods = %+v, want one of w2 as well", periods)
	}
}

// heldLink carries the connections to an agent, and can stop carrying them
// without closing them: a node that lost power, a network that drops the
// packets. Neither end is told.
type heldLink struct {
	mu   sync.Mutex
	held chan struct{} // closed when the connections there are stop
}

func startHeldLink(t *testing.T, listen, agent string) *heldLink {
	t.Helper()
	l, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	k := &heldLink{held: make(chan struct{})}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); l.Close() })
	carry := func(from, to net.Conn, held chan struct{}) {
		buf := make([]byte, 32<<10)
		for {
			n, err := from.Read(buf)
			select {
			case <-held:
				<-done
			default:
			}
			if err != nil {
				from.Close()
				to.Close()
				return
			}
			to.Write(buf[:n])
		}
	}
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", agent)
			if err != nil {
				in.Close()
				continue
			}
			k.mu.Lock()
			held := k.held
			k.mu.Unlock()
			go carry(in, out, held)
			go carry(out, in, held)
		}
	}()
	return k
}

// hold stops the connections there are; one made from now on is carried.
func (k *heldLink) hold() {
	k.mu.Lock()
	close(k.held)
	k.held = make(chan struct{})
	k.mu.Unlock()
}

// A connection that died without being closed looked alive for the two hours
// the kernel takes to ask: the node was shown as connected, and what it
// stopped in that time was in no list and in no period.
func TestAConnectionThatDiedWithoutClosingIsDialledAgain(t *testing.T) {
	// The shortest gRPC takes: it asks after ten seconds without a message.
	set(t, &agentKeepalive, keepalive.ClientParameters{Time: 10 * time.Second, Timeout: time.Second})
	port := agentPort(t)
	agent := startStandIn(t, "127.0.0.2", port)
	agent.speaks = true
	link := startHeldLink(t, net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("127.0.0.2", port))
	s := streamStore(t, tetragonPod("tetragon-a", "w1", "127.0.0.1"))

	opened := agent.waitStreams(t, 1, 2*time.Second)
	time.Sleep(50 * time.Millisecond)
	link.hold()
	again := agent.waitStreams(t, 2, 15*time.Second)
	if took := again.Sub(opened); took < 10*time.Second {
		t.Errorf("dialled again after %s: before it was asked whether it lives", took)
	}

	var last *Unrecorded
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if last = s.unrecorded.last("w1"); last != nil && last.To != nil {
			break
		}
	}
	if last == nil || last.To == nil {
		t.Fatalf("w1 = %+v, want a period that has ended", last)
	}
	if d := last.From.Sub(opened).Abs(); d > 200*time.Millisecond {
		t.Errorf("the period begins %s from the last message", d)
	}
	if d := last.To.Sub(again).Abs(); d > 200*time.Millisecond {
		t.Errorf("the period ends %s from where the new stream opened", d)
	}
}

// Tetragon's gRPC server has the default policy on pings: one within five
// minutes of the last is one too early, and the third of those closes the
// connection. A quiet agent would be dialled again every half minute, and
// each time be a period.
func TestTheAgentsAreNotPingedMoreOftenThanTetragonAllows(t *testing.T) {
	if agentKeepalive.Time < 5*time.Minute {
		t.Errorf("a ping every %s: Tetragon closes the connection of an agent that is pinged within 5 minutes", agentKeepalive.Time)
	}
}

// Nothing says when an agent listens, and one may take long: it is dialled
// every second for half a minute before the dials grow apart.
func TestAnAgentIsDialledEverySecondForHalfAMinute(t *testing.T) {
	var at time.Duration
	for i, wait := range redialAfter {
		if at += wait; at <= 30*time.Second && wait > time.Second {
			t.Errorf("dial %d is %s after the one before, %s in: want a second at most", i+1, wait, at)
		}
	}
	if last := redialAfter[len(redialAfter)-1]; last != 10*time.Second {
		t.Errorf("an agent that keeps failing is dialled every %s, want 10 s", last)
	}
}
