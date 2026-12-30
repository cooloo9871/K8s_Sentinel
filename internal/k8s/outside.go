package k8s

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
)

// A tracing policy changed with kubectl, or by what applies a repository, is
// changed at once: no temporary policy covers the moment each node loads it
// again, and nobody was asked. Sentinel cannot prevent that. It says so in the
// Audit Log, which needs it to tell such a change from one of its own.
//
// Its own carry a mark, written in the same request as the change (a request
// of its own would have Tetragon v1.7 load the policy once more): a keyed hash
// of the policy's name, its content and the version it was changed from. The
// version makes a mark good for one change: put back later with the content
// it was made for, it names a version that is long past. Whatever else
// changes the content leaves the mark as it was, which then proves nothing.
//
// What a policy was like before is kept in Sentinel's data directory, not on
// the policy: a policy Sentinel never wrote is not written to say that it was
// seen.
const (
	annotationWritten = "sentinel.io/written"
	annotationDeleted = "sentinel.io/deleted"
)

var (
	// How many entries one policy gets within outsideWindow. Past that its
	// changes are counted, and said in one entry when the window has room: a
	// controller that writes a policy over and over does not fill the log.
	outsideEntries = 5
	outsideWindow  = 10 * time.Minute
	// How often what is not yet said is tried again, and the memory saved.
	outsideTick = 15 * time.Second
	// How long after its mark a deletion of Sentinel's own is taken for one,
	// and how far the time in the mark of a policy Sentinel made may be from
	// the time the cluster says it was made at.
	ownDeleteFor = 2 * time.Minute
	// How long the cluster is given to say what it would store: see created.
	dryRunFor = 3 * time.Second
	// How long after a watch ended the next is asked for.
	outsideAgain = time.Second
	// How long the first listing may take before Sentinel goes on without it.
	firstListFor = 5 * time.Second
	// The name the cluster keeps for what this Sentinel writes: the start of
	// what its client calls itself, as for every client.
	ownClient = strings.Split(rest.DefaultKubernetesUserAgent(), "/")[0]
)

// How a policy came to be looked at.
const (
	watched  = iota // an event of the watch, or the answer to a write of Sentinel's
	atStart         // the first listing: what differs was changed while none ran
	relisted        // a later listing, after a watch that could not be taken up
	readNow         // read by Sentinel, as for a change of its own
)

// OutsideChange is a tracing policy made, changed or deleted by something
// other than Sentinel.
type OutsideChange struct {
	// ID is the change's own: of the policy and the version it led to.
	ID   string
	Verb string // "create", "update" or "delete"

	Namespace, Name string
	ResourceVersion string
	// The policy whole, as YAML, as it was and as it is. Before is empty when
	// Sentinel has no memory of it.
	Before, After string
	// By is what the object says wrote its content last: the name a client
	// gave itself. Empty when the object does not say.
	By string
	// Own says the object names Sentinel's own client, and no other, as what
	// wrote its content last: a write of a Sentinel that did not carry the
	// mark, or carried one that did not fit.
	Own bool
	// Owner is what applies the policy from a repository, when something does.
	Owner *PolicyOwner
	// Times is how many changes this stands for, Since when the first was
	// seen and Until when the last.
	Times        int
	Since, Until time.Time
	// Away says it was found when Sentinel started: made while none ran. Gap
	// that it was found by reading the policy, not by watching it change. Of
	// either only the end is known, not how many changes led to it.
	Away, Gap bool
}

// knownPolicy is what is remembered of one policy.
type knownPolicy struct {
	Resource  string `json:"resource"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// The last version looked at, whatever it changed, and the one its content
	// was last changed at from outside.
	Version string `json:"version"`
	Changed string `json:"changed,omitempty"`
	// The content that is accounted for: Sentinel's own, or said in the log.
	Hash     string `json:"hash"`
	Manifest string `json:"manifest,omitempty"`
	// The content it had when it was looked at last, where that is another.
	Last string `json:"last,omitempty"`
	// Changes from outside that are not yet in the log.
	Unsaid int       `json:"unsaid,omitempty"`
	Since  time.Time `json:"since,omitempty"`
	Until  time.Time `json:"until,omitempty"`
	Away   bool      `json:"away,omitempty"`
	Gap    bool      `json:"gap,omitempty"`

	// As it is now, once it was looked at; gone when it is no longer there.
	now  *unstructured.Unstructured
	gone bool
	// As the last change from outside that is not yet said left it: a change
	// of Sentinel's made since is not part of what is said of that one.
	out *unstructured.Unstructured
	// When its entries of the last while were written.
	said []time.Time
	// The change the log was last searched for, and did not have: see sayOnce.
	asked string
}

type outside struct {
	mu   sync.Mutex
	file string
	// By uid. known says the memory was read, or made: until then nothing can
	// be told of what a policy was.
	seen  map[string]*knownPolicy
	known bool
	// dirty: the memory is not as its file has it. urgent: and what differs
	// would have something said twice, or wrongly, by a Sentinel that started
	// from the file: it is written now and not at the next tick.
	dirty, urgent bool
	// The highest version seen of anything. A policy that is not remembered
	// was made after the memory was written, and so was every version of it.
	high uint64
	// Which kinds have been listed since this Sentinel started.
	listed map[string]bool
	// Deletions of this Sentinel's own, by uid.
	deleted map[string]time.Time

	record  func(OutsideChange) bool
	written func(id string) bool
	// What StartOutside started, until it has ended.
	running sync.WaitGroup
}

// writtenProof is the mark of a write of Sentinel's, under a key.
func writtenProof(key []byte, resource string, obj *unstructured.Unstructured, base string) string {
	said, _ := json.Marshal([]string{resource, obj.GetNamespace(), obj.GetName(), specHash(obj), base})
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("sentinel.io/written v1"))
	mac.Write(said)
	return hex.EncodeToString(mac.Sum(nil))
}

// keyID names a key without saying anything of it.
func keyID(key []byte) string {
	sum := sha256.Sum256(append([]byte("sentinel.io/written key "), key...))
	return hex.EncodeToString(sum[:4])
}

// sign puts Sentinel's mark on a policy that is about to be written, for the
// version it is written over.
func (s *Store) sign(resource string, obj *unstructured.Unstructured) {
	base := obj.GetResourceVersion()
	if base == "" {
		base = "new" + strconv.FormatInt(time.Now().Unix(), 10)
	}
	key := s.bridgeKeys.keys()[0]
	ann := obj.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[annotationWritten] = base + ":" + keyID(key) + ":" + writtenProof(key, resource, obj, base)
	obj.SetAnnotations(ann)
}

// Whether a mark is Sentinel's for the content the policy has.
const (
	markNone    = iota // no mark, or one that is not for this content
	markOwn            // Sentinel wrote this content
	markUnknown        // made with a key this Sentinel does not have
)

func (s *Store) markOf(resource string, obj *unstructured.Unstructured) (base string, is int) {
	parts := strings.Split(obj.GetAnnotations()[annotationWritten], ":")
	if len(parts) != 3 {
		return "", markNone
	}
	for _, key := range s.bridgeKeys.keys() {
		if keyID(key) != parts[1] {
			continue
		}
		if hmac.Equal([]byte(writtenProof(key, resource, obj, parts[0])), []byte(parts[2])) {
			return parts[0], markOwn
		}
		return parts[0], markNone
	}
	return parts[0], markUnknown
}

// notBefore reports whether a version is the one that was seen, or a later
// one. Versions are numbers the cluster counts up.
func notBefore(version, seen string) bool {
	if version == seen {
		return true
	}
	v, err := strconv.ParseUint(version, 10, 64)
	was, err2 := strconv.ParseUint(seen, 10, 64)
	return err == nil && err2 == nil && v >= was
}

// ownNew reports whether a mark that is Sentinel's is one a policy not seen
// before can carry: made when the policy was, or over a version later than
// any the memory knows. One copied from a policy that was deleted, and
// applied again, is neither.
func (o *outside) ownNew(base string, obj *unstructured.Unstructured) bool {
	if at, ok := strings.CutPrefix(base, "new"); ok {
		t, err := strconv.ParseInt(at, 10, 64)
		made := obj.GetCreationTimestamp()
		return err == nil && !made.IsZero() && made.Time.Sub(time.Unix(t, 0)).Abs() <= ownDeleteFor
	}
	v, err := strconv.ParseUint(base, 10, 64)
	return err == nil && v >= o.high
}

// markDeleted says on a policy that Sentinel is about to delete it. The
// deletion itself carries nothing, and what watches sees the policy as it was
// last.
func (s *Store) markDeleted(ctx context.Context, ri dynamic.ResourceInterface, resource string, obj *unstructured.Unstructured) {
	s.outside.own(string(obj.GetUID()))
	next := obj.DeepCopy()
	at := strconv.FormatInt(time.Now().Unix(), 10)
	key := s.bridgeKeys.keys()[0]
	ann := next.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[annotationDeleted] = at + ":" + keyID(key) + ":" + deletedProof(key, resource, next, at)
	next.SetAnnotations(ann)
	// Not written: another Sentinel that runs beside this one takes the
	// deletion for one from outside.
	if _, err := ri.Update(ctx, next, metav1.UpdateOptions{}); err != nil {
		log.Printf("policy %s: its deletion is not marked as Sentinel's: %v", policyKey(obj.GetNamespace(), obj.GetName()), err)
	}
}

func deletedProof(key []byte, resource string, obj *unstructured.Unstructured, at string) string {
	said, _ := json.Marshal([]string{resource, obj.GetNamespace(), obj.GetName(), string(obj.GetUID()), at})
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("sentinel.io/deleted v1"))
	mac.Write(said)
	return hex.EncodeToString(mac.Sum(nil))
}

// own says a policy is about to be deleted by this Sentinel.
func (o *outside) own(uid string) {
	o.mu.Lock()
	if o.deleted == nil {
		o.deleted = map[string]time.Time{}
	}
	o.deleted[uid] = time.Now()
	o.mu.Unlock()
}

// ownDeletion reports whether a policy that is gone was deleted by Sentinel:
// this one, or one that marked it.
func (s *Store) ownDeletion(resource, uid string, last *unstructured.Unstructured) bool {
	o := &s.outside
	if at, ok := o.deleted[uid]; ok && time.Since(at) < ownDeleteFor {
		return true
	}
	if last == nil {
		return false
	}
	parts := strings.Split(last.GetAnnotations()[annotationDeleted], ":")
	if len(parts) != 3 {
		return false
	}
	at, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Since(time.Unix(at, 0)).Abs() > ownDeleteFor {
		return false
	}
	for _, key := range s.bridgeKeys.keys() {
		if keyID(key) == parts[1] && hmac.Equal([]byte(deletedProof(key, resource, last, parts[0])), []byte(parts[2])) {
			return true
		}
	}
	return false
}

// signing is the cluster client with Sentinel's mark put on every tracing
// policy it writes: whatever writes one, now or later, cannot leave it out.
type signing struct {
	dynamic.Interface
	s *Store
}

func (c signing) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	r := c.Interface.Resource(gvr)
	if gvr != tracingPolicyGVR && gvr != tracingPolicyNamespacedGVR {
		return r
	}
	return signingOf{r, c.s, gvr.Resource}
}

type signingOf struct {
	dynamic.NamespaceableResourceInterface
	s        *Store
	resource string
}

func (r signingOf) Namespace(ns string) dynamic.ResourceInterface {
	return signingIn{r.NamespaceableResourceInterface.Namespace(ns), r.s, r.resource}
}

func (r signingOf) Get(ctx context.Context, name string, opts metav1.GetOptions, sub ...string) (*unstructured.Unstructured, error) {
	return got(r.s, r.resource, sub)(r.NamespaceableResourceInterface.Get(ctx, name, opts, sub...))
}

func (r signingOf) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return listed(r.s, r.resource)(r.NamespaceableResourceInterface.List(ctx, opts))
}

func (r signingOf) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, sub ...string) (*unstructured.Unstructured, error) {
	return created(ctx, r.s, r.resource, r.NamespaceableResourceInterface, obj, opts, sub)
}

func (r signingOf) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string) (*unstructured.Unstructured, error) {
	return updated(ctx, r.s, r.resource, r.NamespaceableResourceInterface, obj, opts, sub)
}

type signingIn struct {
	dynamic.ResourceInterface
	s        *Store
	resource string
}

func (r signingIn) Get(ctx context.Context, name string, opts metav1.GetOptions, sub ...string) (*unstructured.Unstructured, error) {
	return got(r.s, r.resource, sub)(r.ResourceInterface.Get(ctx, name, opts, sub...))
}

func (r signingIn) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return listed(r.s, r.resource)(r.ResourceInterface.List(ctx, opts))
}

func (r signingIn) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, sub ...string) (*unstructured.Unstructured, error) {
	return created(ctx, r.s, r.resource, r.ResourceInterface, obj, opts, sub)
}

func (r signingIn) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string) (*unstructured.Unstructured, error) {
	return updated(ctx, r.s, r.resource, r.ResourceInterface, obj, opts, sub)
}

// The mark is of the content the cluster stores, which is not always the
// content it is sent: the definition of a tracing policy fills in what a
// manifest leaves out (return: false, and so on), and an admission webhook can
// change more. So the write is first asked for without being made (a dry
// run), which answers with the policy as it would be stored; that content is
// then signed and sent. One request more for each write.
//
// A dry run that fails, or takes longer than dryRunFor, does not stop the
// write: the policy is signed as it is sent. Where the cluster then stores
// another content, the mark does not fit and the Audit Log has Sentinel's own
// change as one made outside it, which is the lesser harm.
//
// asRead is for a write that sends a policy as it was read from the cluster
// with only its actions changed, where nothing is left to fill in: Set all to
// Monitoring, which has many to write and no time.
type readKey struct{}

func asRead(ctx context.Context) context.Context { return context.WithValue(ctx, readKey{}, true) }

// asStored gives a policy that is about to be written the content the
// cluster says it would store, when it says. It answers with an error only
// when that is the answer the write itself would get: the policy is there
// already, is gone, or was changed since it was read.
func asStored(ctx context.Context, obj *unstructured.Unstructured, ask func(context.Context) (*unstructured.Unstructured, error)) error {
	ctx, cancel := context.WithTimeout(ctx, dryRunFor)
	defer cancel()
	would, err := ask(ctx)
	switch {
	case err == nil:
		obj.Object["spec"] = would.Object["spec"]
	case k8serrors.IsConflict(err), k8serrors.IsAlreadyExists(err), k8serrors.IsNotFound(err):
		return err
	default:
		log.Printf("policy %s: the cluster did not say what it would store (%v); written as it is sent", policyKey(obj.GetNamespace(), obj.GetName()), err)
	}
	return nil
}

func created(ctx context.Context, s *Store, resource string, ri dynamic.ResourceInterface, obj *unstructured.Unstructured, opts metav1.CreateOptions, sub []string) (*unstructured.Unstructured, error) {
	obj = obj.DeepCopy()
	if len(sub) > 0 || len(opts.DryRun) > 0 {
		return ri.Create(ctx, obj, opts, sub...)
	}
	dry := opts
	dry.DryRun = []string{metav1.DryRunAll}
	if err := asStored(ctx, obj, func(ctx context.Context) (*unstructured.Unstructured, error) { return ri.Create(ctx, obj, dry) }); err != nil {
		return nil, err
	}
	s.sign(resource, obj)
	made, err := ri.Create(ctx, obj, opts)
	if err == nil {
		s.wrote(resource, "", made)
	}
	return made, err
}

func updated(ctx context.Context, s *Store, resource string, ri dynamic.ResourceInterface, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub []string) (*unstructured.Unstructured, error) {
	obj = obj.DeepCopy()
	if len(sub) > 0 || len(opts.DryRun) > 0 {
		return ri.Update(ctx, obj, opts, sub...)
	}
	if ctx.Value(readKey{}) == nil {
		dry := opts
		dry.DryRun = []string{metav1.DryRunAll}
		if err := asStored(ctx, obj, func(ctx context.Context) (*unstructured.Unstructured, error) { return ri.Update(ctx, obj, dry) }); err != nil {
			return nil, err
		}
	}
	s.sign(resource, obj)
	over := obj.GetResourceVersion()
	made, err := ri.Update(ctx, obj, opts)
	if err == nil && specHash(made) != specHash(obj) {
		log.Printf("policy %s: the cluster stored another content than it was sent, so Sentinel's mark does not fit it and the Audit Log will have this change as made outside Sentinel", policyKey(obj.GetNamespace(), obj.GetName()))
	}
	if err == nil {
		s.wrote(resource, over, made)
	}
	return made, err
}

// What Sentinel reads and writes for a change of its own is looked at as it
// passes, like what the watch tells. The watch can have ended, and the
// listing that follows shows only how a policy is by then: a change from
// outside that Sentinel then wrote over, or one made over a write of
// Sentinel's, could not be told from it. What Sentinel read in between, and
// what it was answered, is how the policy was at that moment.
func got(s *Store, resource string, sub []string) func(*unstructured.Unstructured, error) (*unstructured.Unstructured, error) {
	return func(obj *unstructured.Unstructured, err error) (*unstructured.Unstructured, error) {
		if err == nil && len(sub) == 0 {
			s.fetched(resource, obj)
		}
		return obj, err
	}
}

func listed(s *Store, resource string) func(*unstructured.UnstructuredList, error) (*unstructured.UnstructuredList, error) {
	return func(list *unstructured.UnstructuredList, err error) (*unstructured.UnstructuredList, error) {
		if err == nil {
			for i := range list.Items {
				s.fetched(resource, &list.Items[i])
			}
		}
		return list, err
	}
}

// fetched takes a policy as Sentinel read it, when that is news: its kind
// was listed (before that nothing can be told from it), and it is not at the
// version it was looked at last.
func (s *Store) fetched(resource string, obj *unstructured.Unstructured) {
	o := &s.outside
	o.mu.Lock()
	p := o.seen[string(obj.GetUID())]
	news := o.listed[resource] && p != nil && p.Version != obj.GetResourceVersion()
	if p == nil {
		// One that is not remembered is new only above every version seen: a
		// policy deleted since the cluster answered is below, or at it.
		v, err := strconv.ParseUint(obj.GetResourceVersion(), 10, 64)
		news = o.listed[resource] && err == nil && v > o.high
	}
	o.mu.Unlock()
	if news {
		// A copy: whoever asked changes what it was given.
		s.sawPolicy(resource, obj.DeepCopy(), readNow)
	}
}

// wrote takes the answer to a write of Sentinel's, when the policy it was
// written over is the one that was looked at last. Otherwise the watch has
// what lies between still to tell, and tells this after it.
func (s *Store) wrote(resource, over string, made *unstructured.Unstructured) {
	o := &s.outside
	o.mu.Lock()
	p := o.seen[string(made.GetUID())]
	next := o.listed[resource] && (p == nil && over == "" || p != nil && p.Version == over)
	o.mu.Unlock()
	if next {
		s.sawPolicy(resource, made.DeepCopy(), watched)
	}
}

// StartOutside watches the tracing policies and tells record of every one
// that something other than Sentinel made, changed or deleted. file is where
// what the policies were like is kept between one Sentinel and the next:
// with it, what was changed while none ran is found when this one starts.
// Without one that can be read, the policies are taken as they are.
//
// record says whether the change is written; one that is not is tried again.
// written says whether a change is in the log already: a Sentinel killed
// after writing it, or one beside this, has said it.
func (s *Store) StartOutside(ctx context.Context, file string, record func(OutsideChange) bool, written func(id string) bool) {
	o := &s.outside
	o.mu.Lock()
	o.file, o.record, o.written = file, record, written
	o.load()
	o.mu.Unlock()
	for _, gvr := range []schema.GroupVersionResource{tracingPolicyGVR, tracingPolicyNamespacedGVR} {
		// Listed before this returns: what the caller starts next can write
		// policies (a change, or a Set all, left unfinished by the Sentinel
		// before), and what was changed while none ran is told from that only
		// when it was looked at first.
		first, cancel := context.WithTimeout(ctx, firstListFor)
		from, ok := s.listOutside(first, gvr)
		cancel()
		o.running.Go(func() { s.watchOutside(ctx, gvr, from, ok) })
	}
	o.running.Go(func() {
		t := time.NewTicker(outsideTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				// Stopped in the ordinary way: what the tick would have kept.
				o.mu.Lock()
				o.save()
				o.mu.Unlock()
				return
			case <-t.C:
				s.settleOutside()
			}
		}
	})
}

// listOutside lists one kind of tracing policy and says from which version
// on it can be watched, when it could be listed.
func (s *Store) listOutside(ctx context.Context, gvr schema.GroupVersionResource) (from string, ok bool) {
	// Not as something Sentinel reads in passing: this is the listing.
	client := s.client
	if own, ok := client.(signing); ok {
		client = own.Interface
	}
	list, err := client.Resource(gvr).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", false
	}
	s.listedOutside(gvr.Resource, list.Items)
	return list.GetResourceVersion(), true
}

// watchOutside follows one kind of tracing policy from a version on. A watch
// ends every so often; the next one takes up where it ended, so that every
// change is seen as one. Only when the cluster no longer has that far back
// are the policies listed again, which shows them as they are by then.
func (s *Store) watchOutside(ctx context.Context, gvr schema.GroupVersionResource, from string, listed bool) {
	ri := s.client.Resource(gvr)
	for ctx.Err() == nil {
		if !listed {
			if from, listed = s.listOutside(ctx, gvr); !listed {
				// No such kind while Tetragon is not installed.
				sleepCtx(ctx, 2*outsideTick)
				continue
			}
		}
		w, err := ri.Watch(ctx, metav1.ListOptions{ResourceVersion: from, AllowWatchBookmarks: true})
		if err != nil {
			listed = false
			sleepCtx(ctx, outsideAgain)
			continue
		}
		from, listed = s.followOutside(ctx, gvr.Resource, w, from)
		w.Stop()
		sleepCtx(ctx, outsideAgain)
	}
}

// followOutside takes what a watch tells until it ends, and says from which
// version the next one goes on, or that the policies have to be listed.
func (s *Store) followOutside(ctx context.Context, resource string, w watch.Interface, from string) (string, bool) {
	for {
		var ev watch.Event
		var open bool
		select {
		case <-ctx.Done():
			return from, true
		case ev, open = <-w.ResultChan():
		}
		if !open {
			return from, true
		}
		obj, ok := ev.Object.(*unstructured.Unstructured)
		if !ok || ev.Type == watch.Error {
			// The version asked for is gone, or something else the next watch
			// would be told again: listed.
			return "", false
		}
		switch ev.Type {
		case watch.Added, watch.Modified:
			s.sawPolicy(resource, obj, watched)
		case watch.Deleted:
			s.policyGone(resource, string(obj.GetUID()), obj, watched)
		}
		if v := obj.GetResourceVersion(); v != "" {
			from = v
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// load reads the memory. The caller holds the lock.
func (o *outside) load() {
	o.seen, o.listed = map[string]*knownPolicy{}, map[string]bool{}
	if o.deleted == nil {
		o.deleted = map[string]time.Time{}
	}
	if o.file == "" {
		return
	}
	data, err := os.ReadFile(o.file)
	if err != nil {
		return
	}
	var kept keptPolicies
	if err := json.Unmarshal(data, &kept); err != nil || kept.Policies == nil {
		log.Printf("tracing policies as they were (%s) cannot be read, and are taken as they are now: %v", o.file, err)
		return
	}
	o.seen, o.high, o.known = kept.Policies, kept.High, true
}

// keptPolicies is the memory as it is kept in its file.
type keptPolicies struct {
	High     uint64                  `json:"high"`
	Policies map[string]*knownPolicy `json:"policies"`
}

// save writes the memory when it changed. The caller holds the lock.
func (o *outside) save() {
	if !o.dirty || o.file == "" {
		return
	}
	data, _ := json.Marshal(keptPolicies{o.high, o.seen})
	tmp := o.file + ".tmp"
	err := os.WriteFile(tmp, data, 0o600)
	if err == nil {
		err = os.Rename(tmp, o.file)
	}
	if err != nil {
		// A full volume: tried again at the next tick.
		return
	}
	o.dirty, o.urgent = false, false
}

// sayOnce writes a change to the log, unless it is there. Two Sentinels run
// side by side while one replaces the other, on the same volume; both see
// every change, and a Sentinel does not read from the log what the other
// wrote there meanwhile. So what was said is kept in a file beside the
// memory as well, which is read and added to under a lock.
//
// The log itself is searched once for a change: it can have it from a
// Sentinel that was killed before it kept that it had said it. A change the
// log does not take for a while is not searched for at every try.
func (o *outside) sayOnce(c OutsideChange, p *knownPolicy) bool {
	if o.written != nil && p.asked != c.ID {
		if o.written(c.ID) {
			return true
		}
		p.asked = c.ID
	}
	if o.file == "" {
		return o.record(c)
	}
	f, err := os.OpenFile(o.file+".said", os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return o.record(c)
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) == nil {
		defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}
	data, _ := io.ReadAll(f)
	ids := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if slices.Contains(ids, c.ID) {
		return true
	}
	if !o.record(c) {
		return false
	}
	// The newest are what another Sentinel can still be about to say.
	if len(ids) >= 2*saidKept {
		if f.Truncate(0) == nil {
			_, _ = f.WriteString(strings.Join(ids[len(ids)-saidKept:], "\n") + "\n")
		}
	}
	_, _ = f.WriteString(c.ID + "\n")
	return true
}

// How many changes are remembered as said, at least.
const saidKept = 2000

// manifestOf is a policy as it is kept and shown: without what the API server
// keeps of who wrote which field.
func manifestOf(obj *unstructured.Unstructured) string {
	c := obj.DeepCopy()
	c.SetManagedFields(nil)
	data, err := yaml.Marshal(c.Object)
	if err != nil {
		return ""
	}
	return string(data)
}

// listedOutside takes one kind of policy as it was listed: each as it is, and
// what is remembered and no longer there as gone.
func (s *Store) listedOutside(resource string, items []unstructured.Unstructured) {
	o := &s.outside
	o.mu.Lock()
	how := relisted
	if !o.listed[resource] {
		how = atStart
	}
	there := map[string]bool{}
	o.mu.Unlock()
	for i := range items {
		there[string(items[i].GetUID())] = true
		s.sawPolicy(resource, &items[i], how)
	}
	o.mu.Lock()
	o.listed[resource] = true
	var gone []string
	for uid, p := range o.seen {
		if p.Resource == resource && !there[uid] && !p.gone {
			gone = append(gone, uid)
		}
	}
	// Both kinds listed with no memory: from here on there is one.
	if len(o.listed) == 2 && !o.known {
		o.known, o.dirty = true, true
	}
	o.mu.Unlock()
	sort.Strings(gone)
	for _, uid := range gone {
		s.policyGone(resource, uid, nil, how)
	}
	o.mu.Lock()
	o.save()
	o.mu.Unlock()
}

// sawPolicy takes a policy as it is now; how says where from.
func (s *Store) sawPolicy(resource string, obj *unstructured.Unstructured, how int) {
	o := &s.outside
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen == nil {
		o.load()
	}
	// A temporary policy is part of a change of Sentinel's, and no policy. It
	// proves itself in a second write: until then it was seen as one.
	if s.isBridge(obj) {
		if _, ok := o.seen[string(obj.GetUID())]; ok {
			delete(o.seen, string(obj.GetUID()))
			o.dirty = true
		}
		return
	}
	uid, hash := string(obj.GetUID()), specHash(obj)
	base, mark := s.markOf(resource, obj)
	away, gap := how == atStart, how == relisted || how == readNow
	p := o.seen[uid]
	// A listing is how things are. Anything else can come after a later look
	// at the same policy (the watch, after what Sentinel read): it tells
	// nothing new then.
	if p != nil && how != atStart && how != relisted && p.Version != obj.GetResourceVersion() && notBefore(p.Version, obj.GetResourceVersion()) {
		return
	}
	var was keptOf
	if p == nil {
		p = &knownPolicy{Resource: resource}
		o.seen[uid] = p
		o.dirty = true
		// With no memory, what a first listing finds is taken as it is.
		taken := !o.known && !o.listed[resource]
		switch {
		case mark == markOwn && (taken || o.ownNew(base, obj)):
			p.Hash, p.Manifest = hash, manifestOf(obj)
		case taken:
			// No memory: taken as it is. Except one that carries a mark of
			// this install for another content: it was changed since Sentinel
			// wrote it, and how it was then is not known.
			p.Hash, p.Manifest = hash, manifestOf(obj)
			if mark == markNone && base != "" {
				p.Hash, p.Manifest = "?", ""
				p.Unsaid, p.Since, p.Until, p.Away, p.out = 1, time.Now(), time.Now(), true, obj
			}
		default:
			// Made by something else. The hash stays empty: it was not there.
			p.Unsaid, p.Since, p.Until, p.Away, p.out = 1, time.Now(), time.Now(), away, obj
		}
	} else if was = p.kept(); hash != p.contentNow() {
		// Sentinel's own when the mark is for this content and was made over
		// the version seen last, or a later one: a mark put back with the
		// content it was once made for names a version long past.
		own := mark == markOwn && !strings.HasPrefix(base, "new") && notBefore(base, p.Version)
		switch {
		case own && p.Unsaid == 0:
			p.Hash, p.Manifest = hash, manifestOf(obj)
		case own:
			// Over changes that are not yet said: they stay to be said.
		default:
			if p.Unsaid == 0 {
				p.Since, p.Away, p.Gap = time.Now(), away, gap
			}
			p.Unsaid++
			p.Changed, p.Until, p.out = obj.GetResourceVersion(), time.Now(), obj
		}
	}
	// Otherwise its labels, annotations or status: nothing Tetragon loads.
	p.Version, p.now, p.Last = obj.GetResourceVersion(), obj, ""
	if hash != p.Hash {
		p.Last = hash
	}
	p.Namespace, p.Name = obj.GetNamespace(), obj.GetName()
	o.sawVersion(p.Version)
	// The version alone is not worth writing the memory for: a policy whose
	// labels or status something writes every second would have the whole
	// file written every second. The memory is as good with an older one.
	if p.kept() != was {
		o.dirty = true
	}
	s.settle(uid, p)
	if o.urgent && !away {
		o.save()
	}
}

// keptOf is what of a policy the memory is written for when it changes.
type keptOf struct {
	hash, last, changed string
	unsaid              int
}

func (p *knownPolicy) kept() keptOf { return keptOf{p.Hash, p.Last, p.Changed, p.Unsaid} }

// contentNow is the content a policy had when it was looked at last.
func (p *knownPolicy) contentNow() string {
	if p.now != nil {
		return specHash(p.now)
	}
	if p.Last != "" {
		return p.Last
	}
	return p.Hash
}

// policyGone takes a policy as deleted. last is the object as it was, when
// the watch gave it; how as for sawPolicy.
func (s *Store) policyGone(resource, uid string, last *unstructured.Unstructured, how int) {
	o := &s.outside
	o.mu.Lock()
	defer o.mu.Unlock()
	p := o.seen[uid]
	if p == nil || p.gone {
		return
	}
	o.dirty = true
	// A deletion has a version of its own, above every one the policy had.
	if last != nil {
		o.sawVersion(last.GetResourceVersion())
	}
	if s.ownDeletion(resource, uid, last) {
		// What was changed from outside before it, and is not yet said, is
		// said now or not at all.
		s.settle(uid, p)
		delete(o.seen, uid)
		// Kept at once: the next Sentinel would find it gone and nothing that
		// says Sentinel deleted it.
		o.save()
		return
	}
	if p.Unsaid == 0 {
		p.Since, p.Away, p.Gap = time.Now(), how == atStart, how == relisted
	}
	p.Unsaid++
	p.Until = time.Now()
	if last != nil {
		p.Version = last.GetResourceVersion()
	}
	p.now, p.out, p.gone = nil, nil, true
	s.settle(uid, p)
	if o.urgent && how != atStart {
		o.save()
	}
}

// settleOutside tries again to say what is not yet said, and saves.
func (s *Store) settleOutside() {
	o := &s.outside
	o.mu.Lock()
	defer o.mu.Unlock()
	uids := make([]string, 0, len(o.seen))
	for uid, p := range o.seen {
		if p.Unsaid > 0 {
			uids = append(uids, uid)
		}
	}
	sort.Strings(uids)
	for _, uid := range uids {
		s.settle(uid, o.seen[uid])
	}
	for uid, at := range o.deleted {
		if time.Since(at) > ownDeleteFor {
			delete(o.deleted, uid)
		}
	}
	o.save()
}

// settle says what is not yet said of one policy, when the log takes it and
// the policy has not had its share of entries. The caller holds the lock.
func (s *Store) settle(uid string, p *knownPolicy) {
	o := &s.outside
	if p.Unsaid == 0 || o.record == nil {
		return
	}
	now := time.Now()
	for len(p.said) > 0 && now.Sub(p.said[0]) > outsideWindow {
		p.said = p.said[1:]
	}
	if len(p.said) >= outsideEntries {
		return
	}
	c := OutsideChange{
		ID:        "outside:" + uid + ":" + p.Changed,
		Verb:      "update",
		Namespace: p.Namespace, Name: p.Name, ResourceVersion: p.Version,
		Before: p.Manifest, Times: p.Unsaid, Since: p.Since, Until: p.Until, Away: p.Away, Gap: p.Gap,
	}
	hash, manifest := "", ""
	switch {
	case p.gone:
		c.Verb, c.ID = "delete", "outside:"+uid+":deleted"
	default:
		// As the last change from outside left it, where that is known: what
		// Sentinel changed since is Sentinel's, and is accounted for with it.
		at := p.out
		if at == nil {
			at = p.now
		}
		c.After, c.Owner, c.ResourceVersion = manifestOf(at), ownerOf(at), at.GetResourceVersion()
		c.By, c.Own = writerOf(at)
		// How the policy is now can be of a change of Sentinel's since.
		c.Own = c.Own && p.out != nil
		hash, manifest = specHash(p.now), manifestOf(p.now)
		if p.Hash == "" {
			c.Verb, c.ID = "create", "outside:"+uid+":made"
		}
	}
	if !o.sayOnce(c, p) {
		return
	}
	p.said = append(p.said, now)
	p.Unsaid, p.Since, p.Until, p.Away, p.Gap, p.out = 0, time.Time{}, time.Time{}, false, false, nil
	p.Hash, p.Manifest, p.Last = hash, manifest, ""
	o.dirty, o.urgent = true, true
	if p.gone {
		delete(o.seen, uid)
	}
}

// sawVersion keeps the highest version seen of any policy.
func (o *outside) sawVersion(version string) {
	if v, err := strconv.ParseUint(version, 10, 64); err == nil && v > o.high {
		o.high = v
	}
}

// writerOf is the name of the client that wrote a policy's content last, as
// the API server keeps it on the object. A client names itself: kubectl says
// kubectl-edit or kubectl-client-side-apply, and anything can say anything.
//
// Asked of a policy that was changed from outside, so Sentinel's own name
// is no answer: it is there from a change of Sentinel's before, at a time the
// object keeps to the second only. Nor is there an answer when two others
// wrote in the same second. own says Sentinel's client wrote last and no
// other did in that second.
func writerOf(obj *unstructured.Unstructured) (by string, own bool) {
	var last []string
	var at time.Time
	for _, f := range obj.GetManagedFields() {
		if f.FieldsV1 == nil || f.Time == nil || !strings.Contains(string(f.FieldsV1.Raw), `"f:spec"`) {
			continue
		}
		if f.Time.Time.After(at) {
			last, at, own = nil, f.Time.Time, false
		}
		if !f.Time.Time.Equal(at) {
			continue
		}
		if f.Manager == ownClient {
			own = true
		} else {
			last = append(last, f.Manager)
		}
	}
	if len(last) != 1 {
		return "", own && len(last) == 0
	}
	return last[0], false
}
