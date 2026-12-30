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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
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
	// Owner is what applies the policy from a repository, when something does.
	Owner *PolicyOwner
	// Times is how many changes this stands for, and Since when the first was.
	Times int
	Since time.Time
	// Away says it was found when Sentinel started: made while none ran.
	Away bool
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
	Away   bool      `json:"away,omitempty"`

	// As it is now, once it was looked at; gone when it is no longer there.
	now  *unstructured.Unstructured
	gone bool
	// When its entries of the last while were written.
	said []time.Time
}

type outside struct {
	mu   sync.Mutex
	file string
	// By uid. known says the memory was read, or made: until then nothing can
	// be told of what a policy was.
	seen  map[string]*knownPolicy
	known bool
	dirty bool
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
// asRead is for a write that sends a policy as it was read from the cluster
// with only its actions changed, where nothing is left to fill in: Set all to
// Monitoring, which has many to write and no time.
type readKey struct{}

func asRead(ctx context.Context) context.Context { return context.WithValue(ctx, readKey{}, true) }

func created(ctx context.Context, s *Store, resource string, ri dynamic.ResourceInterface, obj *unstructured.Unstructured, opts metav1.CreateOptions, sub []string) (*unstructured.Unstructured, error) {
	obj = obj.DeepCopy()
	if len(sub) == 0 && len(opts.DryRun) == 0 {
		dry := opts
		dry.DryRun = []string{metav1.DryRunAll}
		would, err := ri.Create(ctx, obj, dry)
		if err != nil {
			return nil, err
		}
		obj.Object["spec"] = would.Object["spec"]
	}
	s.sign(resource, obj)
	return ri.Create(ctx, obj, opts, sub...)
}

func updated(ctx context.Context, s *Store, resource string, ri dynamic.ResourceInterface, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub []string) (*unstructured.Unstructured, error) {
	obj = obj.DeepCopy()
	if ctx.Value(readKey{}) == nil && len(sub) == 0 && len(opts.DryRun) == 0 {
		dry := opts
		dry.DryRun = []string{metav1.DryRunAll}
		would, err := ri.Update(ctx, obj, dry)
		if err != nil {
			return nil, err
		}
		obj.Object["spec"] = would.Object["spec"]
	}
	s.sign(resource, obj)
	made, err := ri.Update(ctx, obj, opts, sub...)
	if err == nil && specHash(made) != specHash(obj) {
		log.Printf("policy %s: the cluster stored another content than it was sent, so Sentinel's mark does not fit it and the Audit Log will have this change as made outside Sentinel", policyKey(obj.GetNamespace(), obj.GetName()))
	}
	return made, err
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
		o.running.Go(func() { s.watchOutside(ctx, gvr) })
	}
	o.running.Go(func() {
		t := time.NewTicker(outsideTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.settleOutside()
			}
		}
	})
}

// watchOutside follows one kind of tracing policy: listed, then watched from
// there, and listed again whenever the watch ends.
func (s *Store) watchOutside(ctx context.Context, gvr schema.GroupVersionResource) {
	ri := s.client.Resource(gvr)
	for ctx.Err() == nil {
		list, err := ri.List(ctx, metav1.ListOptions{})
		if err != nil {
			// No such kind while Tetragon is not installed.
			sleepCtx(ctx, 2*outsideTick)
			continue
		}
		s.listedOutside(gvr.Resource, list.Items)
		w, err := ri.Watch(ctx, metav1.ListOptions{ResourceVersion: list.GetResourceVersion()})
		if err != nil {
			sleepCtx(ctx, time.Second)
			continue
		}
		for open := true; open; {
			var ev watch.Event
			select {
			case <-ctx.Done():
				w.Stop()
				return
			case ev, open = <-w.ResultChan():
			}
			obj, ok := ev.Object.(*unstructured.Unstructured)
			if !ok || ev.Type == watch.Error {
				break
			}
			switch ev.Type {
			case watch.Added, watch.Modified:
				s.sawPolicy(gvr.Resource, obj, false)
			case watch.Deleted:
				s.policyGone(gvr.Resource, string(obj.GetUID()), obj, false)
			}
		}
		w.Stop()
		sleepCtx(ctx, time.Second)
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
	o.dirty = false
}

// sayOnce writes a change to the log, unless it is there. Two Sentinels run
// side by side while one replaces the other, on the same volume; both see
// every change, and a Sentinel does not read from the log what the other
// wrote there meanwhile. So what was said is kept in a file beside the
// memory as well, which is read and added to under a lock.
func (o *outside) sayOnce(c OutsideChange) bool {
	if o.written != nil && o.written(c.ID) {
		return true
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
	first := !o.listed[resource]
	there := map[string]bool{}
	o.mu.Unlock()
	for i := range items {
		there[string(items[i].GetUID())] = true
		s.sawPolicy(resource, &items[i], first)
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
		s.policyGone(resource, uid, nil, first)
	}
	o.mu.Lock()
	o.save()
	o.mu.Unlock()
}

// sawPolicy takes a policy as it is now. away says it was read when this
// Sentinel started: what differs from the memory was changed while none ran.
func (s *Store) sawPolicy(resource string, obj *unstructured.Unstructured, away bool) {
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
	p := o.seen[uid]
	if p == nil {
		p = &knownPolicy{Resource: resource}
		o.seen[uid] = p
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
				p.Unsaid, p.Since, p.Away = 1, time.Now(), true
			}
		default:
			// Made by something else. The hash stays empty: it was not there.
			p.Unsaid, p.Since, p.Away = 1, time.Now(), away
		}
	} else if was := p.contentNow(); hash != was {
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
				p.Since, p.Away = time.Now(), away
			}
			p.Unsaid++
			p.Changed = obj.GetResourceVersion()
		}
	}
	// Otherwise its labels, annotations or status: nothing Tetragon loads.
	p.Version, p.now, p.Last = obj.GetResourceVersion(), obj, ""
	if hash != p.Hash {
		p.Last = hash
	}
	p.Namespace, p.Name = obj.GetNamespace(), obj.GetName()
	if v, err := strconv.ParseUint(p.Version, 10, 64); err == nil && v > o.high {
		o.high = v
	}
	o.dirty = true
	s.settle(uid, p)
	// What a policy is like is kept at once when it is watched: a Sentinel
	// killed right after a change of its own finds it remembered.
	if !away {
		o.save()
	}
}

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
// the watch gave it; away as for sawPolicy.
func (s *Store) policyGone(resource, uid string, last *unstructured.Unstructured, away bool) {
	o := &s.outside
	o.mu.Lock()
	defer o.mu.Unlock()
	p := o.seen[uid]
	if p == nil || p.gone {
		return
	}
	o.dirty = true
	if s.ownDeletion(resource, uid, last) {
		// What was changed from outside before it, and is not yet said, is
		// said now or not at all.
		s.settle(uid, p)
		delete(o.seen, uid)
		return
	}
	if p.Unsaid == 0 {
		p.Since, p.Away = time.Now(), away
	}
	p.Unsaid++
	if last != nil {
		p.Version = last.GetResourceVersion()
	}
	p.now, p.gone = nil, true
	s.settle(uid, p)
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
		Before: p.Manifest, Times: p.Unsaid, Since: p.Since, Away: p.Away,
	}
	hash := ""
	switch {
	case p.gone:
		c.Verb, c.ID = "delete", "outside:"+uid+":deleted"
	default:
		c.After, c.By, c.Owner = manifestOf(p.now), writerOf(p.now), ownerOf(p.now)
		hash = specHash(p.now)
		if p.Hash == "" {
			c.Verb, c.ID = "create", "outside:"+uid+":made"
		}
	}
	if !o.sayOnce(c) {
		return
	}
	p.said = append(p.said, now)
	p.Unsaid, p.Since, p.Away = 0, time.Time{}, false
	p.Hash, p.Manifest, p.Last = hash, c.After, ""
	o.dirty = true
	if p.gone {
		delete(o.seen, uid)
	}
}

// writerOf is the name of the client that wrote a policy's content last, as
// the API server keeps it on the object. A client names itself: kubectl says
// kubectl-edit or kubectl-client-side-apply, and anything can say anything.
func writerOf(obj *unstructured.Unstructured) string {
	var by string
	var at time.Time
	for _, f := range obj.GetManagedFields() {
		if f.FieldsV1 == nil || !strings.Contains(string(f.FieldsV1.Raw), `"f:spec"`) {
			continue
		}
		if f.Time == nil || !f.Time.Time.Before(at) {
			by = f.Manager
			if f.Time != nil {
				at = f.Time.Time
			}
		}
	}
	return by
}
