package k8s

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Whoever may write a tracing policy may write any label, name and annotation
// on it, with Sentinel's editor or with kubectl. So none of those says that an
// object is a temporary policy of Sentinel's: one that only says so of itself
// would be hidden from every list while it enforces, and could have Sentinel
// write its content over the policy it names.
//
// What says so is a proof: a keyed hash, in an annotation, of the object's own
// uid, its name, its content, the policy it is for and everything recorded of
// the change. The key is not in the cluster's policies and not in any answer
// of Sentinel's. The uid is given by the API server and never twice, so a copy
// of a temporary policy that was genuine, made after it, has another and
// proves nothing.
//
// Anything without a valid proof is an ordinary policy, whatever it carries:
// listed, counted, switched by Set all to Monitoring, deletable.
const annotationBridgeProof = "sentinel.io/bridge-proof"

// ErrReserved is for a policy that asks for what marks a temporary policy.
var ErrReserved = errors.New("the name prefix " + bridgePrefix + ", the label " + BridgeLabel + " and the annotations " + BridgeLabel + "-… are reserved for Sentinel")

// reserved reports whether an object asks for a name, a label or an
// annotation that marks a temporary policy.
func reserved(obj *unstructured.Unstructured) bool {
	if strings.HasPrefix(obj.GetName(), bridgePrefix) {
		return true
	}
	for k := range obj.GetLabels() {
		if strings.HasPrefix(k, BridgeLabel) {
			return true
		}
	}
	for k := range obj.GetAnnotations() {
		if strings.HasPrefix(k, BridgeLabel) {
			return true
		}
	}
	return false
}

type bridgeKeys struct {
	mu sync.Mutex
	// Files that hold key material, the first that has some being the one new
	// proofs are made with. Read at every use: one of them is a Secret, which
	// can be made, or changed, while Sentinel runs.
	files []string
	// Files that were found to hold too little, and said so in the log.
	short map[string]bool
	// With no file: a key of this process. A Sentinel after this one cannot
	// check its proofs, and what it left is then an ordinary policy.
	own []byte
}

// SetBridgeKeys names the files that hold the key material for the proofs of
// temporary policies, in order of preference. Each Sentinel of an install has
// to be given the same, and material that outlives a restart, for one to take
// up what another started.
func (s *Store) SetBridgeKeys(files ...string) {
	s.bridgeKeys.mu.Lock()
	s.bridgeKeys.files = files
	s.bridgeKeys.mu.Unlock()
}

// keys are the keys a proof may have been made with. The first makes new ones.
func (k *bridgeKeys) keys() [][]byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out [][]byte
	for _, f := range k.files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// Shorter than this is no secret.
		material := strings.TrimSpace(string(data))
		if len(material) < 16 {
			if !k.short[f] {
				if k.short == nil {
					k.short = map[string]bool{}
				}
				k.short[f] = true
				log.Printf("bridge key: %s holds fewer than 16 characters and is not used", f)
			}
			continue
		}
		mac := hmac.New(sha256.New, []byte(material))
		mac.Write([]byte("sentinel.io/bridge-proof v1"))
		out = append(out, mac.Sum(nil))
	}
	if len(out) == 0 {
		if k.own == nil {
			k.own = make([]byte, 32)
			if _, err := rand.Read(k.own); err != nil {
				panic(err)
			}
		}
		out = append(out, k.own)
	}
	return out
}

// bridgeProof is the proof of a temporary policy under a key: over what the
// API server gave it and everything Sentinel acts on.
func bridgeProof(key []byte, b *unstructured.Unstructured) string {
	ann := b.GetAnnotations()
	said, _ := json.Marshal([]string{
		string(b.GetUID()), b.GetKind(), b.GetNamespace(), b.GetName(),
		ann[annotationBridgeFor], ann[annotationBridgeForUID], ann[annotationBridgeFrom],
		ann[annotationBridgeBy], ann[annotationBridgeStarted],
		ann[annotationBridgeWhat], ann[annotationBridgeWas], ann[annotationBridgeTo],
		specHash(b), ann[annotationBridgeMeta],
	})
	mac := hmac.New(sha256.New, key)
	mac.Write(said)
	return hex.EncodeToString(mac.Sum(nil))
}

// isBridge reports whether an object is a temporary policy that Sentinel
// made: as it was made, for the policy and the change it names.
func (s *Store) isBridge(item *unstructured.Unstructured) bool {
	if item.GetLabels()[BridgeLabel] != "true" || item.GetUID() == "" {
		return false
	}
	// The proof says who made it, not that it should still be there: one that
	// is being deleted, or whose change this Sentinel ended, is not hidden.
	if item.GetDeletionTimestamp() != nil || s.bridges.isEnded(string(item.GetUID())) {
		return false
	}
	// Between its creation and its proof, which needs the uid: only in the
	// Sentinel that is making it, under a name nobody could have known.
	if s.bridges.isMaking(policyKey(item.GetNamespace(), item.GetName())) {
		return true
	}
	return s.proven(item)
}

// proven reports whether an object carries the proof that Sentinel made it,
// as it is.
func (s *Store) proven(item *unstructured.Unstructured) bool {
	given, err := hex.DecodeString(item.GetAnnotations()[annotationBridgeProof])
	if err != nil || len(given) == 0 {
		return false
	}
	for _, key := range s.bridgeKeys.keys() {
		want, _ := hex.DecodeString(bridgeProof(key, item))
		if hmac.Equal(given, want) {
			return true
		}
	}
	return false
}
