package audit

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The fifth review: what the ceiling of all accounts does not refuse (an
// administrator taking an account away) was held to each administrator's own
// budget only, and administrators can be made without end.

// However many administrators there are, what they write past the ceiling by
// taking accounts away has a limit of its own, and the log says when it is
// reached.
func TestWhatTakesAccountsAwayHasALimitOfItsOwn(t *testing.T) {
	l := newLog(t)
	l.opts.NoSync = true
	// Every other change has reached the ceiling.
	for a, wrote := 0, true; wrote; a++ {
		user := fmt.Sprint("acct", a)
		wrote = false
		for i := 0; l.Reserve(user, false) == nil; i++ {
			l.Record(large(user, i))
			wrote = true
		}
	}
	before := l.bytes()
	// Forty administrators, each with a budget of its own that none of them
	// comes near.
	refused := 0
	for a := 0; a < 40; a++ {
		user := fmt.Sprint("admin", a)
		for i := 0; i < 2000; i++ {
			err := l.Reserve(user, true)
			if err == ErrApart {
				refused++
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v", user, err)
			}
			e := large(user, i)
			e.Apart = true
			l.Record(e)
		}
	}
	wrote := l.bytes() - before
	if said := int64(maxSummaryLine); wrote > apartBurst+said || wrote < apartBurst-2*maxLine {
		t.Errorf("forty administrators wrote %d bytes by taking accounts away; the limit is %d", wrote, apartBurst)
	}
	if refused == 0 || !l.Usage().Apart || !l.Usage().Ceiling {
		t.Errorf("refused %d, and the log says of its limits: %+v", refused, l.Usage())
	}
	said := false
	for _, e := range l.all(Query{Kinds: []string{KindLog}}) {
		full, _ := l.Get(e.ID)
		said = said || full.Action == ActionCeiling && len(full.Changes) > 0 && strings.HasPrefix(full.Reason, "administrators")
	}
	if !said {
		t.Error("the log has no entry saying that limit was reached")
	}
	// It is its own: with room under the ceiling again, other changes go on
	// while these are still refused, and the other way round.
	l.mu.Lock()
	l.Store.all.left = ceilingBurst
	l.mu.Unlock()
	if err := l.Reserve("someone", false); err != nil {
		t.Errorf("another change, with room under the ceiling: %v", err)
	}
	if err := l.Reserve("someone", true); err != ErrApart {
		t.Errorf("taking an account away, with none of its own room left: %v", err)
	}
	// And it comes back with time: an hour gives thirty megabytes of it.
	l.clock.add(10 * time.Minute)
	if err := l.Reserve("someone", true); err != nil {
		t.Errorf("ten minutes later: %v", err)
	}
	if l.Usage().Apart {
		t.Error("the limit is still said to be reached")
	}
}
