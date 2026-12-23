package audit

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// The fourth review: requests sent at once wrote past the budget, because each
// was let in on what the ones before it had written, not on what they would.

// large is a change whose entry is near the most an entry may be.
func large(user string, i int) Entry {
	e := change(i)
	e.User, e.Name, e.Reserved = user, fmt.Sprint("c", i), true
	e.Before, e.After = strings.Repeat("a: b\n", 6000), strings.Repeat("a: c\n", 6000)
	return e
}

// However many requests an account has under way at once, what it adds to the
// log is no more than its budget; and however many accounts, no more than the
// ceiling of all of them.
func TestRequestsAtOnceCannotWritePastTheBudget(t *testing.T) {
	flood := func(l *testLog, accounts, each int) (wrote int64) {
		before := l.bytes()
		var wg sync.WaitGroup
		for a := 0; a < accounts; a++ {
			for c := 0; c < each; c++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					user := fmt.Sprint("acct", a)
					// Until it has been refused often enough to be sure.
					for i, refused := 0, 0; refused < 200; i++ {
						if l.Reserve(user, false) == nil {
							l.Record(large(user, c*100000+i))
						} else {
							refused++
							runtime.Gosched()
						}
					}
				}()
			}
		}
		wg.Wait()
		return l.bytes() - before
	}
	l := newLog(t)
	if wrote := flood(l, 1, 300); wrote > budgetBurst || wrote < budgetBurst-2*maxLine {
		t.Errorf("one account with 300 requests at once wrote %d bytes; its budget is %d", wrote, budgetBurst)
	}
	l = newLog(t)
	wrote := flood(l, 6, 100)
	// The log's own entry, that the ceiling was reached, is not an account's.
	if said := int64(maxSummaryLine); wrote > ceilingBurst+said || wrote < ceilingBurst-2*maxLine {
		t.Errorf("six accounts with 100 requests at once each wrote %d bytes; the ceiling is %d", wrote, ceilingBurst)
	}
	if !l.Usage().Ceiling {
		t.Error("the ceiling is not said to be reached")
	}
}

// What is set aside for a request that then wrote less, or nothing, is given
// back: being refused costs an account nothing.
func TestWhatWasSetAsideIsGivenBack(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 500; i++ {
		if err := l.Reserve("root", false); err != nil {
			t.Fatalf("the %dth request that was then refused: %v", i, err)
		}
		e := refusal("root", fmt.Sprint(i))
		e.Reserved = true
		l.Record(e)
	}
	l.mu.Lock()
	left, all := l.budgets["root"].left, l.Store.all.left
	l.mu.Unlock()
	if left != budgetBurst || all != ceilingBurst {
		t.Errorf("after 500 refusals the account has %.0f of %d left, and all accounts %.0f of %d", left, budgetBurst, all, ceilingBurst)
	}
	// A small change costs what it wrote, not what was set aside for it.
	before := l.bytes()
	if err := l.Reserve("root", false); err != nil {
		t.Fatal(err)
	}
	e := change(1)
	e.Reserved = true
	l.Record(e)
	l.mu.Lock()
	left = l.budgets["root"].left
	l.mu.Unlock()
	if cost, wrote := budgetBurst-left, float64(l.bytes()-before); cost != wrote {
		t.Errorf("a change of %.0f bytes cost %.0f", wrote, cost)
	}
}

// At the ceiling of all accounts, what an administrator does to take an
// account away is still let in; at the account's own budget it is not.
func TestTheCeilingDoesNotRefuseWhatTakesAnAccountAway(t *testing.T) {
	l := newLog(t)
	l.opts.NoSync = true
	for a, wrote := 0, true; wrote; a++ {
		user := fmt.Sprint("acct", a)
		wrote = false
		for i := 0; l.Reserve(user, false) == nil; i++ {
			l.Record(large(user, i))
			wrote = true
		}
	}
	if err := l.Reserve("root", false); err != ErrCeiling {
		t.Fatalf("a change at the ceiling: %v", err)
	}
	if err := l.Reserve("root", true); err != nil {
		t.Errorf("taking an account away at the ceiling: %v", err)
	}
	if err := l.Reserve("acct0", true); err != ErrBudget {
		t.Errorf("by an account that has spent its own budget: %v", err)
	}
}
