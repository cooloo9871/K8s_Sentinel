package handler

import (
	"context"
	"sync"
	"time"
)

// Checking a password costs a hash, some 60 ms of a processor, and a sign-in
// is asked by anyone. Unbounded, a few hundred at once kept every processor
// the Pod may use busy for half a minute: the health probe went unanswered
// and the Pod was restarted. So few are checked at once, few wait, and an
// address has one under way at a time.
//
// There are three lines, each checked one at a time. An address an account
// that manages the system has signed in from stands in the first, an address
// any other account has signed in from in the second, and every other address
// in the third. The first is apart from the second because accounts that
// manage nothing can sign in, rightly, again and again from their own
// addresses, and a few of them filled the one line there was for both. Whoever asks from many addresses without a password that is right
// fills the third line and no more, so an administrator who signs in from
// where they have signed in before waits for one check, not for the flood.
// From an address that is new the wait is the flood's, or the answer is that
// Sentinel is busy; that answer is not counted among the address's attempts,
// so asking again is not held against it.
//
// The addresses are remembered for each account, a few for each, in memory.
// An account that signs in from many addresses forgets its own earlier ones
// and nobody else's. When there are more accounts than are remembered, the
// one that goes is the one that signed in longest ago among those that do
// not manage the system, so no such account puts an administrator's
// addresses out.
const (
	// How many addresses are remembered for an account, and for how many
	// accounts.
	signInEach     = 8
	signInAccounts = 4096
)

// How many may wait in each line. More are told to come back. The line of
// the other addresses is the longer, some ten seconds of checks: whoever asks
// again and again from fewer connections than that never fills it, and a
// sign-in from a new address then waits its turn behind them and gets it.
// Past that many connections it is told to come back, and gets in between
// them only by chance.
var signInLine = [3]int{16, 16, 128}

var signIns = newSignInGate()

func newSignInGate() *signInGate {
	return &signInGate{under: map[string]bool{}, known: map[string]int{}, admins: map[string]int{}, accounts: map[string]*signedIn{}}
}

// signedIn is where an account has signed in from, and when.
type signedIn struct {
	admin bool
	from  map[string]time.Time
	last  time.Time
}

type signInGate struct {
	mu       sync.Mutex
	under    map[string]bool // addresses with a check waiting or being made
	known    map[string]int  // addresses a sign-in succeeded from: by how many accounts
	admins   map[string]int  // of those, by how many accounts that manage the system
	accounts map[string]*signedIn
	lines    [3]sync.Mutex // held while a check is made: an administrator's, known, other
	waiting  [3]int
}

// How a sign-in that is not checked is answered.
const (
	signInGo   = iota // checked: call the func when done
	signInOne         // the address has one under way
	signInBusy        // the line is full
)

// enter waits for the address's turn to have a password checked. On signInGo
// the caller checks it and then calls done.
func (g *signInGate) enter(ctx context.Context, ip string) (result int, done func()) {
	g.mu.Lock()
	line := 2
	if g.admins[ip] > 0 {
		line = 0
	} else if g.known[ip] > 0 {
		line = 1
	}
	if g.under[ip] {
		g.mu.Unlock()
		return signInOne, nil
	}
	if g.waiting[line] >= signInLine[line] {
		g.mu.Unlock()
		return signInBusy, nil
	}
	g.under[ip] = true
	g.waiting[line]++
	g.mu.Unlock()
	g.lines[line].Lock()
	g.mu.Lock()
	g.waiting[line]--
	g.mu.Unlock()
	leave := func() {
		g.lines[line].Unlock()
		g.mu.Lock()
		delete(g.under, ip)
		g.mu.Unlock()
	}
	if ctx.Err() != nil {
		// Whoever asked has gone: nothing is checked for them.
		leave()
		return signInBusy, nil
	}
	return signInGo, leave
}

// forget takes an address from what is remembered of an account.
func (g *signInGate) forget(a *signedIn, ip string) {
	delete(a.from, ip)
	if g.known[ip]--; g.known[ip] <= 0 {
		delete(g.known, ip)
	}
	if a.admin {
		if g.admins[ip]--; g.admins[ip] <= 0 {
			delete(g.admins, ip)
		}
	}
}

// knows remembers an address a sign-in of an account succeeded from. admin is
// whether the account manages the system.
func (g *signInGate) knows(account, ip string, admin bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	a := g.accounts[account]
	if a == nil {
		if len(g.accounts) >= signInAccounts {
			// Room is made by an account that does not manage the system;
			// when there is none, by an administrator for an administrator.
			oldest, ordinary := "", false
			for name, b := range g.accounts {
				if !b.admin && !ordinary || b.admin != ordinary && (oldest == "" || b.last.Before(g.accounts[oldest].last)) {
					oldest, ordinary = name, !b.admin
				}
			}
			if !ordinary && !admin {
				return
			}
			for ip := range g.accounts[oldest].from {
				g.forget(g.accounts[oldest], ip)
			}
			delete(g.accounts, oldest)
		}
		a = &signedIn{from: map[string]time.Time{}}
		g.accounts[account] = a
	}
	if a.admin != admin {
		// What it manages has changed: its addresses change lines with it.
		for ip := range a.from {
			if admin {
				g.admins[ip]++
			} else if g.admins[ip]--; g.admins[ip] <= 0 {
				delete(g.admins, ip)
			}
		}
	}
	a.admin, a.last = admin, now
	if _, ok := a.from[ip]; !ok {
		if len(a.from) >= signInEach {
			oldest := ""
			for k, at := range a.from {
				if oldest == "" || at.Before(a.from[oldest]) {
					oldest = k
				}
			}
			g.forget(a, oldest)
		}
		g.known[ip]++
		if admin {
			g.admins[ip]++
		}
	}
	a.from[ip] = now
}
