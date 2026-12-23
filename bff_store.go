package qauth

import (
	"context"
	"strings"
	"sync"
	"time"
)

// SessionStore is where the BFF keeps its server-side state: sessions (with the
// person's tokens), sign-in attempts in flight, and the ids of back-channel
// logout tokens already used. Three calls and a lifetime: plug in Redis, a
// database or anything with expiry.
//
// Values are strings (JSON); keys are opaque (session ids are hashed in them).
// The values hold access and refresh tokens: keep the store private to your
// backend, and encrypt it at rest where your platform can.
//
// With several instances, implement LockingStore too and use a store that
// has it in production.
type SessionStore interface {
	// Get answers the value; ok is false when there is none or it expired. When
	// it fails it must return an error, never "not found", and it must read from
	// the primary, not from a replica that may lag: sign-out reads a record again
	// to tell whether a delete that failed was applied.
	Get(ctx context.Context, key string) (value string, ok bool, err error)
	// Set saves the value; it disappears after ttl.
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	Delete(ctx context.Context, key string) error
}

// LockingStore is the optional second half of a SessionStore for several
// instances: Lock holds a lock on key (at most ttl) and answers its release.
// The BFF refreshes a session's tokens, changes its sid and sub indexes and
// checks back-channel logout token ids under it, so two instances never spend
// the same (rotating) refresh token or lose an index entry. Without it these are
// serialized within one process only (use sticky sessions, or implement it,
// e.g. SET key NX PX with a random value).
type LockingStore interface {
	SessionStore
	Lock(ctx context.Context, key string, ttl time.Duration) (unlock func(), err error)
}

// TakingStore is an optional addition to a SessionStore: Take answers the value
// and deletes it in one step (Redis GETDEL, SQL DELETE ... RETURNING), so of
// two callers only one gets it. The BFF takes a sign-in attempt with it when
// its callback is loaded, so that the code is sent once. Without it the BFF
// reads and deletes under Lock (LockingStore); with neither, only within one
// process, and two instances can still both send the code when the callback is
// loaded twice at once.
type TakingStore interface {
	SessionStore
	Take(ctx context.Context, key string) (value string, ok bool, err error)
}

// MemoryStore is an in-process store for development and tests ONLY:
// everything is lost on restart and nothing is shared between instances, so a
// deployment with more than one process (or any restart) signs everyone out.
// It is not safe for production use: give NewBFF a real store.
type MemoryStore struct {
	// Now is the clock (tests). Default time.Now.
	Now func() time.Time
	// MaxEntries: past this the expired entries go, then sign-in attempts,
	// then the oldest. 0 means 100000.
	MaxEntries int

	mu    sync.Mutex
	m     map[string]memEntry
	order []string
}

type memEntry struct {
	v   string
	exp time.Time
}

func (s *MemoryStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *MemoryStore) Get(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	if !ok {
		return "", false, nil
	}
	if !e.exp.After(s.now()) {
		delete(s.m, key)
		return "", false, nil
	}
	return e.v, true, nil
}

// Take is Get and Delete in one step (TakingStore).
func (s *MemoryStore) Take(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	delete(s.m, key)
	if !ok || !e.exp.After(s.now()) {
		return "", false, nil
	}
	return e.v, true, nil
}

func (s *MemoryStore) Set(_ context.Context, key, value string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]memEntry{}
	}
	if _, ok := s.m[key]; !ok {
		s.order = append(s.order, key)
	}
	s.m[key] = memEntry{v: value, exp: s.now().Add(ttl)}
	max := s.MaxEntries
	if max <= 0 {
		max = 100_000
	}
	if len(s.order) > 2*max+16 {
		s.compact()
	}
	if len(s.m) > max {
		now := s.now()
		for k, e := range s.m {
			if !e.exp.After(now) {
				delete(s.m, k)
			}
		}
		s.compact()
		for _, k := range s.order {
			if len(s.m) <= max {
				break
			}
			if strings.HasPrefix(k, "f:") {
				delete(s.m, k)
			}
		}
		s.compact()
		for _, k := range s.order {
			if len(s.m) <= max {
				break
			}
			delete(s.m, k)
		}
		s.compact()
	}
	return nil
}

func (s *MemoryStore) compact() {
	keep := s.order[:0]
	for _, k := range s.order {
		if _, ok := s.m[k]; ok {
			keep = append(keep, k)
		}
	}
	s.order = keep
}

func (s *MemoryStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// Len is the number of entries held (tests).
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
