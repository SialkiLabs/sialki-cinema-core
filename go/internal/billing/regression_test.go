package billing

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	bolt "go.etcd.io/bbolt"
)

func TestRenewalCorrelation(t *testing.T) {
	for _, kind := range []string{"refund.succeeded", "dispute.opened"} {
		t.Run(kind, func(t *testing.T) {
			s := openTest(t, filepath.Join(privateDir(t), "db"))
			at := time.Now().Add(-time.Minute)
			deliver(t, s, request("start", strings.Replace(payload("subscription.active", at, "sub"), `"pay"`, `"old"`, 1), key, 0), 200)
			deliver(t, s, request("deny", payload(kind, at.Add(2*time.Second), ""), key, 0), 200)
			if !s.Active("sub") {
				t.Fatal("unlinked denial")
			}
			raw := payload("subscription.renewed", at.Add(time.Second), "sub")
			var group sync.WaitGroup
			for range 8 {
				group.Go(func() { deliver(t, s, request("renew", raw, key, 0), 200) })
			}
			group.Wait()
			if s.Active("sub") {
				t.Fatal("unresolved denial")
			}
			deliver(t, s, request("conflict", payload("subscription.active", at, "foreign"), key, 0), 400)
		})
	}
}

func TestPauseOrdering(t *testing.T) {
	s := openTest(t, filepath.Join(privateDir(t), "db"))
	at := time.Now().Add(-time.Hour)
	for i, c := range []struct {
		kind string
		sec  int
		want bool
	}{
		{"active", 1, true}, {"paused", 2, false}, {"unpaused", 3, true}, {"paused", 5, false}, {"unpaused", 4, false}, {"unpaused", 5, false}, {"unpaused", 6, true},
	} {
		deliver(t, s, request(fmt.Sprint(i), payload("subscription."+c.kind, at.Add(time.Duration(c.sec)*time.Second), "sub"), key, 0), 200)
		if s.Active("sub") != c.want {
			t.Fatal(i)
		}
	}
	raw := payload("subscription.unpaused", at.Add(10*time.Second), "sub")
	for i, bad := range []string{strings.Replace(raw, "active", "paused", 1), strings.Replace(raw, "next_billing_date", "unused", 1)} {
		deliver(t, s, request(fmt.Sprint("bad", i), bad, key, 0), 200)
		if s.Active("sub") {
			t.Fatal("invalid restoration")
		}
	}
}

func update(t *testing.T, s *Store, fn func(*bolt.Bucket) error) {
	t.Helper()
	if err := s.db.Update(func(tx *bolt.Tx) error { return fn(tx.Bucket(ledger)) }); err != nil {
		t.Fatal(err)
	}
}
func TestRetentionBoundary(t *testing.T) {
	s := openTest(t, filepath.Join(privateDir(t), "db"))
	now := time.Unix(1800000000, 0)
	update(t, s, func(b *bolt.Bucket) error {
		for _, p := range policies {
			for i := 0; i < 2; i++ {
				w := writer{b, now.Add(-p.lifetime - time.Duration(i)*time.Second)}
				if err := w.write([]byte(fmt.Sprint(p.prefix, i)), []byte("value")); err != nil {
					return err
				}
			}
		}
		if err := (writer{b, now}).prune(); err != nil {
			return err
		}
		for _, p := range policies {
			if b.Get([]byte(p.prefix+"0")) == nil || (b.Get([]byte(p.prefix+"1")) == nil) != (p.lifetime != 0) {
				t.Fatal(p.prefix)
			}
		}
		return nil
	})
}
func TestCapacityRollback(t *testing.T) {
	for _, p := range policies {
		t.Run(p.prefix, func(t *testing.T) {
			s := openTest(t, filepath.Join(privateDir(t), "db"))
			set := func(n uint64) {
				update(t, s, func(b *bolt.Bucket) error { return b.Bucket(deadlines).Bucket([]byte(p.prefix)).SetSequence(n) })
			}
			set(p.limit)
			raw := payload("subscription.renewed", time.Now(), "sub")
			if p.prefix == "pending/" {
				raw = payload("refund.succeeded", time.Now(), "")
			}
			deliver(t, s, request("id", raw, key, 0), 503)
			update(t, s, func(b *bolt.Bucket) error {
				for _, k := range []string{"event/id", "sub/sub", "payment/pay", "pending/pay"} {
					if b.Get([]byte(k)) != nil {
						t.Fatal("partial commit", k)
					}
				}
				return nil
			})
			set(0)
			deliver(t, s, request("id", raw, key, 0), 200)
		})
	}
}
func TestPendingDenialsSurviveAgeAndCapacity(t *testing.T) {
	path := filepath.Join(privateDir(t), "db")
	s := openTest(t, path)
	at := time.Now().Add(-401 * 24 * time.Hour)
	denied, err := at.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	update(t, s, func(b *bolt.Bucket) error {
		w := writer{b, at}
		if err := transition(w, "sub", at.Add(-time.Minute), time.Now().Add(time.Hour)); err != nil {
			return err
		}
		for i := range 50000 {
			if err := w.write(fmt.Appendf(nil, "pending/pay%05d", i), denied); err != nil {
				return err
			}
		}
		return nil
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path)
	overflow := payload("refund.succeeded", time.Now(), "")
	deliver(t, s, request("overflow", overflow, key, 0), 503)
	update(t, s, func(b *bolt.Bucket) error {
		if b.Get([]byte("event/overflow")) != nil || b.Get([]byte("pending/pay")) != nil {
			t.Fatal("overflow committed")
		}
		return nil
	})
	if !s.Active("sub") {
		t.Fatal("unlinked refund changed access")
	}
	link := strings.Replace(payload("payment.succeeded", at, "sub"), `"pay"`, `"pay00000"`, 1)
	deliver(t, s, request("link", link, key, 0), 200)
	if s.Active("sub") {
		t.Fatal("old refund failed to revoke access")
	}
	deliver(t, s, request("overflow", overflow, key, 0), 200)
	update(t, s, func(b *bolt.Bucket) error {
		if b.Get([]byte("pending/pay00000")) != nil || b.Get([]byte("pending/pay")) == nil ||
			b.Bucket(deadlines).Bucket([]byte("pending/")).Sequence() != 50000 {
			t.Fatal("reconciliation must release exactly one slot")
		}
		return nil
	})
}

func requireV2(t *testing.T, s *Store) {
	t.Helper()
	if err := s.db.View(func(tx *bolt.Tx) error {
		m := tx.Bucket([]byte("metadata"))
		if m == nil || string(m.Get([]byte("schema_version"))) != "2" {
			return errors.New("missing v2 marker")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLiveSnapshot(t *testing.T) {
	dir := privateDir(t)
	s := openTest(t, filepath.Join(dir, "db"))
	requireV2(t, s)
	at := time.Now().Add(-time.Minute)
	raw := payload("subscription.renewed", at, "sub")
	deliver(t, s, request("renew", raw, key, 300), 200)
	path := filepath.Join(dir, "snapshot")
	f, err := hostconfig.OpenPrivate(path, "", true)
	if err != nil {
		t.Fatal(err)
	}
	err = s.db.View(func(tx *bolt.Tx) error { _, err := tx.WriteTo(f); return err })
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	copyStore := openTest(t, path)
	requireV2(t, copyStore)
	deliver(t, copyStore, request("renew", raw, key, 0), 200)
	deny := payload("refund.succeeded", at, "")
	deliver(t, copyStore, request("renew", deny, key, 0), 400)
	if !copyStore.Active("sub") {
		t.Fatal("retry changed grant")
	}
	deliver(t, copyStore, request("refund", deny, key, 0), 200)
	if err := copyStore.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTest(t, path)
	requireV2(t, reopened)
	deliver(t, reopened, request("late", raw, key, 0), 200)
	if reopened.Active("sub") || !s.Active("sub") {
		t.Fatal("snapshot ordering or isolation")
	}
}
func TestRefuseUnreconciledLedgers(t *testing.T) {
	for _, version := range []string{"empty", "unversioned", "1", "3", "missing index"} {
		t.Run(version, func(t *testing.T) {
			path := filepath.Join(privateDir(t), "db")
			if version == "empty" {
				f, err := hostconfig.OpenPrivate(path, "", true)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				s := openTest(t, path)
				deliver(t, s, request("active", payload("subscription.active", time.Now(), "sub"), key, 0), 200)
				update(t, s, func(b *bolt.Bucket) error {
					tx := b.Tx()
					switch version {
					case "missing index":
						return b.DeleteBucket(deadlines)
					case "unversioned":
						old, err := tx.CreateBucket([]byte("billing-v1"))
						if err != nil {
							return err
						}
						if err := old.Put([]byte("business"), []byte("bus")); err != nil {
							return err
						}
						for _, k := range []string{"sub/sub", "event/active"} {
							if err := old.Put([]byte(k), bytes.Clone(b.Get([]byte(k)))); err != nil {
								return err
							}
						}
						if err := tx.DeleteBucket(ledger); err != nil {
							return err
						}
						return tx.DeleteBucket(metadata)
					default:
						return tx.Bucket(metadata).Put(schemaVersion, []byte(version))
					}
				})
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			store, err := Open(path, Config{Business: "bus", Secret: encoded(key)})
			if store != nil {
				store.Close()
				t.Fatal("unsafe ledger opened")
			}
			if !errors.Is(err, ErrReconciliation) || !strings.Contains(err.Error(), "Dodo Payments") {
				t.Fatalf("expected reconciliation instructions, got %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatal("refused ledger was modified", err)
			}
		})
	}
}

func TestV2RestartAndConcurrentPause(t *testing.T) {
	path := filepath.Join(privateDir(t), "db")
	s := openTest(t, path)
	requireV2(t, s)
	at := time.Now().Add(-time.Minute)
	raw := payload("subscription.active", at, "sub")
	deliver(t, s, request("first", raw, key, 0), 200)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path)
	requireV2(t, s)
	deliver(t, s, request("first", payload("subscription.paused", at, "sub"), key, 0), 400)
	if !s.Active("sub") {
		t.Fatal("lost grant")
	}
	var group sync.WaitGroup
	for _, kind := range []string{"paused", "unpaused"} {
		group.Go(func() {
			deliver(t, s, request(kind, payload("subscription."+kind, at.Add(time.Second), "sub"), key, 0), 200)
		})
	}
	group.Wait()
	if s.Active("sub") {
		t.Fatal("denial lost")
	}
	update(t, s, func(b *bolt.Bucket) error {
		for i, p := range policies {
			if b.Bucket(deadlines).Bucket([]byte(p.prefix)).Sequence() != []uint64{3, 1, 0, 1}[i] {
				t.Fatal(p.prefix)
			}
		}
		return nil
	})
}
