package billing

import (
	"fmt"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	bolt "go.etcd.io/bbolt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
func TestLiveSnapshot(t *testing.T) {
	dir := privateDir(t)
	s := openTest(t, filepath.Join(dir, "db"))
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
	deliver(t, reopened, request("late", raw, key, 0), 200)
	if reopened.Active("sub") || !s.Active("sub") {
		t.Fatal("snapshot ordering or isolation")
	}
}
func TestUpgradeAndConcurrentPause(t *testing.T) {
	path := filepath.Join(privateDir(t), "legacy")
	s := openTest(t, path)
	at := time.Now().Add(-time.Minute)
	raw := payload("subscription.active", at, "sub")
	deliver(t, s, request("legacy", raw, key, 0), 200)
	update(t, s, func(b *bolt.Bucket) error { return b.DeleteBucket(deadlines) })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded := openTest(t, path)
	deliver(t, upgraded, request("legacy", payload("subscription.paused", at, "sub"), key, 0), 400)
	if !upgraded.Active("sub") {
		t.Fatal("lost grant")
	}
	var group sync.WaitGroup
	for _, kind := range []string{"paused", "unpaused"} {
		group.Go(func() {
			deliver(t, upgraded, request(kind, payload("subscription."+kind, at.Add(time.Second), "sub"), key, 0), 200)
		})
	}
	group.Wait()
	if upgraded.Active("sub") {
		t.Fatal("denial lost")
	}
	update(t, upgraded, func(b *bolt.Bucket) error {
		for i, p := range policies {
			if b.Bucket(deadlines).Bucket([]byte(p.prefix)).Sequence() != []uint64{3, 1, 0, 1}[i] {
				t.Fatal(p.prefix)
			}
		}
		return nil
	})
}
