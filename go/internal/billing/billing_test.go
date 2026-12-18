package billing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

const key = "0123456789abcdef0123456789abcdef"
const old = "abcdef0123456789abcdef0123456789"

func encoded(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
func openTest(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path, Config{"bus", "whsec_" + encoded(key), encoded(old), time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatalf("%s %v", hostconfig.PrivateFailureReason(err), err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func request(id, raw, secret string, skew int64) *http.Request {
	ts := strconv.FormatInt(time.Now().Unix()+skew, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(id + "." + ts + "." + raw))
	r := httptest.NewRequest("POST", "/", strings.NewReader(raw))
	r.Header.Set("Webhook-Id", id)
	r.Header.Set("Webhook-Timestamp", ts)
	r.Header.Set("Webhook-Signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return r
}
func deliver(t *testing.T, s *Store, r *http.Request, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != want {
		t.Errorf("got %d want %d", w.Code, want)
	}
}

func payload(kind string, at time.Time, sub string) string {
	return fmt.Sprintf(`{"business_id":"bus", "timestamp":%q, "type":%q,"data":{"subscription_id":%q,"status":"active","payment_id":"pay","next_billing_date":%q}}`, at.Format(time.RFC3339Nano), kind, sub, time.Now().Add(time.Hour).Format(time.RFC3339))
}

func TestVerification(t *testing.T) {
	s := openTest(t, filepath.Join(privateDir(t), "db"))
	raw := payload("subscription.active", time.Now(), "sub")
	for _, delta := range []int64{-301, 302} {
		deliver(t, s, request("id", raw, key, delta), 401)
	}
	deliver(t, s, request("id", raw, "bad", 0), 401)
	deliver(t, s, request("id", strings.Repeat(" ", MaxBody+1), key, 0), 413)
	for _, k := range []string{"Webhook-Id", "Webhook-Timestamp", "Webhook-Signature"} {
		r := request("id", raw, key, 0)
		r.Header.Add(k, "junk")
		deliver(t, s, r, 401)
		r.Header.Set(k, "junk")
		deliver(t, s, r, 401)
		r.Header.Del(k)
		deliver(t, s, r, 401)
	}
	r := request("id", raw+" ", key, 0)
	r.Header = request("id", raw, key, 0).Header
	deliver(t, s, r, 401)
	deliver(t, s, request("id", strings.Replace(raw, "bus", "other", 1), key, 0), 400)
	if s.Active("sub") {
		t.Fatal("invalid grant")
	}
	r = request("id", raw, old, 0)
	r.Header.Set("Webhook-Signature", "v1,"+encoded(key)+" "+r.Header.Get("Webhook-Signature"))
	deliver(t, s, r, 200)
	s.until = time.Now()
	deliver(t, s, request("other", raw, old, 0), 401)
	if !s.Active("sub") {
		t.Fatal("missing grant")
	}
}

func TestLifecycle(t *testing.T) {
	path := filepath.Join(privateDir(t), "db")
	s := openTest(t, path)
	at := time.Now().Add(-time.Hour)
	seq := 0
	send := func(kind, sub string, want bool) {
		seq++
		raw := payload(kind, at.Add(time.Duration(seq)*time.Second), sub)
		deliver(t, s, request(strconv.Itoa(seq), raw, key, 0), 200)
		if s.Active("sub") != want || s.Active("foreign") {
			t.Fatalf("wrong access after %s", kind)
		}
	}
	send("payment.succeeded", "sub", false)
	for _, kind := range []string{"on_hold", "cancelled", "expired", "failed"} {
		send("subscription.active", "sub", true)
		send("subscription."+kind, "sub", false)
	}
	for _, kind := range []string{"payment.failed", "refund.succeeded", "dispute.opened"} {
		send("subscription.renewed", "sub", true)
		send(kind, "", false)
	}
	deliver(t, s, request("late", payload("subscription.active", at, "sub"), key, 0), 200)
	if s.Active("sub") {
		t.Fatal("stale activation")
	}
	raw := payload("subscription.active", time.Now(), "sub")
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { deliver(t, s, request("concurrent", raw, key, 0), 200) })
	}
	wg.Wait()
	if !s.Active("sub") {
		t.Fatal("no grant")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path)
	deliver(t, s, request("concurrent", raw, key, 0), 200)
	deliver(t, s, request("concurrent", payload("subscription.failed", time.Now(), "sub"), key, 0), 400)
	if !s.Active("sub") {
		t.Fatal("changed on conflicting retry")
	}
}

func TestEarlyDispute(t *testing.T) {
	s := openTest(t, filepath.Join(privateDir(t), "db"))
	at := time.Now()
	deliver(t, s, request("dispute", payload("dispute.opened", at, ""), key, 0), 200)
	deliver(t, s, request("payment", payload("payment.succeeded", at, "sub"), key, 0), 200)
	deliver(t, s, request("active", payload("subscription.active", at, "sub"), key, 0), 200)
	if s.Active("sub") {
		t.Fatal("equal time grant won")
	}
}
