// Package billing verifies Dodo deliveries before changing subscription access.
package billing

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	bolt "go.etcd.io/bbolt"
)

const MaxBody = 256 << 10

var idPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,160}$")
var invalid = errors.New("invalid billing data")
var ledger = []byte("billing-v2")
var metadata = []byte("metadata")
var schemaVersion = []byte("schema_version")

// ErrReconciliation is safe to display without exposing the ledger path.
var ErrReconciliation = errors.New("billing requires schema version 2: reconcile authoritative Dodo Payments history into a fresh v2 ledger before starting the relay")

type Config struct {
	Business, Secret, Previous string
	RotatedAt                  time.Time
}

type Store struct {
	db       *bolt.DB
	business string
	keys     [][]byte
	until    time.Time
}

func Open(path string, c Config) (*Store, error) {
	if !idPattern.MatchString(c.Business) {
		return nil, invalid
	}
	s := &Store{business: c.Business}
	secrets := []string{c.Secret}
	if c.Previous != "" {
		if c.RotatedAt.IsZero() || c.RotatedAt.After(time.Now()) {
			return nil, invalid
		}
		s.until = c.RotatedAt.Add(24 * time.Hour)
		secrets = append(secrets, c.Previous)
	}
	for _, secret := range secrets {
		key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(secret, "whsec_"))
		if err != nil || len(key) < 16 {
			return nil, invalid
		}
		s.keys = append(s.keys, key)
	}
	file, created, err := hostconfig.OpenPrivateLedger(path)
	if err != nil {
		return nil, err
	}
	// bbolt initializes any empty file. Only our exclusive create may do so.
	info, err := file.Stat()
	if err != nil || created != (info.Size() == 0) {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrReconciliation
	}
	// Hand bbolt the checked handle without a second path lookup.
	db, err := bolt.Open(path, 0600, &bolt.Options{
		Timeout:  time.Second,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) { return file, nil },
	})
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	s.db = db
	if created {
		err = db.Update(func(tx *bolt.Tx) error { return initialize(tx, c.Business) })
	} else {
		err = db.View(func(tx *bolt.Tx) error { return validateLedger(tx, c.Business) })
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func initialize(tx *bolt.Tx, business string) error {
	if k, _ := tx.Cursor().First(); k != nil {
		return ErrReconciliation
	}
	meta, err := tx.CreateBucket(metadata)
	if err != nil {
		return err
	}
	if err := meta.Put(schemaVersion, []byte("2")); err != nil {
		return err
	}
	if err := meta.Put([]byte("business"), []byte(business)); err != nil {
		return err
	}
	b, err := tx.CreateBucket(ledger)
	if err != nil {
		return err
	}
	return createIndexes(b)
}

func validateLedger(tx *bolt.Tx, business string) error {
	meta := tx.Bucket(metadata)
	if meta == nil || string(meta.Get(schemaVersion)) != "2" {
		return ErrReconciliation
	}
	if string(meta.Get([]byte("business"))) != business {
		return invalid
	}
	b := tx.Bucket(ledger)
	if b == nil || b.Bucket(deadlines) == nil {
		return ErrReconciliation
	}
	for _, p := range policies {
		idx := b.Bucket(deadlines).Bucket([]byte(p.prefix))
		if idx == nil || idx.Sequence() > p.limit {
			return ErrReconciliation
		}
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) verify(h http.Header, raw []byte, now time.Time) bool {
	for _, name := range []string{"Webhook-Id", "Webhook-Timestamp", "Webhook-Signature"} {
		if len(h.Values(name)) != 1 {
			return false
		}
	}
	id, ts := h.Get("Webhook-Id"), h.Get("Webhook-Timestamp")
	t, err := strconv.ParseInt(ts, 10, 64)
	if !idPattern.MatchString(id) || err != nil || strconv.FormatInt(t, 10) != ts || t < now.Unix()-300 || t > now.Unix()+300 {
		return false
	}
	var expected []string
	for i, key := range s.keys {
		if i > 0 && !now.Before(s.until) {
			continue
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(id + "." + ts + "."))
		mac.Write(raw)
		expected = append(expected, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	}
	match := 0
	for entry := range strings.SplitSeq(h.Get("Webhook-Signature"), " ") {
		version, sig, ok := strings.Cut(entry, ",")
		if !ok || sig == "" || version == "" {
			return false
		}
		if version != "v1" {
			continue
		}
		for _, want := range expected {
			match |= subtle.ConstantTimeCompare([]byte(want), []byte(sig))
		}
	}
	return match == 1
}

type event struct {
	Business  string `json:"business_id"`
	Type      string
	Timestamp time.Time
	Data      struct {
		Subscription string `json:"subscription_id"`
		Payment      string `json:"payment_id"`
		Status       string
		Next         time.Time `json:"next_billing_date"`
		Expires      time.Time `json:"expires_at"`
	}
}

type state struct {
	At, Until time.Time
}

func (s *Store) Active(subscription string) bool {
	var st state
	err := s.db.View(func(tx *bolt.Tx) error {
		return json.Unmarshal(tx.Bucket(ledger).Get([]byte("sub/"+subscription)), &st)
	})
	return err == nil && time.Now().Before(st.Until)
}

// A delivery retry can carry a newer transport timestamp. Order by event time.
// Denial wins ties. A successful payment alone never creates a subscription.
func transition(b writer, sub string, at, until time.Time) error {
	if !idPattern.MatchString(sub) {
		return invalid
	}
	k := []byte("sub/" + sub)
	var old state
	if data := b.Get(k); data != nil {
		if err := json.Unmarshal(data, &old); err != nil {
			return err
		}
		if at.Before(old.At) {
			return nil
		}
		if at.Equal(old.At) && !until.Before(old.Until) {
			return nil
		}
	}
	data, err := json.Marshal(state{at, until})
	if err != nil {
		return err
	}
	return b.write(k, data)
}

func apply(b writer, e event) error {
	d := e.Data
	sub := d.Subscription
	change := true
	var until time.Time
	switch e.Type {
	case "subscription.active", "subscription.renewed", "subscription.unpaused":
		if d.Status == "active" {
			until = d.Next
			if !d.Expires.IsZero() && (until.IsZero() || d.Expires.Before(until)) {
				until = d.Expires
			}
		}
	case "subscription.paused", "subscription.on_hold", "subscription.cancelled", "subscription.expired", "subscription.failed":
	case "payment.succeeded", "payment.failed", "refund.succeeded", "dispute.opened":
	default:
		change = false
		if !strings.HasPrefix(e.Type, "subscription.") || d.Payment == "" {
			return nil
		}
	}
	subscription := strings.HasPrefix(e.Type, "subscription.")
	if subscription && !idPattern.MatchString(sub) {
		return invalid
	}
	if !subscription || d.Payment != "" {
		if !idPattern.MatchString(d.Payment) {
			return invalid
		}
		k := []byte("payment/" + d.Payment)
		known := string(b.Get(k))
		if known != "" {
			if sub != "" && known != sub {
				return invalid
			}
			sub = known
		}
		pending := []byte("pending/" + d.Payment)
		var denied time.Time
		if v := b.Get(pending); v != nil {
			if err := denied.UnmarshalBinary(v); err != nil {
				return err
			}
		}
		if sub == "" {
			// A refund or dispute can arrive before its payment.
			if e.Type == "payment.succeeded" || !e.Timestamp.After(denied) {
				return nil
			}
			data, err := e.Timestamp.MarshalBinary()
			if err != nil {
				return err
			}
			return b.write(pending, data)
		}
		if !idPattern.MatchString(sub) {
			return invalid
		}
		if !denied.IsZero() {
			if err := transition(b, sub, denied, time.Time{}); err != nil {
				return err
			}
			if err := b.write(pending, nil); err != nil {
				return err
			}
		}
		if err := b.write(k, []byte(sub)); err != nil {
			return err
		}
		if e.Type == "payment.succeeded" {
			return nil
		}
	}
	if !change {
		return nil
	}
	return transition(b, sub, e.Timestamp, until)
}

func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	now := time.Now()
	if !s.verify(r.Header, raw, now) {
		w.WriteHeader(401)
		return
	}
	var e event
	if json.Unmarshal(raw, &e) != nil || e.Business != s.business || e.Timestamp.IsZero() || e.Timestamp.After(now.Add(5*time.Minute)) {
		w.WriteHeader(400)
		return
	}
	digest := sha256.Sum256(raw)
	key := []byte("event/" + r.Header.Get("Webhook-Id"))
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := writer{tx.Bucket(ledger), now}
		if err := b.prune(); err != nil {
			return err
		}
		if prior := b.Get(key); prior != nil {
			if !bytes.Equal(prior, digest[:]) {
				return invalid
			}
			return b.write(key, digest[:])
		}
		if err := apply(b, e); err != nil {
			return err
		}
		return b.write(key, digest[:])
	})
	switch err {
	case nil:
		w.WriteHeader(200)
	case invalid:
		w.WriteHeader(400)
	default:
		w.WriteHeader(503)
	}
}
