package billing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

var full = errors.New("billing ledger capacity reached")
var deadlines = []byte("retention-v1")

type policy struct {
	prefix   string
	limit    uint64
	lifetime time.Duration
}

var policies = []policy{
	{"event/", 100000, 24*time.Hour + 10*time.Minute},
	{"payment/", 250000, 400 * 24 * time.Hour},
	{"pending/", 50000, 400 * 24 * time.Hour},
	{"sub/", 100000, 0},
}

type writer struct {
	*bolt.Bucket
	now time.Time
}

// Each index sequence counts live records. A reverse lookup permits
// replacing an expiry without accumulating obsolete index entries.
func (w writer) track(p policy, key []byte, remove bool) error {
	meta := w.Bucket.Bucket(deadlines)
	idx := meta.Bucket([]byte(p.prefix))
	prior := meta.Get(key)
	count := idx.Sequence()
	if prior != nil {
		if len(prior) != 8 || count == 0 {
			return invalid
		}
		if p.lifetime != 0 {
			if err := idx.Delete(append(bytes.Clone(prior), key...)); err != nil {
				return err
			}
		}
		if remove {
			if err := idx.SetSequence(count - 1); err != nil {
				return err
			}
			return meta.Delete(key)
		}
	} else {
		if remove {
			return invalid
		}
		if count >= p.limit {
			return full
		}
		if err := idx.SetSequence(count + 1); err != nil {
			return err
		}
	}
	exp := binary.BigEndian.AppendUint64(nil, uint64(w.now.Add(p.lifetime).Unix()))
	if prior != nil && bytes.Compare(prior, exp) > 0 {
		exp = bytes.Clone(prior)
	}
	if p.lifetime != 0 {
		if err := idx.Put(append(bytes.Clone(exp), key...), nil); err != nil {
			return err
		}
	}
	return meta.Put(key, exp)
}

func (w writer) write(key, value []byte) error {
	for _, p := range policies {
		if bytes.HasPrefix(key, []byte(p.prefix)) {
			if err := w.track(p, key, value == nil); err != nil {
				return err
			}
			if value == nil {
				return w.Delete(key)
			}
			return w.Put(key, value)
		}
	}
	return invalid
}

func (w writer) prune() error {
	for _, p := range policies {
		if p.lifetime == 0 {
			continue
		}
		idx := w.Bucket.Bucket(deadlines).Bucket([]byte(p.prefix))
		for {
			k, _ := idx.Cursor().First()
			if k == nil {
				break
			}
			if len(k) < 9 {
				return invalid
			}
			if binary.BigEndian.Uint64(k) >= uint64(w.now.Unix()) {
				break
			}
			key := bytes.Clone(k[8:])
			if !bytes.HasPrefix(key, []byte(p.prefix)) || !bytes.Equal(w.Bucket.Bucket(deadlines).Get(key), k[:8]) {
				return invalid
			}
			if err := w.write(key, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// Give legacy entries a complete retention interval on first upgrade.
func (w writer) initialize() error {
	if w.Bucket.Bucket(deadlines) != nil {
		return nil
	}
	meta, err := w.CreateBucket(deadlines)
	if err != nil {
		return err
	}
	for _, p := range policies {
		prefix := []byte(p.prefix)
		if _, err := meta.CreateBucket(prefix); err != nil {
			return err
		}
		c := w.Cursor()
		for k, _ := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			if err := w.track(p, k, false); err != nil {
				return err
			}
		}
	}
	return nil
}
