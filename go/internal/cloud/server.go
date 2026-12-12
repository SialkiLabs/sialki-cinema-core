package cloud

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

type Credential struct {
	Scope
	Digest, Subscription string
	Expires              time.Time
	Revoked              bool
	PublicKey            publicKey
	Upstream             Route
}

type Config struct {
	Origin      string
	Credentials []Credential
}

type entitlement interface{ Active(string) bool }

type account struct {
	digest     [sha256.Size]byte
	credential Credential
}

func (s *relay) match(token string, now time.Time) (Credential, bool) {
	digest := sha256.Sum256([]byte(token))
	index := -1
	for i := range s.accounts {
		equal := subtle.ConstantTimeCompare(digest[:], s.accounts[i].digest[:])
		index = subtle.ConstantTimeSelect(equal, i, index)
	}
	if index < 0 {
		return Credential{}, false
	}
	a := s.accounts[index].credential
	return a, !a.Revoked && now.Before(a.Expires)
}

type relay struct {
	origin   string
	accounts []account
	limits   map[string]*rate.Limiter
	store    entitlement
}

func New(c Config, store entitlement, webhooks http.Handler) (http.Handler, error) {
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || c.Origin != "https://"+u.Host || len(c.Credentials) == 0 || store == nil || webhooks == nil {
		return nil, invalid
	}
	s := &relay{c.Origin, nil, map[string]*rate.Limiter{}, store}
	owners := map[string]string{}
	for _, a := range c.Credentials {
		if !identifier.MatchString(a.Tenant) || !identifier.MatchString(a.Project) || !identifier.MatchString(a.Subscription) || !validHex(a.Digest) || a.Expires.IsZero() || !a.Upstream.valid() ||
			!(a.Mode == "LITE" || a.Mode == "HYBRID" && len(a.PublicKey) == 32) {
			return nil, invalid
		}
		decoded, _ := hex.DecodeString(a.Digest)
		digest := [sha256.Size]byte(decoded)
		for _, prior := range s.accounts {
			if prior.digest == digest {
				return nil, invalid
			}
		}
		if owner := owners[a.Subscription]; owner != "" && owner != a.Tenant {
			return nil, invalid
		}
		owners[a.Subscription] = a.Tenant
		a.Digest = ""
		s.accounts = append(s.accounts, account{digest, a})
		s.limits[a.Tenant] = rate.NewLimiter(10, 30)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/healthz" && r.Method == "GET" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ready":true}`)
			return
		}
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		if v := r.Header.Values("Origin"); len(v) > 0 && (len(v) != 1 || v[0] != s.origin) {
			w.WriteHeader(403)
			return
		}
		ct, p, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if len(r.Header.Values("Content-Type")) != 1 || err != nil || ct != "application/json" || len(p) > 0 && (len(p) != 1 || !strings.EqualFold(p["charset"], "utf-8")) || len(r.Header.Values("Content-Encoding")) > 0 {
			w.WriteHeader(415)
			return
		}
		switch r.URL.Path {
		case "/webhooks/dodo":
			webhooks.ServeHTTP(w, r)
		case "/mcp":
			s.serve(w, r)
		default:
			w.WriteHeader(404)
		}
	}), nil
}

func (s *relay) serve(w http.ResponseWriter, r *http.Request) {
	h := r.Header
	token, ok := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	if !ok || !validHex(token) || len(h.Values("Authorization")) != 1 {
		w.WriteHeader(401)
		return
	}
	a, ok := s.match(token, time.Now())
	if !ok {
		w.WriteHeader(401)
		return
	}
	if !s.limits[a.Tenant].Allow() {
		w.WriteHeader(429)
		return
	}
	for _, k := range []string{"Sialki-Project", "Sialki-Mode", "Sialki-Consent", "Mcp-Protocol-Version"} {
		if len(h.Values(k)) > 1 {
			w.WriteHeader(403)
			return
		}
	}
	if h.Get("Sialki-Project") != a.Project || h.Get("Sialki-Mode") != a.Mode {
		http.Error(w, "CONSENT_SCOPE_MISMATCH", 403)
		return
	}
	var grant Consent
	if v := h.Get("Sialki-Consent"); v != "" {
		ts, sig, _ := strings.Cut(v, ".")
		grant.Expires, _ = strconv.ParseInt(ts, 10, 64)
		grant.Signature, _ = hex.DecodeString(sig)
		if len(grant.Signature) != 64 || fmt.Sprintf("%d.%x", grant.Expires, grant.Signature) != v {
			http.Error(w, "CONSENT_SCOPE_MISMATCH", 403)
			return
		}
	}
	authorize := func(http.Header) error {
		if !a.Expires.After(time.Now()) || !s.store.Active(a.Subscription) {
			return unavailable
		}
		return a.Scope.check(a.PublicKey, grant)
	}
	if err := authorize(nil); err != nil {
		http.Error(w, err.Error(), 403)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	var msg struct {
		Method string
		Params struct{ ProtocolVersion string }
	}
	if json.Unmarshal(data, &msg) != nil {
		w.WriteHeader(400)
		return
	}
	v := h.Get("Mcp-Protocol-Version")
	if msg.Method == "initialize" {
		if msg.Params.ProtocolVersion != protocol || v != "" && v != protocol {
			w.WriteHeader(400)
			return
		}
	} else if v != protocol {
		w.WriteHeader(400)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	server := mcp.NewServer(&mcp.Implementation{Name: "sialki-cloud", Version: "1"}, nil)
	register(server, a.Upstream.forward(authorize))
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: limit})
	out := &bounded{header: make(http.Header)}
	handler.ServeHTTP(out, r)
	if out.overflow {
		w.WriteHeader(502)
		return
	}
	if out.status >= 400 {
		w.WriteHeader(out.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if out.status != 0 {
		w.WriteHeader(out.status)
	}
	w.Write(out.buf.Bytes())
}

type bounded struct {
	header   http.Header
	status   int
	buf      bytes.Buffer
	overflow bool
}

func (b *bounded) Header() http.Header { return b.header }
func (b *bounded) WriteHeader(n int) {
	if b.status == 0 {
		b.status = n
	}
}
func (b *bounded) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > limit {
		b.overflow = true
		return 0, io.ErrShortWrite
	}
	return b.buf.Write(p)
}
