package cloud

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/billing"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type access struct{ active atomic.Bool }

func (a *access) Active(sub string) bool { return sub == "sub" && a.active.Load() }

func fixture(t *testing.T) (Gateway, Credential, *access) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	g := Gateway{Scope: Scope{"tenant", "project", "HYBRID"}, Route: Route{Endpoint: "https://relay.example/mcp", Token: strings.Repeat("a", 64)}, PublicKey: publicKey(pub)}
	g.Consent.Expires = time.Now().Unix() + 600
	g.Consent.Signature = ed25519.Sign(priv, g.message(g.Consent.Expires))
	a := Credential{Scope: g.Scope, Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(g.Token))), Subscription: "sub", Expires: time.Now().Add(time.Hour), PublicKey: publicKey(pub), Upstream: Route{Endpoint: "https://up.example/mcp", Token: strings.Repeat("b", 64)}}
	store := new(access)
	store.active.Store(true)
	return g, a, store
}

func handler(t *testing.T, a Credential, s *access) http.Handler {
	t.Helper()
	h, err := New(Config{"https://example.org", []Credential{a}}, s, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBoundaries(t *testing.T) {
	g, a, s := fixture(t)
	for _, tc := range []struct {
		name, key, value string
		want             int
	}{
		{"missing", "Authorization", "", 401}, {"invalid", "Authorization", "Bearer bad", 401}, {"unknown", "Authorization", "Bearer " + strings.Repeat("1", 64), 401},
		{"origin", "Origin", "https://other.example", 403}, {"type", "Content-Type", "text/plain", 415}, {"project", "Sialki-Project", "other", 403}, {"mode", "Sialki-Mode", "LITE", 403},
		{"no consent", "Sialki-Consent", "", 403}, {"tampered", "Sialki-Consent", "1.bad", 403}, {"oversize", "", "", 413}, {"revoked", "", "", 401}, {"expired", "", "", 401}, {"unpaid", "", "", 403}, {"protocol", "", "", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := a
			raw := "{}"
			if tc.name == "oversize" {
				raw = strings.Repeat(" ", limit+1)
			}
			if tc.name == "revoked" {
				user.Revoked = true
			}
			if tc.name == "expired" {
				user.Expires = time.Now()
			}
			s.active.Store(tc.name != "unpaid")
			r := httptest.NewRequest("POST", "https://example.org/mcp", strings.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+g.Token)
			if err := g.authorize(r.Header); err != nil {
				t.Fatal(err)
			}
			if tc.key != "" {
				r.Header.Set(tc.key, tc.value)
			}
			w := httptest.NewRecorder()
			handler(t, user, s).ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d", w.Code)
			}
		})
	}
}

func TestConsentBeforeDial(t *testing.T) {
	g, _, _ := fixture(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	expired := g
	expired.PublicKey = publicKey(pub)
	expired.Consent.Expires = time.Now().Unix() - 1
	expired.Consent.Signature = ed25519.Sign(priv, g.message(expired.Consent.Expires))
	for _, tc := range []struct {
		g    Gateway
		want string
	}{
		{expired, "CONSENT_EXPIRED"}, {Gateway{Scope: g.Scope, Route: g.Route}, "CONSENT_REQUIRED"},
	} {
		if err := tc.g.authorize(http.Header{}); err == nil || err.Error() != tc.want {
			t.Fatalf("got %v", err)
		}
	}
	for _, scope := range []Scope{{"other", "project", "HYBRID"}, {"tenant", "other", "HYBRID"}, {"tenant", "project", "SOVEREIGN"}} {
		bad := g
		bad.Scope = scope
		if bad.authorize(http.Header{}) == nil {
			t.Fatal("scope allowed")
		}
	}
}

func TestRemoteMCP(t *testing.T) {
	for _, mode := range []string{"HYBRID", "LITE"} {
		t.Run(mode, func(t *testing.T) {
			g, a, _ := fixture(t)
			if mode == "LITE" {
				g.Mode = mode
				a.Mode = mode
				g.Consent = Consent{}
			}
			var calls atomic.Int32
			upstream := mcp.NewServer(&mcp.Implementation{Name: "upstream", Version: "1"}, nil)
			register(upstream, func(context.Context) (*mcp.CallToolResult, error) {
				calls.Add(1)
				return &mcp.CallToolResult{StructuredContent: map[string]any{"modes": []string{"PRIVACY_MODE_LITE"}}, Content: []mcp.Content{&mcp.TextContent{Text: "private upstream detail"}}}, nil
			})
			sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return upstream }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+a.Upstream.Token || r.Header.Get("Sialki-Consent") != "" || r.Header.Get("Sialki-Project") != "" {
					t.Error("header leak")
				}
				sdk.ServeHTTP(w, r)
			}))
			defer up.Close()
			a.Upstream.Endpoint = up.URL + "/mcp"
			a.Upstream.roots = roots(up)
			key := []byte("test webhook key for integration")
			store, err := billing.Open(filepath.Join(privateDir(t), "billing"), billing.Config{Business: "business", Secret: base64.StdEncoding.EncodeToString(key)})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			h, err := New(Config{"https://example.org", []Credential{a}}, store, store)
			if err != nil {
				t.Fatal(err)
			}
			relay := httptest.NewTLSServer(h)
			defer relay.Close()
			g.Endpoint = relay.URL + "/mcp"
			g.roots = roots(relay)
			call := g.forward(g.authorize)
			deliver := func(kind string) {
				now := time.Now().UTC()
				raw := fmt.Sprintf(`{"business_id":"business","type":"subscription.%s","timestamp":%q,"data":{"subscription_id":"sub","status":%q,"next_billing_date":%q}}`, kind, now.Format(time.RFC3339Nano), kind, now.Add(time.Hour).Format(time.RFC3339))
				mac := hmac.New(sha256.New, key)
				fmt.Fprintf(mac, "%s.%d.%s", kind, now.Unix(), raw)
				req, err := http.NewRequestWithContext(t.Context(), "POST", relay.URL+"/webhooks/dodo", strings.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Webhook-Id", kind)
				req.Header.Set("Webhook-Timestamp", fmt.Sprint(now.Unix()))
				req.Header.Set("Webhook-Signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
				resp, err := relay.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatal(resp.StatusCode)
				}
			}
			if _, err := call(t.Context()); err == nil || calls.Load() != 0 {
				t.Fatal("unpaid call")
			}
			deliver("active")
			result, err := call(t.Context())
			if err != nil || calls.Load() != 1 {
				t.Fatalf("call %v count %d", err, calls.Load())
			}
			if got := result.Content[0].(*mcp.TextContent).Text; !strings.Contains(got, "PRIVACY_MODE_LITE") || strings.Contains(got, "private") {
				t.Fatal(got)
			}
			deliver("cancelled")
			if _, err := call(t.Context()); err == nil || calls.Load() != 1 {
				t.Fatal("revocation failed")
			}
		})
	}
}
func roots(s *httptest.Server) *tls.Config {
	return s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
}
func TestScopeAndLimits(t *testing.T) {
	g, a, s := fixture(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	g.PublicKey = publicKey(pub)
	for _, field := range []string{"metadata", Operation} {
		g.Consent.Signature = ed25519.Sign(priv, []byte(strings.Replace(string(g.message(g.Consent.Expires)), field, "other", 1)))
		if err := g.Validate(g.Mode); err == nil || err.Error() != "CONSENT_SCOPE_MISMATCH" {
			t.Fatal(err)
		}
	}
	h := handler(t, a, s)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 || w.Body.String() != `{"ready":true}` {
		t.Fatal("health")
	}
	for range 100 {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+g.Token)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == 429 {
			return
		}
	}
	t.Fatal("no rate limit")
}
