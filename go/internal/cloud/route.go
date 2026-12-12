// Package cloud implements the only permitted remote cinema operation.
package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/catalog"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	Operation = "cinema_mode_list"
	protocol  = hostconfig.ProtocolVersion
	limit     = 64 << 10
)

var (
	identifier  = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
	unavailable = errors.New("RELAY_UNAVAILABLE")
	invalid     = errors.New("invalid cloud configuration")
)

type Scope struct{ Tenant, Project, Mode string }
type Consent struct {
	Expires   int64
	Signature signature
}

func (s Scope) message(exp int64) []byte {
	return fmt.Appendf(nil, "sialki/v1\n%s\n%s\n%s\n%s\nmetadata\n%d", s.Tenant, s.Project, s.Mode, Operation, exp)
}

func (s Scope) check(public []byte, c Consent) error {
	if !identifier.MatchString(s.Tenant) || !identifier.MatchString(s.Project) {
		return invalid
	}
	switch s.Mode {
	case "LITE":
		if c.Expires != 0 || len(c.Signature) != 0 {
			return invalid
		}
		return nil
	case "HYBRID":
		if len(c.Signature) == 0 {
			return errors.New("CONSENT_REQUIRED")
		}
		if len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, s.message(c.Expires), c.Signature) {
			return errors.New("CONSENT_SCOPE_MISMATCH")
		}
		now := time.Now().UTC().Unix()
		if c.Expires > now+86400 {
			return errors.New("CONSENT_TOO_LONG")
		}
		if c.Expires <= now {
			return errors.New("CONSENT_EXPIRED")
		}
		return nil
	default:
		return errors.New("CLOUD_DISABLED")
	}
}

type publicKey []byte
type signature []byte

func decodeField(data []byte, size int) ([]byte, error) {
	var s string
	if json.Unmarshal(data, &s) != nil {
		return nil, invalid
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != size || base64.StdEncoding.EncodeToString(b) != s {
		return nil, invalid
	}
	return b, nil
}

func (p *publicKey) UnmarshalJSON(data []byte) error {
	b, err := decodeField(data, ed25519.PublicKeySize)
	*p = b
	return err
}

func (p *signature) UnmarshalJSON(data []byte) error {
	b, err := decodeField(data, ed25519.SignatureSize)
	*p = b
	return err
}

func ReadConfig(path, workspace string, dst any) error {
	f, err := hostconfig.OpenPrivate(path, workspace, false)
	if err != nil {
		return invalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return invalid
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}

type Route struct {
	Endpoint, Token string
	roots           *tls.Config
}
type Gateway struct {
	Scope
	Route
	PublicKey publicKey
	Consent   Consent
}

func validHex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

func (r Route) valid() bool {
	u, err := url.Parse(r.Endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Path == "/mcp" && r.Endpoint == "https://"+u.Host+"/mcp" && validHex(r.Token)
}

func (g Gateway) Validate(mode string) error {
	if g.Mode != mode || !g.Route.valid() {
		return invalid
	}
	return g.Scope.check(g.PublicKey, g.Consent)
}

type guardedTransport struct {
	base      *http.Transport
	token     string
	authorize func(http.Header) error
}

func (t guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "POST" {
		return nil, unavailable
	}
	req := r.Clone(r.Context())
	req.Header = make(http.Header)
	for _, k := range []string{"Accept", "Content-Type", "Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version"} {
		if v := r.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	if err := t.authorize(req.Header); err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+t.token)
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit || resp.StatusCode/100 != 2 {
		return nil, unavailable
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

type invoke func(context.Context) (*mcp.CallToolResult, error)

func (r Route) forward(authorize func(http.Header) error) invoke {
	return func(ctx context.Context) (*mcp.CallToolResult, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		base := &http.Transport{TLSClientConfig: r.roots, MaxResponseHeaderBytes: limit, DisableCompression: true}
		defer base.CloseIdleConnections()
		client := mcp.NewClient(&mcp.Implementation{Name: "sialki-relay", Version: "1"}, nil)
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: r.Endpoint, DisableStandaloneSSE: true, MaxRetries: -1,
			HTTPClient: &http.Client{Timeout: 10 * time.Second, Transport: guardedTransport{base, r.Token, authorize},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		}, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
		if err != nil {
			return nil, unavailable
		}
		defer session.Close()
		if session.InitializeResult().ProtocolVersion != protocol {
			return nil, unavailable
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: Operation, Arguments: struct{}{}})
		if err != nil || result.IsError {
			return nil, unavailable
		}
		raw, err := json.Marshal(result.StructuredContent)
		var modes pb.ModeListResult
		if err != nil || protojson.Unmarshal(raw, &modes) != nil || len(modes.Modes) < 1 || len(modes.Modes) > 3 {
			return nil, unavailable
		}
		for _, m := range modes.Modes {
			if m < 1 || m > 3 {
				return nil, unavailable
			}
		}
		payload, err := protojson.Marshal(&modes)
		if err != nil {
			return nil, unavailable
		}
		return &mcp.CallToolResult{StructuredContent: json.RawMessage(payload), Content: []mcp.Content{&mcp.TextContent{Text: string(payload)}}}, nil
	}
}

func (g Gateway) authorize(h http.Header) error {
	if err := g.Validate(g.Mode); err != nil {
		return err
	}
	h.Set("Sialki-Mode", g.Mode)
	h.Set("Sialki-Project", g.Project)
	if g.Mode == "HYBRID" {
		h.Set("Sialki-Consent", fmt.Sprintf("%d.%x", g.Consent.Expires, g.Consent.Signature))
	}
	return nil
}

func (g Gateway) Register(server *mcp.Server) {
	forward := g.Route.forward(g.authorize)
	register(server, func(ctx context.Context) (*mcp.CallToolResult, error) {
		if err := g.Validate(g.Mode); err != nil {
			return nil, err
		}
		return forward(ctx)
	})
}

func register(server *mcp.Server, call invoke) {
	for _, tool := range catalog.Tools {
		if tool.Name != Operation {
			continue
		}
		server.AddTool(&mcp.Tool{Name: Operation, Description: tool.Description, InputSchema: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}},
			func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				var args map[string]json.RawMessage
				if len(req.Params.Arguments) > 0 && (json.Unmarshal(req.Params.Arguments, &args) != nil || args == nil || len(args) != 0) {
					return nil, errors.New("INVALID_ARGUMENT")
				}
				return call(ctx)
			})
	}
}
