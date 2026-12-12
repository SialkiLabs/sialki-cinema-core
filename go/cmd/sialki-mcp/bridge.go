package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

const (
	bridgeHTTPTimeout      = 30 * time.Second
	maxBridgeResponseBytes = 8 << 20
	maxBridgeTools         = 256
	maxBridgeToolPages     = 16
)

// bridgeHTTP lets a host with a local stdio configuration reach the same
// running gateway as hosts that support a local HTTP URL.
func bridgeHTTP(ctx context.Context, endpoint string) error {
	return runHTTPBridge(ctx, endpoint, os.Stdin, os.Stdout)
}

func runHTTPBridge(ctx context.Context, endpoint string, stdin io.ReadCloser, stdout io.WriteCloser) (runErr error) {
	address, ok := strings.CutPrefix(endpoint, "http://")
	if !ok || !strings.HasSuffix(address, "/mcp") {
		return errors.New("bridge requires a loopback HTTP gateway URL ending in /mcp")
	}
	address, err := hostconfig.LoopbackAddress(strings.TrimSuffix(address, "/mcp"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer stdin.Close()
	input := startBridgeInput(ctx, cancel, stdin)
	defer func() {
		if cause := context.Cause(ctx); errors.Is(cause, io.EOF) {
			runErr = nil
		} else if cause != nil && !errors.Is(cause, context.Canceled) {
			runErr = cause
		}
	}()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext}
	defer transport.CloseIdleConnections()
	startup, endStartup := context.WithTimeout(ctx, bridgeHTTPTimeout)
	defer endStartup()
	implementation := &mcp.Implementation{Name: "sialki-cinema", Version: version}
	client := mcp.NewClient(implementation, nil)
	session, err := client.Connect(startup, &mcp.StreamableClientTransport{
		Endpoint:             "http://" + address + "/mcp",
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
		HTTPClient: &http.Client{
			Timeout:       bridgeHTTPTimeout,
			Transport:     bridgeResponseLimit{ctx, transport},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, &mcp.ClientSessionOptions{ProtocolVersion: hostconfig.ProtocolVersion})
	if err != nil {
		return err
	}
	defer session.Close()
	if session.InitializeResult().ProtocolVersion != hostconfig.ProtocolVersion {
		return errors.New("bridge requires the cinema gateway protocol " + hostconfig.ProtocolVersion)
	}
	tools, err := discoverBridgeTools(startup, session.ListTools)
	if err != nil {
		return err
	}
	endStartup()
	server := mcp.NewServer(implementation, nil)
	for _, tool := range tools {
		server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			params := req.Params
			return session.CallTool(ctx, &mcp.CallToolParams{
				Meta: params.Meta, Name: params.Name, Arguments: params.Arguments,
				InputResponses: params.InputResponses, RequestState: params.RequestState,
			})
		})
	}
	return server.Run(ctx, &mcp.IOTransport{Reader: input, Writer: stdout, MaxLineLength: maxMCPRequestBytes})
}

type bridgeResponseLimit struct {
	lifetime context.Context
	next     http.RoundTripper
}

var errBridgeResponseSize = errors.New("bridge response body exceeds 8 MiB")

func (limit bridgeResponseLimit) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := limit.lifetime.Err(); err != nil {
		return nil, err
	}
	resp, err := limit.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxBridgeResponseBytes {
		return nil, errBridgeResponseSize
	}
	// Validate the entire body before the SDK can act on any of its messages.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBridgeResponseBytes+1))
	if len(body) > maxBridgeResponseBytes {
		return nil, errBridgeResponseSize
	}
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func discoverBridgeTools(ctx context.Context, list func(context.Context, *mcp.ListToolsParams) (*mcp.ListToolsResult, error)) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	cursors := make(map[string]bool)
	names := make(map[string]bool)
	cursor := ""
	for range maxBridgeToolPages {
		page, err := list(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		if len(page.Tools) > maxBridgeTools-len(tools) {
			return nil, errors.New("bridge tool discovery exceeds tool count limit")
		}
		for _, tool := range page.Tools {
			if tool == nil {
				return nil, errors.New("bridge received invalid tool metadata")
			}
			schema, ok := tool.InputSchema.(map[string]any)
			if !ok || schema["type"] != "object" || tool.Name == "" || names[tool.Name] {
				return nil, errors.New("bridge received invalid or duplicate tool metadata")
			}
			names[tool.Name] = true
		}
		tools = append(tools, page.Tools...)
		cursor = page.NextCursor
		if cursor == "" {
			return tools, nil
		}
		if cursors[cursor] {
			return nil, errors.New("bridge tool discovery repeated a cursor")
		}
		cursors[cursor] = true
	}
	return nil, errors.New("bridge tool discovery exceeds page limit")
}

type bridgeInput struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	ready  chan struct{}
	mu     sync.Mutex
	queue  bytes.Buffer
}

func startBridgeInput(ctx context.Context, cancel context.CancelCauseFunc, stdin io.Reader) *bridgeInput {
	input := &bridgeInput{ctx: ctx, cancel: cancel, ready: make(chan struct{}, 1)}
	go func() {
		var chunk [32 << 10]byte
		for ctx.Err() == nil {
			n, err := stdin.Read(chunk[:])
			if n != 0 {
				// Buffer input during discovery so a queued frame cannot hide EOF.
				input.mu.Lock()
				if n > maxMCPRequestBytes-input.queue.Len() {
					input.mu.Unlock()
					cancel(errors.New("bridge stdin queue capacity exceeded"))
					return
				}
				input.queue.Write(chunk[:n])
				input.mu.Unlock()
				select {
				case input.ready <- struct{}{}:
				default:
				}
			}
			if err != nil {
				cancel(err)
				return
			}
		}
	}()
	return input
}

func (input *bridgeInput) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for input.ctx.Err() == nil {
		input.mu.Lock()
		n, _ := input.queue.Read(p)
		input.mu.Unlock()
		if n != 0 {
			return n, nil
		}
		select {
		case <-input.ready:
		case <-input.ctx.Done():
		}
	}
	return 0, context.Cause(input.ctx)
}

func (input *bridgeInput) Close() error {
	input.cancel(nil)
	return nil
}
