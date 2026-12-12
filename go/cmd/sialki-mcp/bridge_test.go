package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bridgeTestOutput struct{ io.Writer }

func (bridgeTestOutput) Close() error { return nil }

func TestBridgeBuffersPendingInputInOrder(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	input := startBridgeInput(ctx, cancel, reader)
	const payload = "queued before the bridge can receive\n"
	want := strings.Repeat(payload, 16)
	for _, b := range []byte(want) {
		if _, err := writer.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(input, got); err != nil || string(got) != want {
		t.Fatalf("buffered input changed: %v", err)
	}
}

func TestBridgeStdinEOFInterruptsStartup(t *testing.T) {
	responseStarted := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case responseStarted <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	done := make(chan error, 1)
	go func() {
		done <- runHTTPBridge(ctx, server.URL+"/mcp", reader, bridgeTestOutput{io.Discard})
	}()
	select {
	case <-responseStarted:
	case err := <-done:
		t.Fatalf("bridge exited before stall: %v", err)
	case <-ctx.Done():
		t.Fatal("bridge did not reach the upstream")
	}
	// The reader must see EOF even with a frame queued before discovery finishes.
	if _, err := io.WriteString(writer, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("bridge shutdown on EOF: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bridge waited for upstream after stdin EOF")
	}
}

func TestBridgeResponseBodyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, strings.Repeat("x", maxBridgeResponseBytes))
		if r.URL.Path == "/overflow" {
			_, _ = io.WriteString(w, "y")
		}
	}))
	t.Cleanup(server.Close)
	base := server.Client()
	client := &http.Client{Transport: bridgeResponseLimit{t.Context(), base.Transport}, Timeout: 5 * time.Second}
	resp, err := client.Get(server.URL + "/exact")
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || n != maxBridgeResponseBytes {
		t.Fatalf("read exact body limit: %d, %v", n, err)
	}
	if resp, err := client.Get(server.URL + "/overflow"); !errors.Is(err, errBridgeResponseSize) || resp != nil {
		t.Fatalf("oversized response = %v, %v", resp, err)
	}
}

func TestBridgeResponseBodyDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	transport := bridgeResponseLimit{t.Context(), server.Client().Transport}
	client := &http.Client{Transport: transport, Timeout: 300 * time.Millisecond}
	testCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(testCtx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := client.Do(req); !errors.Is(err, context.DeadlineExceeded) || resp != nil || testCtx.Err() != nil {
		t.Fatalf("stalled body response = %v, %v (outer deadline: %v)", resp, err, testCtx.Err())
	}
}

func TestBridgeDiscoveryLimits(t *testing.T) {
	for _, test := range []struct {
		name, refusal string
		wantCalls     int
		next          func(int) (int, string)
	}{
		{"aggregate count", "tool count limit", 2, func(page int) (int, string) {
			return maxBridgeTools/2 + 1, strconv.Itoa(page)
		}},
		{"page count", "page limit", maxBridgeToolPages, func(page int) (int, string) {
			return 1, strconv.Itoa(page)
		}},
		{"repeated cursor", "repeated a cursor", 2, func(int) (int, string) {
			return 1, "repeat"
		}},
		{"exact limits", "", maxBridgeToolPages, func(page int) (int, string) {
			cursor := strconv.Itoa(page)
			if page == maxBridgeToolPages {
				cursor = ""
			}
			return maxBridgeTools / maxBridgeToolPages, cursor
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			expectedCursor := ""
			tools, err := discoverBridgeTools(t.Context(), func(_ context.Context, params *mcp.ListToolsParams) (*mcp.ListToolsResult, error) {
				if params.Cursor != expectedCursor {
					t.Fatalf("cursor = %q, want %q", params.Cursor, expectedCursor)
				}
				calls++
				n, next := test.next(calls)
				expectedCursor = next
				page := &mcp.ListToolsResult{NextCursor: next}
				for i := range n {
					page.Tools = append(page.Tools, &mcp.Tool{
						Name: fmt.Sprintf("tool-%d-%d", calls, i), InputSchema: map[string]any{"type": "object"},
					})
				}
				return page, nil
			})
			if calls != test.wantCalls {
				t.Fatalf("requested %d pages, want %d", calls, test.wantCalls)
			}
			if test.refusal == "" {
				if err != nil || len(tools) != maxBridgeTools {
					t.Fatalf("discovery = %d tools, %v", len(tools), err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.refusal) || tools != nil {
				t.Fatalf("discovery = %d tools, %v, want %q", len(tools), err, test.refusal)
			}
		})
	}
}
