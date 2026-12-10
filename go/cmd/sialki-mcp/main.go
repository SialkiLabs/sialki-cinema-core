// sialki-mcp is the official Tier 1 MCP gateway for the SIALKI cinema
// kernel. Transport: stdio by default, or Streamable HTTP bound to
// loopback with Origin 403 validation. Tool handlers return an explicit
// unimplemented error until the kernel IPC wiring lands in Phase 1 Step 2;
// no tool fakes success.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/catalog"
)

type emptyInput struct{}

type statusOutput struct {
	Status string `json:"status" jsonschema:"implementation status of the tool"`
}

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "sialki-cinema", Version: "0.1.0"}, nil)
	for _, tool := range catalog.Tools {
		name := tool.Name
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: tool.Description},
			func(ctx context.Context, req *mcp.CallToolRequest, in emptyInput) (*mcp.CallToolResult, statusOutput, error) {
				return nil, statusOutput{}, fmt.Errorf("tool %q is registered but not implemented: kernel wiring lands in Phase 1 Step 2", name)
			})
	}
	return server
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newStreamableHandler(server *mcp.Server) http.Handler {
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	protection := http.NewCrossOriginProtection()
	mux := http.NewServeMux()
	mux.Handle("/mcp", protection.Handler(handler))
	return mux
}

func main() {
	httpAddr := flag.String("http", "", "serve Streamable HTTP on this loopback address (for example 127.0.0.1:8765); empty means stdio")
	version := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *version {
		fmt.Println("sialki-mcp 0.1.0")
		return
	}

	server := newServer()

	if *httpAddr == "" {
		if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
			log.Fatal(err)
		}
		return
	}

	host, _, err := net.SplitHostPort(*httpAddr)
	if err != nil || !isLoopbackHost(host) {
		fmt.Fprintf(os.Stderr, "sialki-mcp: refusing non-loopback bind address %q\n", *httpAddr)
		os.Exit(2)
	}

	log.Printf("sialki-mcp: Streamable HTTP listening on http://%s/mcp", *httpAddr)
	if err := http.ListenAndServe(*httpAddr, newStreamableHandler(server)); err != nil {
		log.Fatal(err)
	}
}