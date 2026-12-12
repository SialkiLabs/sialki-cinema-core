package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

// bridgeHTTP lets a host with a local stdio configuration reach the same
// running gateway as hosts that support a local HTTP URL.
func bridgeHTTP(ctx context.Context, endpoint string) error {
	address, ok := strings.CutPrefix(endpoint, "http://")
	if !ok || !strings.HasSuffix(address, "/mcp") {
		return errors.New("bridge requires a loopback HTTP gateway URL ending in /mcp")
	}
	address, err := hostconfig.LoopbackAddress(strings.TrimSuffix(address, "/mcp"))
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext, ResponseHeaderTimeout: 30 * time.Second}
	defer transport.CloseIdleConnections()
	implementation := &mcp.Implementation{Name: "sialki-cinema", Version: version}
	client := mcp.NewClient(implementation, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "http://" + address + "/mcp",
		DisableStandaloneSSE: true,
		HTTPClient: &http.Client{
			Transport:     transport,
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
	server := mcp.NewServer(implementation, nil)
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			return err
		}
		server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			params := req.Params
			return session.CallTool(ctx, &mcp.CallToolParams{
				Meta: params.Meta, Name: params.Name, Arguments: params.Arguments,
				InputResponses: params.InputResponses, RequestState: params.RequestState,
			})
		})
	}
	return server.Run(ctx, &mcp.StdioTransport{MaxLineLength: maxMCPRequestBytes})
}
