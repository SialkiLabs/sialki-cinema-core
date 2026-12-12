// sialki-mcp serves the cinema tools over MCP and routes all project operations
// through the authenticated local kernel connection.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/cloud"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/ipc"
)

const (
	version = "0.1.0"
	// Allows the kernel's 4 MiB draft limit plus Base64 and JSON overhead.
	maxMCPRequestBytes = 6 << 20
)

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1"
}

func newStreamableHandler(server *mcp.Server) http.Handler {
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		MaxRequestBodyBytes: maxMCPRequestBytes,
	})
	protected := http.NewCrossOriginProtection().Handler(handler)
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if address, _, err := net.SplitHostPort(host); err == nil {
			host = address
		}
		if !isLoopbackHost(host) {
			http.Error(w, "Invalid Host", http.StatusForbidden)
			return
		}
		origins := r.Header.Values("Origin")
		if len(origins) != 0 && (len(origins) != 1 || !strings.EqualFold(origins[0], "http://"+r.Host)) {
			http.Error(w, "Invalid Origin", http.StatusForbidden)
			return
		}
		protected.ServeHTTP(w, r)
	})
	return mux
}

func defaultKernelPath() string {
	name := "sialki-kerneld"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if executable, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(executable), name)
		if info, err := os.Stat(sibling); err == nil && !info.IsDir() {
			return sibling
		}
	}
	return name
}

func serve(ctx context.Context, args []string) (status int, runErr error) {
	flags := flag.NewFlagSet("sialki-mcp", flag.ContinueOnError)
	httpAddr := flags.String("http", "", "serve Streamable HTTP on a 127.0.0.1 address; empty means stdio")
	bridgeURL := flags.String("bridge-http", "", "serve tools over stdio from a running loopback gateway")
	printVersion := flags.Bool("version", false, "print version and exit")
	root := flags.String("root", ".", "local workspace root for the kernel")
	stateDir := flags.String("state-dir", "", "operator private state directory, separate from the workspace")
	kernelPath := flags.String("kernel", defaultKernelPath(), "path to sialki-kerneld")
	proofFile := flags.String("controller-proof-file", "", "publish this launch's 32 byte controller proof to a new owner only file")
	controlEndpoint := flags.String("control-endpoint-file", "", "publish an owner only IPC descriptor for operator commands")
	attachEndpoint := flags.String("attach-endpoint-file", "", "connect to an existing kernel through its owner only IPC descriptor")
	mode := flags.String("privacy-mode", "SOVEREIGN", "SOVEREIGN, HYBRID or LITE")
	config := flags.String("cloud-config", "", "private relay configuration for stdio")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if flags.NArg() != 0 {
		return 2, errors.New("Unexpected positional arguments.")
	}
	var gateway cloud.Gateway
	if *mode == "SOVEREIGN" {
		if *config != "" {
			return 2, errors.New("SOVEREIGN refuses cloud configuration")
		}
	} else {
		if (*mode != "HYBRID" && *mode != "LITE") || *root == "" || *config == "" || *httpAddr != "" || *bridgeURL != "" {
			return 2, errors.New("cloud modes require explicit stdio configuration")
		}
		if err := cloud.ReadConfig(*config, *root, &gateway); err != nil {
			return 2, err
		}
		if err := gateway.Validate(*mode); err != nil {
			return 2, err
		}
	}
	if *printVersion {
		fmt.Println("sialki-mcp " + version)
		return 0, nil
	}
	if *mode == "LITE" {
		conflict := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "privacy-mode" && f.Name != "cloud-config" {
				conflict = true
			}
		})
		if conflict {
			return 2, errors.New("LITE cannot configure a kernel")
		}
		server := mcp.NewServer(&mcp.Implementation{Name: "sialki-cinema", Version: version}, nil)
		gateway.Register(server)
		if err := server.Run(ctx, &mcp.StdioTransport{MaxLineLength: maxMCPRequestBytes}); err != nil && ctx.Err() == nil {
			return 1, err
		}
		return 0, nil
	}
	if *bridgeURL != "" {
		conflict := false
		flags.Visit(func(f *flag.Flag) {
			conflict = conflict || f.Name != "bridge-http"
		})
		if conflict {
			return 2, errors.New("--bridge-http must be used by itself")
		}
		if err := bridgeHTTP(ctx, *bridgeURL); err != nil && ctx.Err() == nil {
			return 1, err
		}
		return 0, nil
	}
	if *attachEndpoint != "" && (*controlEndpoint != "" || *proofFile != "" || *stateDir != "") {
		return 2, errors.New("Attach mode cannot publish an endpoint or configure a new controller proof.")
	}
	if *attachEndpoint == "" && *stateDir == "" {
		return 2, errors.New("--state-dir is required when launching a kernel.")
	}

	var listener net.Listener
	if *httpAddr != "" {
		host, _, err := net.SplitHostPort(*httpAddr)
		if err != nil || !isLoopbackHost(host) {
			return 2, errors.New("Streamable HTTP must bind to 127.0.0.1.")
		}
		listener, err = net.Listen("tcp4", *httpAddr)
		if err != nil {
			return 1, fmt.Errorf("open Streamable HTTP listener: %w", err)
		}
		defer listener.Close()
	}

	var client *ipc.Client
	var err error
	if *attachEndpoint != "" {
		client, err = ipc.Attach(ctx, *attachEndpoint)
	} else {
		client, err = ipc.Start(ctx, *kernelPath, *root, *stateDir, *proofFile)
	}
	if err != nil {
		return 1, fmt.Errorf("connect to the local cinema kernel: %w", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			status = 1
			runErr = errors.Join(runErr, fmt.Errorf("close cinema kernel connection: %w", err))
		}
	}()
	if *controlEndpoint != "" {
		if err := client.PublishEndpoint(*controlEndpoint); err != nil {
			return 1, fmt.Errorf("publish controller endpoint: %w", err)
		}
	}

	server := scopedServer(client, gateway.Project)
	if *mode == "HYBRID" {
		gateway.Register(server)
	}
	if listener == nil {
		if err := server.Run(ctx, &mcp.StdioTransport{MaxLineLength: maxMCPRequestBytes}); err != nil && ctx.Err() == nil {
			return 1, err
		}
		return 0, nil
	}

	httpServer := &http.Server{
		Handler:           newStreamableHandler(server),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { _ = httpServer.Close() })
	defer stop()
	log.Printf("sialki-mcp: Streamable HTTP listening on http://%s/mcp", listener.Addr())
	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return 1, err
	}
	return 0, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := os.Args[1:]
	var status int
	var err error
	if len(args) != 0 && (args[0] == "seat-issue" || args[0] == "seat-revoke") {
		status, err = runSeatControl(ctx, args[0], args[1:], os.Stdin, os.Stdout)
	} else {
		status, err = serve(ctx, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sialki-mcp:", err)
	}
	if status != 0 {
		os.Exit(status)
	}
}
