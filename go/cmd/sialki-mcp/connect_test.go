package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pelletier/go-toml/v2"
	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig/testsupport"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/ipc"
	"go.yaml.in/yaml/v3"
)

type installedServer struct {
	Command any      `json:"command" toml:"command" yaml:"command"`
	Args    []string `json:"args" toml:"args" yaml:"args"`
	URL     string   `json:"url" toml:"url" yaml:"url"`
}

func readInstalledServer(t *testing.T, host, file string) installedServer {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var server installedServer
	switch host {
	case "codex-cli":
		var config struct {
			MCP map[string]installedServer `toml:"mcp_servers"`
		}
		if err := toml.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		server = config.MCP[hostconfig.ServerName]
	case "deepseek-harness":
		var patches []struct {
			Insert []struct {
				Name   string
				Config installedServer
			}
		}
		if err := yaml.Unmarshal(data, &patches); err != nil {
			t.Fatal(err)
		}
		if len(patches) != 1 || len(patches[0].Insert) != 1 ||
			patches[0].Insert[0].Name != "@deepseek-ai/dsh-mcp-client" {
			t.Fatal("DeepSeek config did not install one MCP client patch")
		}
		server = patches[0].Insert[0].Config
	default:
		var config struct {
			MCPServers map[string]struct {
				installedServer
				ServerURL       string `json:"serverUrl"`
				ProtocolVersion string `json:"protocolVersion"`
			}
			MCP struct{ Servers map[string]installedServer }
		}
		if err := json.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		entry := config.MCPServers[hostconfig.ServerName]
		switch host {
		case "opencode":
			server = config.MCP.Servers[hostconfig.ServerName]
		case "windsurf":
			server = entry.installedServer
			server.URL = entry.ServerURL
		case "qoder":
			if entry.ProtocolVersion != hostconfig.ProtocolVersion {
				t.Fatalf("Qoder protocol is %q", entry.ProtocolVersion)
			}
			server = entry.installedServer
		default:
			server = entry.installedServer
		}
	}
	return server
}

func (server installedServer) argv(t *testing.T) (string, []string) {
	t.Helper()
	switch command := server.Command.(type) {
	case string:
		if command != "" {
			return command, server.Args
		}
	case []any:
		argv := make([]string, len(command))
		for i, value := range command {
			var ok bool
			argv[i], ok = value.(string)
			if !ok || argv[i] == "" {
				t.Fatal("OpenCode command must contain strings")
			}
		}
		if len(argv) != 0 {
			return argv[0], argv[1:]
		}
	}
	t.Fatal("missing installed process command")
	return "", nil
}

func TestConnectProcesses(t *testing.T) {
	gateway, kernel, repo := buildTestProcesses(t)
	// The config uses native paths even when CI supplies mixed separators.
	gateway, kernel = filepath.Clean(gateway), filepath.Clean(kernel)
	connect := connectTestBinary(t, repo)
	root := testsupport.PrivateTempDir(t)
	state := provisionProcessState(t, kernel)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	launchArgs := []string{"--kernel", kernel, "--root", root, "--state-dir", state}
	configure := func(t *testing.T, host, transport, address string) installedServer {
		t.Helper()
		path := filepath.Join(root, "settings", host+"-"+transport)
		args := []string{"connect", "--host", host, "--transport", transport, "--gateway", gateway, "--config-path", path}
		args = append(args, launchArgs...)
		if address != "" {
			args = append(args, "--http", address)
		}
		if output, err := exec.CommandContext(ctx, connect, args...).CombinedOutput(); err != nil {
			t.Fatalf("sialki connect failed: %v\n%s", err, output)
		}
		return readInstalledServer(t, host, path)
	}

	for _, host := range hostconfig.SupportedHosts {
		t.Run("stdio/"+host, func(t *testing.T) {
			entry := configure(t, host, "stdio", "")
			command, args := entry.argv(t)
			if command != gateway || !slices.Equal(args, launchArgs) || entry.URL != "" {
				t.Fatalf("unexpected stdio launch: %q %q", command, args)
			}
			proofPath := filepath.Join(state, "control", host)
			// Supply authority in the operator launch, outside the host file.
			process := exec.CommandContext(ctx, command, append(args, "--controller-proof-file", proofPath)...)
			process.Stderr = os.Stderr
			session := connectSmokeClient(t, ctx, &mcp.CommandTransport{Command: process})
			checkConnectTools(t, ctx, session, proofPath)
		})
	}

	proofPath := filepath.Join(state, "control", "http")
	endpoint := startSmokeHTTP(t, ctx, gateway, append(launchArgs, "--controller-proof-file", proofPath)...)
	for _, host := range hostconfig.SupportedHosts {
		t.Run("http/"+host, func(t *testing.T) {
			entry := configure(t, host, "http", endpoint.Host)
			var transport mcp.Transport = &mcp.StreamableClientTransport{Endpoint: entry.URL, DisableStandaloneSSE: true}
			if host == "claude-desktop" {
				command, args := entry.argv(t)
				if command != gateway || !slices.Equal(args, []string{"--bridge-http", endpoint.String()}) {
					t.Fatal("Claude Desktop config did not start the native loopback bridge")
				}
				process := exec.CommandContext(ctx, command, args...)
				process.Stderr = os.Stderr
				transport = &mcp.CommandTransport{Command: process}
			} else if entry.URL != endpoint.String() || entry.Command != nil {
				t.Fatal("expected the running loopback URL without a launch command")
			}
			session := connectSmokeClient(t, ctx, transport)
			checkConnectTools(t, ctx, session, proofPath)
		})
	}
}

func connectTestBinary(t *testing.T, repo string) string {
	t.Helper()
	if binary := os.Getenv("SIALKI_TEST_CLI"); binary != "" {
		return binary
	}
	if binary := os.Getenv("SIALKI_TEST_CONNECT"); binary != "" {
		return binary
	}
	if os.Getenv("CI") == "true" {
		t.Fatal("SIALKI_TEST_CLI is required in CI")
	}
	binary := filepath.Join(t.TempDir(), "sialki")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	command := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "./cmd/sialki")
	command.Dir = filepath.Join(repo, "go")
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build sialki: %v\n%s", err, output)
	}
	return binary
}

func connectSmokeClient(t *testing.T, ctx context.Context, transport mcp.Transport) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "sialki-connect-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, transport, &mcp.ClientSessionOptions{ProtocolVersion: hostconfig.ProtocolVersion})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Error(err)
		}
	})
	if got := session.InitializeResult().ProtocolVersion; got != hostconfig.ProtocolVersion {
		t.Fatalf("negotiated MCP protocol %q", got)
	}
	return session
}

func checkConnectTools(t *testing.T, ctx context.Context, session *mcp.ClientSession, proofPath string) {
	t.Helper()
	var names []string
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	expected := []string{"cinema_blind_review_submit", "cinema_canon_query", "cinema_draft_submit",
		"cinema_export_interchange", "cinema_gate_validate", "cinema_ledger_check", "cinema_mode_list",
		"cinema_packet_mint", "cinema_packet_read", "cinema_project_init", "cinema_provenance_export", "cinema_session_close"}
	if !slices.Equal(names, expected) {
		t.Fatalf("tools = %v", names)
	}
	guest := processTools{t: t, ctx: ctx, session: session}
	var modes pb.ModeListResult
	guest.call("cinema_mode_list", &pb.ModeListRequest{}, &modes)
	if len(modes.GetModes()) != 3 {
		t.Fatal("expected all three privacy modes")
	}
	request := &pb.ProjectInitRequest{ProjectId: "PRJ-CONNECT", PrivacyMode: pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN}
	guest.reject("cinema_project_init", request, "CAPABILITY_DENIED")
	proof, err := ipc.ReadControllerProof(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(proof[:])
	operator := processTools{t: t, ctx: ctx, session: session, proof: proof[:]}
	var project pb.ProjectInitResult
	operator.call("cinema_project_init", request, &project)
	if project.GetProjectId() != request.GetProjectId() || project.GetSessionId() == "" {
		t.Fatal("expected an authorized project session")
	}
	var close pb.SessionCloseResult
	operator.call("cinema_session_close", &pb.SessionCloseRequest{ProjectId: project.GetProjectId(), SessionId: project.GetSessionId()}, &close)
}

func startSmokeHTTP(t *testing.T, parent context.Context, gateway string, args ...string) *url.URL {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	command := exec.CommandContext(ctx, gateway, append(args, "--http", "127.0.0.1:0")...)
	stderr, err := command.StderrPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = command.Wait()
	})
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		if _, endpoint, ok := strings.Cut(scanner.Text(), "Streamable HTTP listening on "); ok {
			address, err := url.Parse(endpoint)
			if err != nil {
				t.Fatal(err)
			}
			return address
		}
		t.Log(scanner.Text())
	}
	t.Fatal("HTTP gateway did not publish its address")
	return nil
}
