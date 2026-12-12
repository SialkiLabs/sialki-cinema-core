package hostconfig_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig/testsupport"
)

func TestEightUniqueHosts(t *testing.T) {
	if len(hostconfig.SupportedHosts) != 8 {
		t.Fatalf("expected 8 hosts, got %d", len(hostconfig.SupportedHosts))
	}
	seen := make(map[string]bool, len(hostconfig.SupportedHosts))
	for _, h := range hostconfig.SupportedHosts {
		if seen[h] {
			t.Fatalf("duplicate host %q", h)
		}
		seen[h] = true
	}
}

func testOptions(t *testing.T, host string) hostconfig.Options {
	t.Helper()
	dir := testsupport.PrivateTempDir(t)
	root := filepath.Join(dir, "workspace")
	state := filepath.Join(dir, "state")
	for _, path := range []string{root, state} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return hostconfig.Options{Host: host, Root: root, StateDir: state,
		Gateway: filepath.Join(dir, "bin", "sialki-mcp"), Kernel: filepath.Join(dir, "bin", "sialki-kerneld"),
		Transport: "stdio", ConfigPath: filepath.Join(dir, "settings", "config")}
}

func requireConfig(t *testing.T, options hostconfig.Options, changed bool) hostconfig.Result {
	t.Helper()
	results, err := hostconfig.Configure(options)
	if err != nil || len(results) != 1 || results[0].Changed != changed {
		t.Fatalf("Configure = %+v, %v, want changed %t", results, err, changed)
	}
	return results[0]
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestHostSettingsLifecycle(t *testing.T) {
	for _, host := range hostconfig.SupportedHosts {
		t.Run(host, func(t *testing.T) {
			options := testOptions(t, host)
			options.Remove = true
			requireConfig(t, options, false)
			options.Remove, options.DryRun = false, true
			requireConfig(t, options, true)
			parent := filepath.Dir(options.ConfigPath)
			if _, err := os.Lstat(parent); !os.IsNotExist(err) {
				t.Fatalf("dry run or missing uninstall created configuration directory: %v", err)
			}
			options.DryRun = false
			first := requireConfig(t, options, true)
			before := readBytes(t, first.Path)
			if !bytes.Contains(before, []byte(hostconfig.ServerName)) {
				t.Fatal("missing managed server entry")
			}
			assertNoSecrets(t, before)
			original, err := os.Stat(first.Path)
			if err != nil {
				t.Fatal(err)
			}
			options.Backup = true
			if again := requireConfig(t, options, false); again.Backup != "" {
				t.Fatal("no change created a backup")
			}
			current, err := os.Stat(first.Path)
			if err != nil || !os.SameFile(original, current) || !bytes.Equal(before, readBytes(t, first.Path)) {
				t.Fatal("identical run rewrote the config")
			}

			options.Transport, options.HTTP = "http", "127.0.0.1:4137"
			options.DryRun = true
			requireConfig(t, options, true)
			contents, err := os.ReadDir(parent)
			if err != nil || len(contents) != 1 || !bytes.Equal(before, readBytes(t, first.Path)) {
				t.Fatalf("dry run changed settings or siblings: %v, %v", contents, err)
			}
			options.DryRun = false
			http := requireConfig(t, options, true)
			after := readBytes(t, first.Path)
			if !bytes.Contains(after, []byte("http://127.0.0.1:4137/mcp")) {
				t.Fatal("missing loopback HTTP endpoint")
			}
			if host == "qoder" && !bytes.Contains(after, []byte(hostconfig.ProtocolVersion)) {
				t.Fatal("missing Qoder protocol revision")
			}
			if host == "codex-cli" && bytes.Contains(after, []byte("type")) {
				t.Fatal("Codex transport should be inferred from fields")
			}
			assertNoSecrets(t, after)
			if http.Backup == "" || !bytes.Equal(before, readBytes(t, http.Backup)) {
				t.Fatal("backup does not contain the original settings")
			}
			requireConfig(t, options, false)
			options.Remove, options.DryRun = true, true
			requireConfig(t, options, true)
			if !bytes.Equal(after, readBytes(t, first.Path)) {
				t.Fatal("dry run removed the entry")
			}
			options.DryRun, options.Backup = false, false
			requireConfig(t, options, true)
			requireConfig(t, options, false)
			if bytes.Contains(readBytes(t, first.Path), []byte(hostconfig.ServerName)) {
				t.Fatal("managed entry survived uninstall")
			}
		})
	}
}

func assertNoSecrets(t *testing.T, data []byte) {
	t.Helper()
	for _, key := range []string{"controller", "proof", "authorization", "token", "secret", "signing", "headers", "SIALKI_TEST_CANARY"} {
		if bytes.Contains(bytes.ToLower(data), bytes.ToLower([]byte(key))) {
			t.Fatalf("unexpected credential field %q", key)
		}
	}
}

func TestPreserveOtherHostSettings(t *testing.T) {
	t.Setenv("SIALKI_CONTROLLER_PROOF", "SIALKI_TEST_CANARY")
	t.Setenv("SIALKI_SIGNING_SECRET", "SIALKI_TEST_CANARY")
	for _, host := range hostconfig.SupportedHosts {
		t.Run(host, func(t *testing.T) {
			options := testOptions(t, host)
			before := `{"other":{"precision":1234567890123456789},"mcpServers":{"existing":{"command":"my-server"}}}`
			markers := []string{"1234567890123456789", "existing", "my-server"}
			switch host {
			case "codex-cli":
				before = "# Keep this comment\nkeep = 1979-05-27\n\n[mcp_servers.existing]\ncommand = 'my-server'\nargs = ['one', 'two']\n"
				markers = []string{"# Keep this comment", "keep = 1979-05-27", "[mcp_servers.existing]", "command = 'my-server'"}
			case "opencode":
				before = "{\n // Keep this comment\n \"mcp\":{\"servers\":{\"existing\":{\"type\":\"local\",\"command\":[\"my-server\"]}}},\n \"theme\":\"studio\",\n}\n"
				markers = []string{"// Keep this comment", "existing", "my-server", "studio"}
			case "deepseek-harness":
				before = "# Keep this comment\n- insert:\n  - id: existing\n    name: '@deepseek-ai/dsh-mcp-client'\n    config:\n      transport: stdio\n      serverName: existing\n      command: my-server\n"
				markers = []string{"# Keep this comment", "id: existing", "serverName: existing", "command: my-server"}
			}
			if err := os.Mkdir(filepath.Dir(options.ConfigPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(options.ConfigPath, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
			requireConfig(t, options, true)
			assertNoSecrets(t, readBytes(t, options.ConfigPath))
			options.Remove = true
			requireConfig(t, options, true)
			after := string(readBytes(t, options.ConfigPath))
			for _, marker := range markers {
				if !strings.Contains(after, marker) {
					t.Errorf("unrelated setting %q was lost", marker)
				}
			}
		})
	}
}

func TestOpenCodeEmptyAndAbsentMCP(t *testing.T) {
	options := testOptions(t, "opencode")
	dir := filepath.Dir(options.ConfigPath)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	empty := []byte(`{"theme":"studio","mcp":{}}`)
	if err := os.WriteFile(options.ConfigPath, empty, 0o600); err != nil {
		t.Fatal(err)
	}
	options.Backup = true
	for _, dry := range []bool{true, false} {
		options.DryRun = dry
		if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "OpenCode MCP settings layout") {
			t.Fatalf("dry run %t: empty MCP refusal = %v", dry, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || !bytes.Equal(empty, readBytes(t, options.ConfigPath)) {
			t.Fatalf("dry run %t: empty MCP settings or siblings changed: %v, %v", dry, entries, err)
		}
	}
	if err := os.WriteFile(options.ConfigPath, []byte(`{"theme":"studio"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	requireConfig(t, options, true)
	var doc struct {
		Theme string
		MCP   struct{ Servers map[string]json.RawMessage }
	}
	if err := json.Unmarshal(readBytes(t, options.ConfigPath), &doc); err != nil ||
		doc.Theme != "studio" || doc.MCP.Servers[hostconfig.ServerName] == nil {
		t.Fatalf("missing V2 server or unrelated setting: %+v, %v", doc, err)
	}
}

func TestOpenCodeV1ServerNamedServers(t *testing.T) {
	options := testOptions(t, "opencode")
	const server = `{"type":"local", "command": ["keep-this"], "enabled": true}`
	source := []byte("{\n // keep this comment\n \"mcp\": {\"servers\": " + server + "},\n}")
	if err := os.Mkdir(filepath.Dir(options.ConfigPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.ConfigPath, source, 0o600); err != nil {
		t.Fatal(err)
	}
	managed := func(want bool) {
		t.Helper()
		data := readBytes(t, options.ConfigPath)
		if !bytes.Contains(data, []byte(server)) || !bytes.Contains(data, []byte("// keep this comment")) {
			t.Fatalf("unrelated server changed: %s", data)
		}
		if bytes.Contains(data, []byte(`"`+hostconfig.ServerName+`"`)) != want {
			t.Fatalf("unexpected installation state: %s", data)
		}
	}
	requireConfig(t, options, true)
	managed(true)
	requireConfig(t, options, false)
	options.Transport, options.HTTP = "http", "127.0.0.1:4137"
	requireConfig(t, options, true)
	managed(true)
	requireConfig(t, options, false)
	options.Remove = true
	requireConfig(t, options, true)
	managed(false)
	requireConfig(t, options, false)

	// A nested map and an immediate server in the same group give conflicting layouts.
	ambiguous, err := json.Marshal(map[string]any{"mcp": map[string]any{
		"servers": map[string]any{"nested": map[string]string{"type": "remote"}},
		"direct":  map[string]string{"type": "local"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.ConfigPath, ambiguous, 0o600); err != nil {
		t.Fatal(err)
	}
	options.Remove = false
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "OpenCode MCP settings layout") {
		t.Fatalf("ambiguous OpenCode settings refusal = %v", err)
	}
	if !bytes.Equal(ambiguous, readBytes(t, options.ConfigPath)) {
		t.Fatal("ambiguous OpenCode settings changed")
	}
}

func TestCodexPreservesInlineAndDottedTOML(t *testing.T) {
	const (
		before = "# Keep this introduction\r\ntheme  =  'studio' # keep spacing\r\n\r\n"
		after  = "\r\n# Keep this heading\r\n[other]\r\nvalue = ['#', '}', ',']  # keep the epilogue\r\n"
	)
	for _, test := range []struct {
		name, install, remove string
	}{
		{
			name:    "inline",
			install: "mcp_servers = { keep = { command = 'keep},#', args = [']'] }, sialki-cinema = { command = 'outdated' }, other = {url = 'x'}   }  # keep inline comment\r\n",
			remove:  "mcp_servers = { keep = { command = 'keep},#', args = [']'] },  other = {url = 'x'}   }  # keep inline comment\r\n",
		},
		{
			name:    "dotted",
			install: "mcp_servers . keep . command  =  'keep' # keep this server\r\nmcp_servers . \"sialki-cinema\" . command = 'outdated' # keep this note\r\nmcp_servers.keep.args = ['#']\r\n",
			remove:  "mcp_servers . keep . command  =  'keep' # keep this server\r\n # keep this note\r\nmcp_servers.keep.args = ['#']\r\n",
		},
		{
			name:    "new inline entry",
			install: "mcp_servers = { keep = { command = 'keep' }   }  # keep inline comment\r\n",
			remove:  "mcp_servers = { keep = { command = 'keep' }   }  # keep inline comment\r\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := testOptions(t, "codex-cli")
			if err := os.Mkdir(filepath.Dir(options.ConfigPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(options.ConfigPath, []byte(before+test.install+after), 0o600); err != nil {
				t.Fatal(err)
			}
			requireConfig(t, options, true)
			installed := readBytes(t, options.ConfigPath)
			if !bytes.HasPrefix(installed, []byte(before)) || !bytes.Contains(installed, []byte(after)) ||
				!bytes.Contains(installed, []byte(hostconfig.ServerName)) || bytes.Contains(installed, []byte("outdated")) {
				t.Fatalf("unexpected install result:\n%s", installed)
			}
			requireConfig(t, options, false)
			options.Remove = true
			requireConfig(t, options, true)
			if got, want := string(readBytes(t, options.ConfigPath)), before+test.remove+after; got != want {
				t.Fatalf("removed TOML = %q, want %q", got, want)
			}
		})
	}
}

func TestRefuseMalformedSettingsAndLinks(t *testing.T) {
	for _, host := range hostconfig.SupportedHosts {
		t.Run(host, func(t *testing.T) {
			options := testOptions(t, host)
			parent := filepath.Dir(options.ConfigPath)
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			malformed := []byte("{ invalid")
			if err := os.WriteFile(options.ConfigPath, malformed, 0o600); err != nil {
				t.Fatal(err)
			}
			options.Backup = true
			for _, remove := range []bool{false, true} {
				options.Remove = remove
				if _, err := hostconfig.Configure(options); err == nil {
					t.Fatal("accepted malformed settings")
				}
			}
			if !bytes.Equal(malformed, readBytes(t, options.ConfigPath)) {
				t.Fatal("malformed settings were overwritten")
			}
			other := filepath.Join(parent, "other")
			if err := os.Rename(options.ConfigPath, other); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, options.ConfigPath); err != nil {
				t.Fatalf("create symlink test fixture: %v", err)
			}
			for _, remove := range []bool{false, true} {
				options.Remove = remove
				if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "without links") {
					t.Fatalf("symlink refusal = %v", err)
				}
			}
			if !bytes.Equal(malformed, readBytes(t, other)) {
				t.Fatal("symlink target was overwritten")
			}
			contents, err := os.ReadDir(parent)
			if err != nil || len(contents) != 2 {
				t.Fatalf("unexpected files created on rejection: %v, %v", contents, err)
			}
		})
	}
}

func TestInvalidInputs(t *testing.T) {
	base := testOptions(t, "claude-code")
	for _, change := range []func(*hostconfig.Options){
		func(o *hostconfig.Options) { o.Root = "relative" },
		func(o *hostconfig.Options) { o.StateDir = "relative" },
		func(o *hostconfig.Options) { o.StateDir = o.Root },
		func(o *hostconfig.Options) { o.StateDir = filepath.Join(o.Root, "private") },
		func(o *hostconfig.Options) { o.Host = "all" },
		func(o *hostconfig.Options) { o.Host = "unknown" },
		func(o *hostconfig.Options) { o.Transport = "sse" },
		func(o *hostconfig.Options) { o.HTTP = "127.0.0.1:1000" },
	} {
		options := base
		change(&options)
		if _, err := hostconfig.Configure(options); err == nil {
			t.Fatalf("invalid options were accepted: %+v", options)
		}
	}
	for _, address := range []string{"localhost:4000", "0.0.0.0:4000", "127.0.0.2:4000", "[::1]:4000",
		"127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:+4000", "127.0.0.1:4000/path",
		"127.0.0.1:80@evil.example", "http://127.0.0.1:4000"} {
		options := base
		options.Transport, options.HTTP = "http", address
		if _, err := hostconfig.Configure(options); err == nil {
			t.Errorf("accepted invalid endpoint %q", address)
		}
	}
	if _, err := os.Lstat(filepath.Dir(base.ConfigPath)); !os.IsNotExist(err) {
		t.Fatalf("invalid options created settings: %v", err)
	}
}

func TestConfigParentAndStateAliasAreRefused(t *testing.T) {
	options := testOptions(t, "qoder")
	link := filepath.Join(filepath.Dir(options.Root), "alias")
	if err := os.Symlink(options.Root, link); err != nil {
		t.Fatal(err)
	}
	options.ConfigPath = filepath.Join(link, "config.json")
	if _, err := hostconfig.Configure(options); err == nil {
		t.Fatal("linked config parent was accepted")
	}
	options.ConfigPath = filepath.Join(filepath.Dir(link), "settings", "config.json")
	options.StateDir = filepath.Join(link, "state")
	if _, err := hostconfig.Configure(options); err == nil {
		t.Fatal("state path crossed a linked component")
	}
	options.StateDir = filepath.Join(filepath.Dir(link), "state")
	options.Root = filepath.Join(link, "future")
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "verify workspace") {
		t.Fatalf("workspace path crossed a linked component: %v", err)
	}
}

func TestFoldedSuffixesOverlap(t *testing.T) {
	// Start at the last shared directory, even on volumes that resolve STATE.
	for _, tc := range []struct {
		workspace, state []string
		overlap          bool
	}{
		{[]string{"STATE", "FutureWorkspace"}, []string{"state"}, true},
		{[]string{"WORKSPACE"}, []string{"workspace", "state"}, true},
		{[]string{"STATE"}, []string{"state"}, true},
		{[]string{"STATE", "future"}, []string{"state", "other"}, false},
		{[]string{"STATEFUL"}, []string{"state"}, false},
	} {
		if hostconfig.SuffixesOverlap(tc.workspace, tc.state, true) != tc.overlap ||
			hostconfig.SuffixesOverlap(tc.state, tc.workspace, true) != tc.overlap {
			t.Errorf("overlap for %v and %v must be %t in both directions", tc.workspace, tc.state, tc.overlap)
		}
		if hostconfig.SuffixesOverlap(tc.workspace, tc.state, false) {
			t.Errorf("distinct case sensitive suffixes %v and %v overlap", tc.workspace, tc.state)
		}
	}
}

func TestWorkspaceAndStateSeparation(t *testing.T) {
	options := testOptions(t, "claude-code")
	base := filepath.Dir(options.Root)
	options.DryRun = true
	inside := filepath.Join(options.Root, "state")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{options.Root, options.Root},
		{options.Root, inside},
		{filepath.Join(options.StateDir, "future", "workspace"), options.StateDir},
	} {
		candidate := options
		candidate.Root, candidate.StateDir = pair[0], pair[1]
		if _, err := hostconfig.Configure(candidate); err == nil || !strings.Contains(err.Error(), "must be disjoint") {
			t.Errorf("accepted overlapping paths %v: %v", pair, err)
		}
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		candidate := options
		candidate.Root = filepath.Join(base, "STATE", "FutureWorkspace")
		if _, err := hostconfig.Configure(candidate); err == nil || !strings.Contains(err.Error(), "must be disjoint") {
			t.Errorf("accepted a future workspace under the differently cased state path: %v", err)
		}
		candidate.Root = filepath.Join(base, "WORKSPACE")
		candidate.StateDir = inside
		if _, err := hostconfig.Configure(candidate); err == nil || !strings.Contains(err.Error(), "must be disjoint") {
			t.Errorf("accepted state under a differently cased workspace path: %v", err)
		}
	}
	options.Root = filepath.Join(base, "different", "future")
	requireConfig(t, options, true)
	options.StateDir = filepath.Join(base, "missing-state")
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "verify state directory") {
		t.Fatalf("accepted a missing state directory: %v", err)
	}
}

func TestAllHostsPreflightRejectsOversizedRender(t *testing.T) {
	options := testOptions(t, "all")
	base := filepath.Dir(options.Root)
	for _, env := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "CODEX_HOME", "DSH_HOME"} {
		t.Setenv(env, base)
	}
	options.ConfigPath = ""
	options.Backup = true
	earlier := filepath.Join(options.Root, ".mcp.json")
	original := []byte("{\"unrelated\":true}\n")
	if err := os.WriteFile(earlier, original, 0o600); err != nil {
		t.Fatal(err)
	}
	later := filepath.Join(options.Root, ".cursor", "mcp.json")
	if err := os.Mkdir(filepath.Dir(later), 0o700); err != nil {
		t.Fatal(err)
	}
	const prefix, suffix = `{"pad":"`, `"}`
	large := []byte(prefix + strings.Repeat("x", (4<<20)-len(prefix)-len(suffix)) + suffix)
	if err := os.WriteFile(later, large, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		options.DryRun = dry
		results, err := hostconfig.Configure(options)
		if err == nil || !strings.Contains(err.Error(), "cursor (") || !strings.Contains(err.Error(), "would exceed 4 MiB") || len(results) != 0 {
			t.Fatalf("dry run %t: Configure = %v, %v", dry, results, err)
		}
		if !bytes.Equal(original, readBytes(t, earlier)) || !bytes.Equal(large, readBytes(t, later)) {
			t.Fatalf("dry run %t: settings changed after preflight refusal", dry)
		}
		entries, err := os.ReadDir(options.Root)
		if err != nil || len(entries) != 2 {
			t.Fatalf("dry run %t: unexpected paths after preflight refusal: %v, %v", dry, entries, err)
		}
	}
}

func TestConcurrentConfiguration(t *testing.T) {
	options := testOptions(t, "qoder")
	var wg sync.WaitGroup
	changes := make(chan bool, 8)
	for range cap(changes) {
		wg.Go(func() {
			results, err := hostconfig.Configure(options)
			if err != nil || len(results) != 1 {
				t.Errorf("concurrent Configure = %+v, %v", results, err)
				return
			}
			changes <- results[0].Changed
		})
	}
	wg.Wait()
	close(changes)
	count := 0
	for changed := range changes {
		if changed {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("wrote configuration %d times, want 1", count)
	}
}
