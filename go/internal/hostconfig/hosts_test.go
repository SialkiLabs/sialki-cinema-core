package hostconfig_test

import (
	"bytes"
	"os"
	"path/filepath"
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
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return hostconfig.Options{Host: host, Root: root, StateDir: filepath.Join(dir, "state"),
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
