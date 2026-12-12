package cloud

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/billing"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBearerScan(t *testing.T) {
	g, a, _ := fixture(t)
	now := time.Now()
	var s relay
	for i := 1; i <= 3; i++ {
		c := a
		c.Revoked = i == 2
		if i == 3 {
			c.Expires = now
		}
		s.accounts = append(s.accounts, account{sha256.Sum256([]byte(strings.Repeat(fmt.Sprint(i), 64))), c})
	}
	s.accounts = append(s.accounts, account{sha256.Sum256([]byte(g.Token)), a})
	var group sync.WaitGroup
	for _, token := range []string{"1", "2", "3", "4", "a"} {
		group.Go(func() {
			_, ok := s.match(strings.Repeat(token, 64), now)
			if ok != (token == "1" || token == "a") {
				t.Error(token)
			}
		})
	}
	group.Wait()
}

func TestConsentCeiling(t *testing.T) {
	g, a, s := fixture(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	g.PublicKey = publicKey(pub)
	a.PublicKey = g.PublicKey
	for _, seconds := range []int64{86400, 86500} {
		g.Consent.Expires = time.Now().Unix() + seconds
		g.Consent.Signature = ed25519.Sign(priv, g.message(g.Consent.Expires))
		var group sync.WaitGroup
		for range 4 {
			group.Go(func() {
				if (g.Validate(g.Mode) == nil) != (seconds == 86400) {
					t.Error(seconds)
				}
			})
		}
		group.Wait()
		if (g.Validate(g.Mode) == nil) != (seconds == 86400) {
			t.Fatal(seconds)
		}
		r := httptest.NewRequest("POST", "https://example.org/mcp", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+g.Token)
		r.Header.Set("Sialki-Project", g.Project)
		r.Header.Set("Sialki-Mode", g.Mode)
		r.Header.Set("Sialki-Consent", fmt.Sprintf("%d.%x", g.Consent.Expires, g.Consent.Signature))
		w := httptest.NewRecorder()
		handler(t, a, s).ServeHTTP(w, r)
		if seconds == 86400 && w.Code != 400 || seconds > 86400 && (w.Code != 403 || !strings.Contains(w.Body.String(), "CONSENT_TOO_LONG")) {
			t.Fatal(w.Code, w.Body)
		}
	}
}
func TestStrictFields(t *testing.T) {
	for _, n := range []int{32, 64} {
		field := func(s string) string {
			if n == 32 {
				return `{"PublicKey":` + s + `}`
			}
			return `{"Consent":{"Signature":` + s + `}}`
		}
		for _, bad := range []string{"[" + strings.Repeat("1,", n-1) + "1]", "null", `"AA=="`, `"!"`} {
			if json.Unmarshal([]byte(field(bad)), new(Gateway)) == nil {
				t.Error(bad)
			}
			if n == 32 && json.Unmarshal([]byte(field(bad)), new(Credential)) == nil {
				t.Error("relay", bad)
			}
		}
	}
}

func command(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
}
func TestPrivatePaths(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "config")
	f, err := hostconfig.OpenPrivate(path, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"Token":"secret"}`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var g Gateway
	if ReadConfig(path, "", &g) != nil || g.Token != "secret" {
		t.Fatal("valid config")
	}
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			var cfg Gateway
			if ReadConfig(path, "", &cfg) != nil || cfg.Token != "secret" {
				t.Error("concurrent config")
			}
			if ReadConfig(path, dir, new(Gateway)) == nil {
				t.Error("workspace config")
			}
		})
	}
	group.Wait()
	if ReadConfig(path, dir, new(Gateway)) == nil {
		t.Fatal("workspace")
	}
	check := func(p string) {
		t.Helper()
		var cfg Gateway
		if ReadConfig(p, "", &cfg) == nil || cfg.Token != "" {
			t.Error("config accepted", p)
		}
		store, err := billing.Open(p, billing.Config{Business: "bus", Secret: base64.StdEncoding.EncodeToString(make([]byte, 32))})
		if err == nil {
			store.Close()
			t.Fatal("ledger accepted", p)
		}
		if file, err := hostconfig.OpenPrivate(p, "", true); err == nil {
			file.Close()
			t.Fatal("ledger handle exposed", p)
		}
	}
	check("relative")
	link := filepath.Join(dir, "link")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	check(path)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		command(t, "cmd.exe", "/c", "mklink", "/J", link, privateDir(t))
	}
	check(link)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	switch runtime.GOOS {
	case "windows":
		command(t, "icacls", path, "/grant", "*S-1-1-0:R")
		check(path)
		command(t, "icacls", path, "/remove:g", "*S-1-1-0")
		command(t, "icacls", dir, "/grant", "*S-1-1-0:(DC)")
	case "darwin":
		command(t, "chmod", "+a", "everyone allow read", path)
		check(path)
		command(t, "chmod", "-N", path)
		command(t, "chmod", "+a", "everyone allow delete_child", dir)
	default:
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		check(path)
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0770); err != nil {
			t.Fatal(err)
		}
	}
	check(path)
}
