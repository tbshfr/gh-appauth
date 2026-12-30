package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tbshfr/gh-appauth/internal/api"
)

func TestAuthStatus(t *testing.T) {
	fb, _ := shimEnv(t)
	for _, args := range [][]string{{}, {"--hostname", "github.com", "--active"}, {"-h=github.com", "-a"}, {"-hgithub.com"}, {"-ah", "github.com"}, {"-ahgithub.com"}} {
		out, errOut, err := shim(nil, append([]string{"auth", "status"}, args...)...)
		if err != nil || !strings.Contains(out, "✓ Logged in to github.com account tester (gh-appauth)\n  - Active account: true\n") {
			t.Errorf("%v: %q %q %v", args, out, errOut, err)
		}
	}
	if fb.calls() != 0 {
		t.Errorf("status asked for %d tokens", fb.calls())
	}

	t.Setenv("GH_APPAUTH_SECRET", "gaa_wrong")
	out, errOut, err := shim(nil, "auth", "status")
	if err != exitCode(1) || strings.Contains(out+errOut, "Logged in") || !strings.Contains(errOut, "unknown client secret") {
		t.Errorf("refused client: %q %q %v", out, errOut, err)
	}
}

func TestAuthStatusJSON(t *testing.T) {
	shimEnv(t)
	accounts := func(args ...string) []authAccount {
		t.Helper()
		out, errOut, err := shim(nil, append([]string{"auth", "status", "--json", "hosts"}, args...)...)
		var got struct{ Hosts map[string][]authAccount }
		if err != nil || json.Unmarshal([]byte(out), &got) != nil {
			t.Fatalf("%q %q %v", out, errOut, err)
		}
		return got.Hosts["github.com"]
	}
	got := accounts()
	if len(got) != 2 || got[0].Login != "tester" || !got[0].Active || got[1].Login != "acme/api" || got[1].Active || got[1].State != "success" {
		t.Errorf("accounts: %+v", got)
	}
	for flag, want := range map[string]int{"--active": 1, "-a": 1, "--active=true": 1, "-a=false": 2} {
		if got := accounts(flag); len(got) != want || got[0].Login != "tester" {
			t.Errorf("%s: %+v", flag, got)
		}
	}
	t.Setenv("GH_APPAUTH_SECRET", "gaa_wrong")
	if got := accounts(); len(got) != 1 || got[0].State != "error" || got[0].Error != "unknown client secret" {
		t.Errorf("refused client: %+v", got)
	}
}

func TestAuthToken(t *testing.T) {
	fb, _ := shimEnv(t)
	// GH_REPO is acme/web, whose cached token GitHub rejects.
	out, _, err := shim(nil, "auth", "token")
	if err != nil || out != "ghs_tok1_acme_web\n" {
		t.Errorf("rejected cached token: %q %v", out, err)
	}
	if inv := fb.invalidations(); len(inv) != 1 || inv[0] != "ghs_dead" {
		t.Errorf("invalidated %v", inv)
	}
	if out, _, err = shim(nil, "auth", "token", "--user", "tester"); err != nil || out != "ghs_tok1_acme_web\n" {
		t.Errorf("--user tester: %q %v", out, err)
	}
	if out, _, err = shim(nil, "auth", "token", "--hostname", "github.com", "--user", "acme/api"); err != nil || out != "ghs_tok2_acme_api\n" {
		t.Errorf("--user acme/api: %q %v", out, err)
	}
	if out, _, err = shim(nil, "auth", "token", "-uacme/api", "-hgithub.com"); err != nil || out != "ghs_tok2_acme_api\n" {
		t.Errorf("-uacme/api: %q %v", out, err)
	}
	for _, user := range []string{"acme/denied", "a/b/c", "someone"} {
		if out, _, err = shim(nil, "auth", "token", "--user", user); err == nil || out != "" {
			t.Errorf("--user %s: %q %v", user, out, err)
		}
	}
	t.Setenv("GH_REPO", "")
	if out, _, err = shim(nil, "auth", "token"); err == nil || out != "" {
		t.Errorf("no repo: %q %v", out, err)
	}
}

func ghLogins(t *testing.T, hostsYML string) {
	t.Helper()
	d := t.TempDir()
	t.Setenv("GH_CONFIG_DIR", d)
	if err := os.WriteFile(filepath.Join(d, "hosts.yml"), []byte(hostsYML), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Not through cmdGHShim: it would replace the test process with gh.
func wantHandled(t *testing.T, want bool, cmds ...string) {
	t.Helper()
	for _, c := range cmds {
		var out bytes.Buffer
		if got, err := shimAuth(strings.Fields(c), &out, io.Discard); got != want || err != nil || !got && out.Len() > 0 {
			t.Errorf("%s: handled %v, %q, %v", c, got, out.String(), err)
		}
	}
}

func TestAuthLeftToGH(t *testing.T) {
	fb, _ := shimEnv(t)
	wantHandled(t, false,
		"auth status --hostname ghe.example", "auth status --json hosts --jq .hosts", "auth status --help",
		"auth status --json=", "auth status --active=maybe", "auth status extra", "auth status -h",
		"auth token --help", "auth token --active", "auth login", "auth setup-git", "auth", "pr list")
	t.Setenv("GH_HOST", "ghe.example")
	wantHandled(t, false, "auth status", "auth token", "auth token --user acme/api")
	wantHandled(t, true, "auth status --hostname github.com")
	t.Setenv("GH_HOST", "")
	t.Setenv("GH_APPAUTH_BROKER", "")
	wantHandled(t, false, "auth status", "auth token")
	if fb.calls() != 0 {
		t.Errorf("asked for %d tokens", fb.calls())
	}
}

const gheLogins = `ghe.example:
    users:
        someone:
            oauth_token: x
    git_protocol: https
    user: someone
"ghe2.example:8443":
    users:
        someone:
    user: someone
`

func TestAuthExistingLogin(t *testing.T) {
	fb, _ := shimEnv(t)
	ghLogins(t, gheLogins)
	wantHandled(t, false, "auth status", "auth token", "auth status --json hosts", "auth token --user someone")
	if fb.calls() != 0 {
		t.Error("asked for a github.com token for another host")
	}
	wantHandled(t, true, "auth status --hostname github.com", "auth token --hostname github.com", "auth token --user acme/api")

	ghLogins(t, "github.com:\n    user: someone\n    git_protocol: https\n")
	wantHandled(t, false, "auth status", "auth token", "auth status --hostname github.com", "auth token -h github.com")
	wantHandled(t, true, "auth token --user acme/api")

	// Not logins: what a logout and `gh config set --host` leave behind.
	for _, y := range []string{"", "{}\n", "github.com:\n    git_protocol: ssh\n"} {
		ghLogins(t, y)
		wantHandled(t, true, "auth status", "auth token")
	}
}

func TestAuthTokenStillRejected(t *testing.T) {
	fb, _ := shimEnv(t)
	fb.token = "ghs_dead"
	if out, _, err := shim(nil, "auth", "token"); err == nil || out != "" {
		t.Errorf("printed a rejected token: %q %v", out, err)
	}
}

// GitHub refuses the token, then can't say when the broker hands it out again.
func TestAuthTokenRejectedThenUnknown(t *testing.T) {
	fb, _ := shimEnv(t)
	fb.token = "ghs_dead"
	var n atomic.Int32
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(502)
	}))
	t.Cleanup(gh.Close)
	t.Setenv("GH_APPAUTH_GITHUB_API", gh.URL)
	if out, _, err := shim(nil, "auth", "token"); err == nil || out != "" {
		t.Errorf("printed a rejected token: %q %v", out, err)
	}
	// Nor may the next command find it in the cache.
	fb.mu.Lock()
	fb.token = "ghs_new"
	fb.mu.Unlock()
	if out, _, err := shim(nil, "auth", "token"); err != nil || out != "ghs_new\n" {
		t.Errorf("next command: %q %v", out, err)
	}
}

func TestAuthStatusIncompleteAnswer(t *testing.T) {
	old := authStatusTimeout
	authStatusTimeout = 200 * time.Millisecond
	t.Cleanup(func() { authStatusTimeout = old })
	shimEnv(t)
	for name, stall := range map[string]bool{"empty": false, "stalled": true} {
		broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			if stall {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}
		}))
		t.Setenv("GH_APPAUTH_BROKER", broker.URL)
		t.Setenv("GH_APPAUTH_FINGERPRINT", "")
		if out, _, err := shim(nil, "auth", "status", "--json", "hosts"); err != nil || !strings.Contains(out, `"state":"error"`) {
			t.Errorf("%s: %q %v", name, out, err)
		}
		if out, errOut, err := shim(nil, "auth", "status"); err != exitCode(1) {
			t.Errorf("%s: %q %q %v", name, out, errOut, err)
		}
		broker.Close()
	}
}

func TestAuthStatusSlowBroker(t *testing.T) {
	old := authStatusTimeout
	authStatusTimeout = 200 * time.Millisecond
	t.Cleanup(func() { authStatusTimeout = old })
	for path, want := range map[string]string{"/v1/repos": `"state":"success"`, "/v1/whoami": `"state":"error"`} {
		fb, _ := shimEnv(t)
		fb.slowPath = path
		start := time.Now()
		out, errOut, err := shim(nil, "auth", "status", "--json", "hosts")
		if err != nil || !strings.Contains(out, want) || strings.Contains(out, "acme/api") {
			t.Errorf("%s: %q %q %v", path, out, errOut, err)
		}
		if d := time.Since(start); d > 800*time.Millisecond {
			t.Errorf("%s: took %v", path, d)
		}
	}
}

func TestGrantedReposLimitsOwners(t *testing.T) {
	fb, _ := shimEnv(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	bc, err := newBrokerClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	patterns := []string{"acme/*", "*/*"}
	for i := range 60 {
		patterns = append(patterns, "org"+strings.Repeat("x", i)+"/*")
	}
	_, got := grantedRepos(bc, []api.Grant{{Repos: patterns}})
	if !slices.Equal(got, []string{"acme/api"}) {
		t.Errorf("repos: %v", got)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if fb.repoCalls != maxAuthListOwners {
		t.Errorf("%d listings, want %d", fb.repoCalls, maxAuthListOwners)
	}
}

func TestAuthOwnerTokens(t *testing.T) {
	fb, _ := shimEnv(t)
	fb.mu.Lock()
	fb.grants = []api.Grant{
		{App: "a", Repos: []string{"acme/*"}, OwnerTokens: true},
		{App: "a", Repos: []string{"empty/*"}, OwnerTokens: true},
	}
	fb.mu.Unlock()

	out, errOut, err := shim(nil, "auth", "status", "--json", "hosts")
	var got struct{ Hosts map[string][]authAccount }
	if err != nil || json.Unmarshal([]byte(out), &got) != nil {
		t.Fatalf("%q %q %v", out, errOut, err)
	}
	accs := got.Hosts["github.com"]
	if len(accs) != 3 || accs[0].Login != "tester" || accs[1].Login != "acme/*" || accs[2].Login != "acme/api" {
		t.Fatalf("accounts = %+v", accs)
	}

	if out, _, err = shim(nil, "auth", "token", "--hostname", "github.com", "--user", "acme/*"); err != nil || out != "ghs_tok1_acme_*\n" {
		t.Fatalf("--user acme/*: %q %v", out, err)
	}

	var tokOut bytes.Buffer
	if err := run([]string{"token", "acme/*"}, nil, &tokOut, io.Discard); err != nil || tokOut.String() != "ghs_tok1_acme_*\n" {
		t.Fatalf("gh appauth token acme/*: %q %v", tokOut.String(), err)
	}
}
