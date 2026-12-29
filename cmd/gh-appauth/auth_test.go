package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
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
	if got := accounts("--active"); len(got) != 1 || got[0].Login != "tester" {
		t.Errorf("--active: %+v", got)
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

// Fake gh prints TOKEN= when it runs.
func TestAuthLeftToGH(t *testing.T) {
	shimEnv(t)
	for _, args := range []string{
		"auth status --hostname ghe.example.com", "auth status --json hosts --jq .hosts", "auth status --help",
		"auth status --json=", "auth status extra", "auth login", "auth setup-git",
	} {
		if out, _, err := shim(nil, strings.Fields(args)...); err != nil || !strings.HasPrefix(out, "TOKEN= ") {
			t.Errorf("%s: %q %v", args, out, err)
		}
	}
	t.Setenv("FAKEGH_LOGIN", "github.com")
	for _, args := range []string{"auth status", "auth token"} {
		if out, _, err := shim(nil, strings.Fields(args)...); err != nil || !strings.HasPrefix(out, "TOKEN= ") {
			t.Errorf("logged in, %s: %q %v", args, out, err)
		}
	}
	if out, _, err := shim(nil, "auth", "token", "--user", "acme/api"); err != nil || !strings.HasPrefix(out, "ghs_") {
		t.Errorf("logged in, repo account: %q %v", out, err)
	}
}

func TestAuthOtherHostLogin(t *testing.T) {
	fb, _ := shimEnv(t)
	t.Setenv("FAKEGH_LOGIN", "ghe.example.com")
	for _, args := range []string{"auth token", "auth status", "auth status --json hosts"} {
		if out, _, err := shim(nil, strings.Fields(args)...); err != nil || !strings.HasPrefix(out, "TOKEN= ") {
			t.Errorf("%s: %q %v", args, out, err)
		}
	}
	if fb.calls() != 0 {
		t.Error("asked for a github.com token for another host")
	}
	if out, _, err := shim(nil, "auth", "token", "--hostname", "github.com"); err != nil || !strings.HasPrefix(out, "ghs_") {
		t.Errorf("--hostname github.com: %q %v", out, err)
	}
	if out, _, err := shim(nil, "auth", "status", "--hostname", "github.com"); err != nil || !strings.Contains(out, "account tester") {
		t.Errorf("status --hostname github.com: %q %v", out, err)
	}
}

func TestAuthTokenStillRejected(t *testing.T) {
	fb, _ := shimEnv(t)
	fb.token = "ghs_dead"
	if out, _, err := shim(nil, "auth", "token"); err == nil || out != "" {
		t.Errorf("printed a rejected token: %q %v", out, err)
	}
}

func TestAuthStatusSlowListing(t *testing.T) {
	fb, _ := shimEnv(t)
	fb.slowRepos = 2 * time.Second
	old := authListTimeout
	authListTimeout = 100 * time.Millisecond
	t.Cleanup(func() { authListTimeout = old })
	start := time.Now()
	out, errOut, err := shim(nil, "auth", "status", "--json", "hosts")
	if err != nil || !strings.Contains(out, `"login":"tester"`) || strings.Contains(out, "acme/api") {
		t.Errorf("%q %q %v", out, errOut, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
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
	got := grantedRepos(bc, patterns, time.After(5*time.Second))
	if !slices.Equal(got, []string{"acme/api"}) {
		t.Errorf("repos: %v", got)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if fb.repoCalls != maxAuthListOwners {
		t.Errorf("%d listings, want %d", fb.repoCalls, maxAuthListOwners)
	}
}
