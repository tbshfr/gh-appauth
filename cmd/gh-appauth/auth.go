package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/tbshfr/gh-appauth/internal/repo"
)

// Tools like Orca and T3 Code run `gh auth status` to find out whether gh
// works, and `gh auth token` to get a token for their own API calls. gh only
// knows stored logins there, so the shim answers both for the broker's client.
//
// A token covers one repo and `gh auth token` has no argument for one, but it
// does have --user. So every repo is also an account named OWNER/REPO.

// T3 Code (0.1.17) reads at most 8000 bytes of `gh auth status --json hosts`.
const maxAuthStatusJSON = 7500

// Each owner's listing counts toward the broker's limit on token requests.
const maxAuthListOwners = 10

// T3 Code gives `gh auth status` 5 seconds. A variable so tests can shorten it.
var authListTimeout = 3 * time.Second

type authAccount struct {
	State       string `json:"state"`
	Error       string `json:"error,omitempty"`
	Active      bool   `json:"active"`
	Host        string `json:"host"`
	Login       string `json:"login"`
	TokenSource string `json:"tokenSource,omitempty"`
	GitProtocol string `json:"gitProtocol,omitempty"`
}

// shimAuth answers `gh auth status` and `gh auth token`. handled is false when
// the real gh should run instead: another auth command or host, flags the shim
// doesn't know, or an existing `gh auth login` session.
func shimAuth(real string, env, args []string, stdout, stderr io.Writer) (handled bool, err error) {
	if len(args) < 2 || args[0] != "auth" || args[1] != "status" && args[1] != "token" {
		return false, nil
	}
	cfg, err := loadConfig()
	if err != nil {
		return false, nil
	}
	o, ok := parseAuthFlags(args[1], args[2:])
	if !ok {
		return false, nil
	}
	host := o.host
	if args[1] == "token" {
		host = cmp.Or(host, os.Getenv("GH_HOST"))
	}
	if host != "" && !strings.EqualFold(host, cfg.GitHubHost()) {
		return false, nil
	}
	if strings.Contains(o.user, "/") {
		return true, authToken(cfg, o.user, stdout)
	}
	if hasLogin(real, env, args[1], o.host) {
		return false, nil
	}
	if args[1] == "status" {
		return true, authStatus(cfg, o.json, o.active, stdout, stderr)
	}
	if o.user != "" {
		if err := checkClient(cfg, o.user); err != nil {
			return true, err
		}
	}
	return true, authToken(cfg, "", stdout)
}

type authFlags struct {
	host, user   string
	json, active bool
}

// parseAuthFlags reads flags in every form gh accepts (-h X, -hX, -h=X, -ah X,
// --hostname X, --hostname=X). ok is false for anything the shim doesn't handle.
func parseAuthFlags(cmd string, args []string) (o authFlags, ok bool) {
	names := map[string]string{"h": "hostname", "u": "user"}
	if cmd == "status" {
		names = map[string]string{"h": "hostname", "a": "active"}
	}
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		var name, value string
		var hasValue bool
		if long, isLong := strings.CutPrefix(a, "--"); isLong {
			name, value, hasValue = strings.Cut(long, "=")
		} else {
			if cmd == "status" && len(a) > 2 && strings.HasPrefix(a, "-a") {
				o.active = true
				a = "-" + a[2:]
			}
			if len(a) < 2 || a[0] != '-' {
				return o, false
			}
			name = names[a[1:2]]
			value, hasValue = strings.TrimPrefix(a[2:], "="), len(a) > 2
		}
		if name == "active" && cmd == "status" && !hasValue {
			o.active = true
			continue
		}
		if !hasValue {
			if len(args) == 0 {
				return o, false
			}
			value, args = args[0], args[1:]
		}
		switch {
		case value == "":
			return o, false
		case name == "hostname":
			o.host = value
		case name == "user" && cmd == "token":
			o.user = value
		case name == "json" && cmd == "status" && value == "hosts":
			o.json = true
		default:
			return o, false
		}
	}
	return o, true
}

// hasLogin reports whether the real gh has a login to answer with. Without a
// host, gh picks its default one for `token` and shows all of them for `status`.
func hasLogin(real string, env []string, cmd, host string) bool {
	args := []string{"auth", "token"}
	if host != "" {
		args = append(args, "--hostname", host)
	} else if cmd == "status" {
		args[1] = "status"
	}
	c := exec.Command(real, args...)
	c.Env = env
	out, err := c.CombinedOutput()
	if args[1] == "status" {
		return !strings.Contains(string(out), "not logged into any GitHub hosts")
	}
	return err == nil
}

// checkClient makes `--user` fail for any name `gh auth status` doesn't show.
func checkClient(cfg *Config, user string) error {
	bc, err := newBrokerClient(cfg)
	if err != nil {
		return err
	}
	who, _, err := bc.whoami()
	if err != nil {
		return err
	}
	if !strings.EqualFold(user, who.Client) {
		return fmt.Errorf("no account %s on %s; use %s or OWNER/REPO", user, cfg.GitHubHost(), who.Client)
	}
	return nil
}

func authToken(cfg *Config, account string, stdout io.Writer) error {
	var r string
	var err error
	if account != "" {
		r, err = repo.ParseHost(account, cfg.GitHubHost())
	} else if r, err = shimRepo(cfg, nil); err == nil && r == "" {
		err = errors.New("a token covers one repo and there is none here; use: gh auth token --user OWNER/REPO")
	}
	if err != nil {
		return err
	}
	// The caller uses the token itself, so the shim won't see GitHub reject it.
	for range 2 {
		t, _, err := getToken(cfg, r, nil)
		if err != nil {
			return err
		}
		if !githubRejects(cfg, t.Token) {
			fmt.Fprintln(stdout, t.Token)
			return nil
		}
		dropTokens(cfg, t.Token)
	}
	return fmt.Errorf("GitHub rejects the broker's token for %s; try again later", r)
}

func authStatus(cfg *Config, asJSON, activeOnly bool, stdout, stderr io.Writer) error {
	host := cfg.GitHubHost()
	deadline := time.After(authListTimeout)
	bc, err := newBrokerClient(cfg)
	if err != nil {
		return err
	}
	who, _, err := bc.whoami()
	if !asJSON {
		if err != nil {
			fmt.Fprintf(stderr, "%s\n  X Failed to log in to %s using gh-appauth\n  - %v\n", host, host, err)
			return exitCode(1)
		}
		fmt.Fprintf(stdout, "%s\n  ✓ Logged in to %s account %s (gh-appauth)\n  - Active account: true\n  - Git operations protocol: https\n  - Tokens are per repository; see: gh appauth status\n", host, host, who.Client)
		return nil
	}

	main := authAccount{State: "success", Active: true, Host: host, Login: who.Client, TokenSource: "gh-appauth", GitProtocol: "https"}
	if err != nil {
		main.State, main.Error, main.Login = "error", err.Error(), "gh-appauth"
	}
	accounts := []authAccount{main}
	if err == nil && !activeOnly {
		var patterns []string
		for _, g := range who.Grants {
			patterns = append(patterns, g.Repos...)
		}
		size := 200
		for _, r := range grantedRepos(bc, patterns, deadline) {
			a := authAccount{State: "success", Host: host, Login: r}
			b, _ := json.Marshal(a)
			if size += len(b) + 1; size > maxAuthStatusJSON {
				fmt.Fprintf(stderr, "gh-appauth: more repos than fit; `gh auth token --user OWNER/REPO` works for all of them\n")
				break
			}
			accounts = append(accounts, a)
		}
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"hosts": map[string]any{host: accounts}})
}

// grantedRepos lists the repos matching the grant patterns, without archived
// ones. Owners that can't be listed by the deadline are left out: their tokens
// still work.
func grantedRepos(bc *brokerClient, patterns []string, deadline <-chan time.Time) []string {
	var owners []string
	for _, p := range patterns {
		o, _, _ := strings.Cut(strings.ToLower(p), "/")
		if repo.ValidOwner(o) && !slices.Contains(owners, o) && len(owners) < maxAuthListOwners {
			owners = append(owners, o)
		}
	}
	lists := make(chan []string, len(owners))
	for _, o := range owners {
		go func() {
			var names []string
			if l, err := bc.repos(o); err == nil {
				for _, r := range l.Repos {
					if !r.Archived {
						names = append(names, r.FullName)
					}
				}
			}
			lists <- names
		}()
	}
	var out []string
wait:
	for range owners {
		select {
		case l := <-lists:
			out = append(out, l...)
		case <-deadline:
			break wait
		}
	}
	slices.Sort(out)
	return out
}
