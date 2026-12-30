package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tbshfr/gh-appauth/internal/api"
	"github.com/tbshfr/gh-appauth/internal/repo"
)

// Tools like Orca and T3 Code run `gh auth status` to find out whether gh
// works, and `gh auth token` to get a token for their own API calls. gh only
// knows stored logins there, so the shim answers both for the broker's client.
//
// A token normally covers one repo and `gh auth token` has no argument for
// one, but it does have --user. So every repo is also an account named
// OWNER/REPO, and grants with owner tokens enabled expose OWNER/*.

// T3 Code (0.1.17) reads at most 8000 bytes of `gh auth status --json hosts`.
const maxAuthStatusJSON = 7500

// Each owner's listing counts toward the broker's limit on token requests.
const maxAuthListOwners = 10

// GitHub caps explicit repository lists on installation tokens at 500.
const maxOwnerTokenRepos = 500

// T3 Code gives `gh auth status` 5 seconds. A variable so tests can shorten it.
var authStatusTimeout = 4 * time.Second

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
func shimAuth(args []string, stdout, stderr io.Writer) (handled bool, err error) {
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
	if host := cmp.Or(o.host, os.Getenv("GH_HOST")); host != "" && !strings.EqualFold(host, cfg.GitHubHost()) {
		return false, nil
	}
	if strings.Contains(o.user, "/") {
		return true, authToken(cfg, o.user, stdout)
	}
	if hasLogin(o.host) {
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
			if cmd == "status" && len(a) > 2 && strings.HasPrefix(a, "-a") && a[2] != '=' {
				o.active = true
				a = "-" + a[2:]
			}
			if len(a) < 2 || a[0] != '-' {
				return o, false
			}
			name = names[a[1:2]]
			value, hasValue = strings.TrimPrefix(a[2:], "="), len(a) > 2
		}
		if name == "active" && cmd == "status" {
			if !hasValue {
				value = "true"
			}
			var err error
			if o.active, err = strconv.ParseBool(value); err != nil {
				return o, false
			}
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

// hasLogin reports whether gh has a stored login for host, or for any host if
// host is empty. It reads gh's hosts.yml, which names every login even when the
// token is in the keyring: `gh auth status` would check each one online.
func hasLogin(host string) bool {
	dir := os.Getenv("GH_CONFIG_DIR")
	if dir == "" {
		if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
			dir = filepath.Join(x, "gh")
		} else if h, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(h, ".config", "gh")
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "hosts.yml"))
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	current := ""
	for line := range strings.Lines(string(b)) {
		key := strings.Trim(strings.TrimSuffix(strings.TrimSpace(line), ":"), `"'`)
		if line[0] != ' ' && line[0] != '\t' {
			current = key
			continue
		}
		// `gh config set --host` also adds a host, without any of these.
		key, _, _ = strings.Cut(key, ":")
		if (key == "user" || key == "users" || key == "oauth_token") && (host == "" || strings.EqualFold(current, host)) {
			return true
		}
	}
	return false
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
		return fmt.Errorf("no account %s on %s; use %s, OWNER/REPO or OWNER/*", user, cfg.GitHubHost(), who.Client)
	}
	return nil
}

func authToken(cfg *Config, account string, stdout io.Writer) error {
	var r string
	var err error
	if account != "" {
		r, err = parseTokenTarget(account, cfg.GitHubHost())
	} else if r, err = shimRepo(cfg, nil); err == nil && r == "" {
		err = errors.New("a token covers one repo and there is none here; use: gh auth token --user OWNER/REPO (or OWNER/*)")
	}
	if err != nil {
		return err
	}
	// The caller uses the token itself, so the shim won't see GitHub reject it.
	rejected := ""
	for range 2 {
		t, _, err := getToken(cfg, r, nil)
		if err != nil {
			return err
		}
		if t.Token != rejected && !githubRejects(cfg, t.Token) {
			fmt.Fprintln(stdout, t.Token)
			return nil
		}
		rejected = t.Token
		dropTokens(cfg, rejected)
	}
	return fmt.Errorf("GitHub rejects the broker's token for %s; try again later", r)
}

func authStatus(cfg *Config, asJSON, activeOnly bool, stdout, stderr io.Writer) error {
	host := cfg.GitHubHost()
	bc, err := newBrokerClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), authStatusTimeout)
	defer cancel()
	bc.ctx = ctx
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
		size := 200
		add := func(login string) bool {
			a := authAccount{State: "success", Host: host, Login: login}
			b, _ := json.Marshal(a)
			if size += len(b) + 1; size > maxAuthStatusJSON {
				fmt.Fprintf(stderr, "gh-appauth: more repos than fit; `gh auth token --user OWNER/REPO` works for all of them\n")
				return false
			}
			accounts = append(accounts, a)
			return true
		}
		var ownerScopes []string
		for _, g := range who.Grants {
			if !g.OwnerTokens {
				continue
			}
			for _, p := range g.Repos {
				o, _, _ := strings.Cut(strings.ToLower(p), "/")
				if repo.ValidOwner(o) && !slices.Contains(ownerScopes, o) {
					ownerScopes = append(ownerScopes, o)
				}
			}
		}
		listed, repoNames := grantedRepos(bc, who.Grants)
		fit := true
		for _, o := range ownerScopes {
			if repos, ok := listed[o]; ok && !ownerGrantHasRepos(who.Grants, o, repos) {
				continue
			}
			if !add(o + "/*") {
				fit = false
				break
			}
		}
		if fit {
			for _, r := range repoNames {
				if !add(r) {
					break
				}
			}
		}
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"hosts": map[string]any{host: accounts}})
}

// grantedRepos lists the repos matching the grant patterns, returning both the
// raw broker listing per owner (so owner scopes can drop known-empty ones) and
// the non-archived repo names.
func grantedRepos(bc *brokerClient, grants []api.Grant) (map[string][]api.Repo, []string) {
	var owners []string
	for _, g := range grants {
		for _, p := range g.Repos {
			o, _, _ := strings.Cut(strings.ToLower(p), "/")
			if repo.ValidOwner(o) && !slices.Contains(owners, o) && len(owners) < maxAuthListOwners {
				owners = append(owners, o)
			}
		}
	}
	raw := make([][]api.Repo, len(owners))
	ok := make([]bool, len(owners))
	lists := make([][]string, len(owners))
	var wg sync.WaitGroup
	for i, o := range owners {
		wg.Go(func() {
			l, err := bc.repos(o)
			if err != nil {
				return
			}
			raw[i], ok[i] = l.Repos, true
			for _, r := range l.Repos {
				if !r.Archived {
					lists[i] = append(lists[i], r.FullName)
				}
			}
		})
	}
	wg.Wait()
	byOwner := make(map[string][]api.Repo, len(owners))
	for i, o := range owners {
		if ok[i] {
			byOwner[o] = raw[i]
		}
	}
	return byOwner, slices.Concat(lists...)
}

// ownerGrantHasRepos mirrors the broker's first-grant rule and 500-repo cap so
// status does not advertise OWNER/* when minting is known to fail.
func ownerGrantHasRepos(grants []api.Grant, owner string, repos []api.Repo) bool {
	targetIdx := -1
	for i, g := range grants {
		if !g.OwnerTokens {
			continue
		}
		for _, p := range g.Repos {
			ownerPat, _, _ := strings.Cut(strings.ToLower(p), "/")
			if ok, _ := path.Match(ownerPat, owner); ok {
				targetIdx = i
				break
			}
		}
		if targetIdx >= 0 {
			break
		}
	}
	if targetIdx < 0 {
		return false
	}
	matched := 0
	for _, r := range repos {
		if r.App != grants[targetIdx].App {
			continue
		}
		rf := strings.ToLower(r.FullName)
		for i, g := range grants {
			hit := false
			for _, p := range g.Repos {
				if ok, _ := path.Match(strings.ToLower(p), rf); ok {
					hit = true
					break
				}
			}
			if hit {
				if i == targetIdx {
					matched++
				}
				break
			}
		}
	}
	return matched > 0 && matched <= maxOwnerTokenRepos
}
