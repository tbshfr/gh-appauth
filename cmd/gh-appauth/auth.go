package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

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
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var host, user, fields string
	var active bool
	fs.StringVar(&host, "hostname", "", "")
	fs.StringVar(&host, "h", "", "")
	if args[1] == "token" {
		fs.StringVar(&user, "user", "", "")
		fs.StringVar(&user, "u", "", "")
	} else {
		fs.StringVar(&fields, "json", "", "")
		fs.BoolVar(&active, "active", false, "")
		fs.BoolVar(&active, "a", false, "")
	}
	if fs.Parse(args[2:]) != nil || fs.NArg() > 0 || fields != "" && fields != "hosts" {
		return false, nil
	}
	if args[1] == "token" {
		host = cmp.Or(host, os.Getenv("GH_HOST"))
	}
	if host != "" && !strings.EqualFold(host, cfg.GitHubHost()) {
		return false, nil
	}
	if strings.Contains(user, "/") {
		return true, authToken(cfg, user, stdout)
	}
	if hasLogin(real, env, cfg.GitHubHost()) {
		return false, nil
	}
	if args[1] == "token" {
		if user != "" {
			if err := checkClient(cfg, user); err != nil {
				return true, err
			}
		}
		return true, authToken(cfg, "", stdout)
	}
	return true, authStatus(cfg, fields != "", active, stdout, stderr)
}

func hasLogin(real string, env []string, host string) bool {
	c := exec.Command(real, "auth", "token", "--hostname", host)
	c.Env = env
	return c.Run() == nil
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
	t, _, err := getToken(cfg, r, nil)
	if err != nil {
		return err
	}
	// The caller uses the token itself, so the shim won't see GitHub reject it.
	if githubRejects(cfg, t.Token) {
		dropTokens(cfg, t.Token)
		if t, _, err = getToken(cfg, r, nil); err != nil {
			return err
		}
	}
	fmt.Fprintln(stdout, t.Token)
	return nil
}

func authStatus(cfg *Config, asJSON, activeOnly bool, stdout, stderr io.Writer) error {
	host := cfg.GitHubHost()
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
		for _, r := range grantedRepos(bc, patterns) {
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
// ones. An owner that can't be listed is left out: its tokens still work.
func grantedRepos(bc *brokerClient, patterns []string) []string {
	var owners []string
	for _, p := range patterns {
		o, _, _ := strings.Cut(strings.ToLower(p), "/")
		if repo.ValidOwner(o) && !slices.Contains(owners, o) {
			owners = append(owners, o)
		}
	}
	lists := make([][]string, len(owners))
	var wg sync.WaitGroup
	for i, o := range owners {
		wg.Go(func() {
			l, err := bc.repos(o)
			if err != nil {
				return
			}
			for _, r := range l.Repos {
				if !r.Archived {
					lists[i] = append(lists[i], r.FullName)
				}
			}
		})
	}
	wg.Wait()
	return slices.Concat(lists...)
}
