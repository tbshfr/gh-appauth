package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type ghClient struct {
	api  string
	http *http.Client
	now  func() time.Time
}

type ghError struct {
	Status  int
	Message string
}

func (e *ghError) Error() string {
	return fmt.Sprintf("GitHub API %d: %s", e.Status, e.Message)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// appJWT signs a GitHub App JWT. iat is backdated 60s to absorb clock skew;
// exp stays under GitHub's 10 minute maximum.
func (g *ghClient) appJWT(app *appState) (string, error) {
	now := g.now()
	hdr := b64([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]int64{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": app.AppID,
	})
	signing := hdr + "." + b64(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, app.Key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

func (g *ghClient) do(ctx context.Context, method, p, auth string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.api, "/")+p, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "gh-appauth-broker")
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Multi-repo access_tokens responses include full repository objects (up to
	// 500 repos), which easily exceed 1 MiB.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &m)
		if m.Message == "" {
			m.Message = http.StatusText(resp.StatusCode)
		}
		return &ghError{Status: resp.StatusCode, Message: m.Message}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode GitHub response: %w", err)
		}
	}
	return nil
}

// installationID looks up the installation of app that covers owner/name.
// repoFull must already be validated (it is spliced into the path).
func (g *ghClient) installationID(ctx context.Context, app *appState, repoFull string) (int64, error) {
	jwt, err := g.appJWT(app)
	if err != nil {
		return 0, err
	}
	var out struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
		} `json:"account"`
	}
	if err := g.do(ctx, "GET", "/repos/"+repoFull+"/installation", jwt, nil, &out); err != nil {
		return 0, err
	}
	// The ID is cached per owner and used for every repo of that owner, so
	// it must really be that owner's installation.
	if owner, _, _ := strings.Cut(repoFull, "/"); !strings.EqualFold(out.Account.Login, owner) {
		return 0, &ghError{Status: 404, Message: fmt.Sprintf("installation %d belongs to %q, not %q", out.ID, out.Account.Login, owner)}
	}
	return out.ID, nil
}

// ownerInstallationID finds the installation of app on the user or
// organization owner (case-insensitive).
func (g *ghClient) ownerInstallationID(ctx context.Context, app *appState, owner string) (int64, error) {
	jwt, err := g.appJWT(app)
	if err != nil {
		return 0, err
	}
	const perPage = 100
	for page := 1; ; page++ {
		var out []struct {
			ID      int64 `json:"id"`
			Account struct {
				Login string `json:"login"`
			} `json:"account"`
		}
		if err := g.do(ctx, "GET", fmt.Sprintf("/app/installations?per_page=%d&page=%d", perPage, page), jwt, nil, &out); err != nil {
			return 0, err
		}
		for _, in := range out {
			if strings.EqualFold(in.Account.Login, owner) {
				return in.ID, nil
			}
		}
		if len(out) < perPage {
			return 0, &ghError{Status: 404, Message: fmt.Sprintf("app is not installed on %s", owner)}
		}
	}
}

type ghRepo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

// installationRepos lists the repositories token can access.
func (g *ghClient) installationRepos(ctx context.Context, token string) ([]ghRepo, error) {
	// Keep each page modest; every entry is a full repository object of several KB.
	const perPage = 50
	var all []ghRepo
	for page := 1; ; page++ {
		var out struct {
			TotalCount   int      `json:"total_count"`
			Repositories []ghRepo `json:"repositories"`
		}
		if err := g.do(ctx, "GET", fmt.Sprintf("/installation/repositories?per_page=%d&page=%d", perPage, page), token, nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Repositories...)
		if len(out.Repositories) < perPage || len(all) >= out.TotalCount {
			return all, nil
		}
	}
}

type mintResult struct {
	Token       string            `json:"token"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Permissions map[string]string `json:"permissions"`
}

func (g *ghClient) mint(ctx context.Context, app *appState, instID int64, repos []string, perms map[string]string) (*mintResult, error) {
	if len(repos) == 0 {
		return nil, fmt.Errorf("refusing to mint token with no repositories")
	}
	body := map[string]any{"repositories": repos}
	if len(perms) > 0 {
		body["permissions"] = perms
	}
	return g.mintBody(ctx, app, instID, body)
}

// mintListing mints a metadata-only token for every repository of the
// installation. The broker uses it to list them and never hands it out.
func (g *ghClient) mintListing(ctx context.Context, app *appState, instID int64) (*mintResult, error) {
	return g.mintBody(ctx, app, instID, map[string]any{"permissions": map[string]string{"metadata": "read"}})
}

func (g *ghClient) mintBody(ctx context.Context, app *appState, instID int64, body map[string]any) (*mintResult, error) {
	jwt, err := g.appJWT(app)
	if err != nil {
		return nil, err
	}
	var out mintResult
	if err := g.do(ctx, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", instID), jwt, body, &out); err != nil {
		return nil, err
	}
	if out.Token == "" {
		return nil, fmt.Errorf("GitHub returned no token")
	}
	return &out, nil
}

func (g *ghClient) appSlug(ctx context.Context, app *appState) (string, error) {
	jwt, err := g.appJWT(app)
	if err != nil {
		return "", err
	}
	var out struct {
		Slug string `json:"slug"`
	}
	if err := g.do(ctx, "GET", "/app", jwt, nil, &out); err != nil {
		return "", err
	}
	return out.Slug, nil
}

func (g *ghClient) botUserID(ctx context.Context, slug, token string) (int64, error) {
	var out struct {
		ID int64 `json:"id"`
	}
	if err := g.do(ctx, "GET", "/users/"+url.PathEscape(slug+"[bot]"), token, nil, &out); err != nil {
		return 0, err
	}
	return out.ID, nil
}

// revoke invalidates an installation token at GitHub (DELETE /installation/token
// authenticates with the token itself).
func (g *ghClient) revoke(ctx context.Context, token string) error {
	err := g.do(ctx, "DELETE", "/installation/token", token, nil, nil)
	if e, ok := err.(*ghError); ok && e.Status == 401 {
		return nil // already expired or revoked
	}
	return err
}
