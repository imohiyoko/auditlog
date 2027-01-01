package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// advisory は OSV の形（https://ossf.github.io/osv-schema/）のうち、使うところだけ。
type advisory struct {
	ID        string
	Aliases   []string
	Withdrawn string
	Affected  []struct {
		Package struct{ Ecosystem, Name string }
		Ranges  []struct {
			Type   string
			Events []event
		}
		Versions []string
	}
	DatabaseSpecific struct{ Severity string } `json:"database_specific"`
}

type event struct {
	Introduced, Fixed string
	LastAffected      string `json:"last_affected"`
}

func (a advisory) ids() []string { return append([]string{a.ID}, a.Aliases...) }

// name は、CVE があれば CVE、無ければ GHSA、それも無ければ元の ID。
func (a advisory) name() string {
	for _, prefix := range []string{"CVE-", "GHSA-"} {
		for _, id := range a.ids() {
			if strings.HasPrefix(id, prefix) {
				return id
			}
		}
	}
	return a.ID
}

func (a advisory) affects(ecosystem, name, version string) bool {
	for _, p := range a.Affected {
		if p.Package.Ecosystem != ecosystem || p.Package.Name != name {
			continue
		}
		if slices.Contains(p.Versions, strings.TrimPrefix(version, "v")) {
			return true
		}
		for _, r := range p.Ranges {
			if r.Type != "GIT" && inRange(r.Events, version) {
				return true
			}
		}
	}
	return false
}

func inRange(events []event, version string) bool {
	at := func(e event) string { return cmp.Or(e.Introduced, e.Fixed, e.LastAffected) }
	events = slices.Clone(events)
	slices.SortStableFunc(events, func(a, b event) int { return compareVersions(at(a), at(b)) })
	in := false
	for _, e := range events {
		c := compareVersions(version, at(e))
		switch {
		case e.Introduced == "0" || e.Introduced != "" && c >= 0:
			in = true
		case e.Fixed != "" && c >= 0, e.LastAffected != "" && c > 0:
			in = false
		}
	}
	return in
}

type online struct {
	client *http.Client
	npm    map[string]npmPackage
}

type npmPackage struct {
	Versions map[string]struct{ Deprecated any }
	Time     map[string]time.Time
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

func (o *online) vulnerable(ctx context.Context, deps []dep) ([]dep, error) {
	var out []dep
	for chunk := range slices.Chunk(deps, 1000) { // OSV の 1 回の上限
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		for _, d := range chunk {
			req.Queries = append(req.Queries, osvQuery{Package: osvPackage{d.ecosystem, d.name}, Version: strings.TrimPrefix(d.version, "v")})
		}
		var resp struct {
			Results []struct {
				Vulns         []struct{ ID string }
				NextPageToken string `json:"next_page_token"`
			}
		}
		if err := o.json(ctx, "POST", "https://api.osv.dev/v1/querybatch", req, &resp); err != nil {
			return nil, err
		}
		if len(resp.Results) != len(chunk) {
			return nil, fmt.Errorf("OSV の答えの数が合わない（%d 件を聞いて %d 件）", len(chunk), len(resp.Results))
		}
		for i, r := range resp.Results {
			if len(r.Vulns) > 0 || r.NextPageToken != "" {
				out = append(out, chunk[i])
			}
		}
	}
	return out, nil
}

func (o *online) advisories(ctx context.Context, ecosystem, name string) ([]advisory, error) {
	var out []advisory
	q := osvQuery{Package: osvPackage{ecosystem, name}}
	for {
		var resp struct {
			Vulns         []advisory
			NextPageToken string `json:"next_page_token"`
		}
		if err := o.json(ctx, "POST", "https://api.osv.dev/v1/query", q, &resp); err != nil {
			return nil, err
		}
		out = append(out, resp.Vulns...)
		if resp.NextPageToken == "" {
			return out, nil
		}
		q.PageToken = resp.NextPageToken
	}
}

func (o *online) releases(ctx context.Context, ecosystem, name string) ([]string, error) {
	if ecosystem == ecoNPM {
		p, err := o.npmPackage(ctx, name)
		if err != nil {
			return nil, err
		}
		var out []string
		for v, m := range p.Versions {
			if m.Deprecated == nil || m.Deprecated == false || m.Deprecated == "" {
				out = append(out, v)
			}
		}
		return out, nil
	}
	b, err := goCommand(ctx, "list", "-mod=readonly", "-m", "-versions", "-json", name) // 撤回された版は出ない
	if err != nil {
		return nil, err
	}
	var m struct{ Versions []string }
	err = json.Unmarshal(b, &m)
	return m.Versions, err
}

func (o *online) published(ctx context.Context, ecosystem, name, version string) (time.Time, error) {
	var t time.Time
	if ecosystem == ecoNPM {
		p, err := o.npmPackage(ctx, name)
		if err != nil {
			return t, err
		}
		t = p.Time[version]
	} else {
		b, err := goCommand(ctx, "list", "-mod=readonly", "-m", "-json", name+"@"+version)
		if err != nil {
			return t, err
		}
		var m struct{ Time time.Time }
		if err := json.Unmarshal(b, &m); err != nil {
			return t, err
		}
		t = m.Time
	}
	if t.IsZero() {
		return t, fmt.Errorf("%s の公開の時刻が分からない", version)
	}
	return t, nil
}

func (o *online) npmPackage(ctx context.Context, name string) (npmPackage, error) {
	if p, ok := o.npm[name]; ok {
		return p, nil
	}
	var p npmPackage
	if err := o.json(ctx, "GET", "https://registry.npmjs.org/"+url.PathEscape(name), nil, &p); err != nil {
		return p, err
	}
	if o.npm == nil {
		o.npm = map[string]npmPackage{}
	}
	o.npm[name] = p
	return p, nil
}

// json は、混んでいるときと相手の側の失敗だけ、2 回までやり直す。
func (o *online) json(ctx context.Context, method, url string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for try := 0; ; try++ {
		retry, err := o.once(ctx, method, url, body, out)
		if err == nil || !retry || try == 2 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(try+1) * 2 * time.Second):
		}
	}
}

func (o *online) once(ctx context.Context, method, url string, body []byte, out any) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return true, err
	}
	return false, json.Unmarshal(b, out)
}
