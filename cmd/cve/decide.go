package main

import (
	"context"
	"slices"
	"strings"
	"time"
)

const (
	actionUp     = "上げる"
	actionDown   = "下げる"
	actionUpSoon = "急ぎで上げる"
	actionNone   = "版が無い"
)

type result struct {
	dep    dep
	action string
	target string
	other  string   // 選ばなかったほうの候補
	found  []string // 脆弱性の ID と重さ
}

// decide は、いまの版の脆弱性を集め、上げるか下げるかを選ぶ。
func decide(ctx context.Context, src source, d dep, ignored map[string]bool, now time.Time, minAge time.Duration) (result, error) {
	r := result{dep: d, action: actionNone}
	advs, err := src.advisories(ctx, d.ecosystem, d.name)
	if err != nil {
		return r, err
	}
	// 対応しないと決めたものは、変える先を選ぶときも無かったものとする
	advs = slices.DeleteFunc(advs, func(a advisory) bool {
		return a.Withdrawn != "" || slices.ContainsFunc(a.ids(), func(id string) bool { return ignored[id] })
	})
	affects := func(v string) bool {
		return slices.ContainsFunc(advs, func(a advisory) bool { return a.affects(d.ecosystem, d.name, v) })
	}
	if !affects(d.version) {
		return r, nil
	}
	r.found = describe(d, advs)

	versions, err := src.releases(ctx, d.ecosystem, d.name)
	if err != nil {
		return r, err
	}
	versions = slices.DeleteFunc(versions, func(v string) bool {
		_, pre, ok := parseVersion(v)
		return !ok || pre != "" || affects(v)
	})
	slices.SortFunc(versions, compareVersions)

	var up, soon, down string
	for _, v := range versions {
		if compareVersions(v, d.version) <= 0 {
			continue
		}
		t, err := src.published(ctx, d.ecosystem, d.name, v)
		if err != nil {
			return r, err
		}
		if now.Sub(t) >= minAge {
			up = v
			break
		}
		if soon == "" {
			soon = v
		}
	}
	for _, v := range slices.Backward(versions) {
		if compareVersions(v, d.version) < 0 {
			if sameMajor(v, d.version) {
				down = v
			}
			break
		}
	}
	label := func(action, v string) string {
		if v == "" {
			return ""
		}
		return action + " " + v
	}
	switch {
	case up != "":
		r.action, r.target, r.other = actionUp, up, label(actionDown, down)
	case down != "":
		r.action, r.target, r.other = actionDown, down, label(actionUpSoon, soon)
	case soon != "":
		r.action, r.target = actionUpSoon, soon
	}
	return r, nil
}

// describe は、いまの版に当たる脆弱性を「CVE-…（HIGH）」の形で返す。同じものの別名（GO-・GHSA-）は 1 つにまとめる。
func describe(d dep, advs []advisory) []string {
	severity := map[string]string{}
	for _, a := range advs {
		if !a.affects(d.ecosystem, d.name, d.version) {
			continue
		}
		id := a.name()
		if severity[id] == "" {
			severity[id] = strings.ToUpper(a.DatabaseSpecific.Severity)
		}
	}
	var out []string
	for id, s := range severity {
		if s != "" {
			id += "（" + s + "）"
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
