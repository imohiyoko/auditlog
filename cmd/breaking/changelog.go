package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
)

const heading = "### 壊れる変更"

// entry は「### 壊れる変更」の下の 1 行と、それが入っている版（「## 」の見出し）。
type entry struct{ version, text string }

// readChangelog は、変更の記録から壊れる変更の行だけを読む。ファイルが無ければ空。
func readChangelog(name string) ([]entry, error) {
	b, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseChangelog(string(b)), nil
}

func parseChangelog(s string) []entry {
	var out []entry
	version, in := "", false
	for line := range strings.Lines(s) {
		line = strings.TrimRight(line, " \r\n")
		switch {
		case strings.HasPrefix(line, "## "):
			version, in = strings.TrimSpace(line[3:]), false
		case strings.HasPrefix(line, "### "):
			in = line == heading
		case in && strings.HasPrefix(line, "- "):
			out = append(out, entry{version, line})
		}
	}
	return out
}

// added は after で増えた行。版を出すときの「未公開」から版の見出しへの移動は、増えたことにしない。
func added(before, after []entry) []string {
	var out []string
	for _, e := range after {
		if !slices.ContainsFunc(before, func(b entry) bool { return b.text == e.text }) {
			out = append(out, e.text)
		}
	}
	return out
}

var versionHeading = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)`)

// checkVersions は、壊れる変更の入った版の番号の上げ方を確かめる。v0 では 2 つ目、v1 からは 1 つ目の数を上げる。
func checkVersions(entries []entry) error {
	for _, e := range entries {
		m := versionHeading.FindStringSubmatch(e.version)
		if m == nil {
			continue
		}
		if m[3] != "0" || m[1] != "0" && m[2] != "0" {
			return fmt.Errorf("%s に壊れる変更が入っている。v0 では 2 つ目の数（v0.2.0）、v1 からは 1 つ目の数（v2.0.0）を上げる", m[0])
		}
	}
	return nil
}
