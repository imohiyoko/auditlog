package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChangelog(t *testing.T) {
	const before = "# 変更の記録\n\n## 未公開\n\n### 壊れる変更\n\n- A を消した\n\n### 足したもの\n\n- B\n"
	released := strings.Replace(before, "## 未公開", "## 未公開\n\n## v0.2.0（2027-01-05）", 1)
	if got := added(parseChangelog(before), parseChangelog(released)); len(got) != 0 {
		t.Errorf("版の見出しに移しただけで増えた: %q", got)
	}
	more := strings.Replace(before, "- A を消した", "- A を消した\n- C を消した", 1)
	if got := added(parseChangelog(before), parseChangelog(more)); len(got) != 1 || got[0] != "- C を消した" {
		t.Errorf("added = %q", got)
	}
	if got := added(parseChangelog(before), parseChangelog(strings.Replace(before, "- B", "- B\n- C", 1))); len(got) != 0 {
		t.Errorf("ほかの見出しの行を数えた: %q", got)
	}
}

func TestVersions(t *testing.T) {
	for v, ok := range map[string]bool{
		"未公開": true, "v0.2.0（2027-01-05）": true, "v0.2.1": false, "v2.0.0": true, "v1.3.0": false, "v1.0.1": false,
	} {
		if err := checkVersions([]entry{{v, "- A"}}); (err == nil) != ok {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// 本物の apidiff と oasdiff を入れて動かす。ネットワークが要るので、CI でだけ動かす。
func TestRun(t *testing.T) {
	if os.Getenv("BREAKING_E2E") == "" {
		t.Skip("BREAKING_E2E が無い")
	}
	const (
		closed   = `"get":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"x":{"type":"string"}}}}}}}}`
		withProp = `"get":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"x":{"type":"string"},"y":{"type":"string"}}}}}}}}`
	)
	const spec = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{` + closed + `},"/b":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	base := map[string]string{
		"go.mod":        "module example.com/m\n\ngo 1.26\n",
		"a/a.go":        "package a\n\nfunc A() {}\n",
		"internal/i.go": "package internal\n\nfunc I() {}\n",
		"cmd/m/main.go": "package main\n\nfunc main() {}\n",
		"api/a.json":    spec,
		"CHANGELOG.md":  "## 未公開\n",
	}
	const declared = "## 未公開\n\n### 壊れる変更\n\n- 消した\n"
	for name, c := range map[string]struct {
		change map[string]string // 空の文字列なら消す
		found  []string
		ok     bool
	}{
		"足すだけ": {map[string]string{
			"a/a.go":     "package a\n\nfunc A() {}\n\nfunc B() {}\n",
			"b/b.go":     "package b\n",
			"api/a.json": strings.Replace(spec, `"/b"`, `"/c":{"get":{"responses":{"200":{"description":"ok"}}}},"/b"`, 1),
		}, nil, true},
		"閉じた応答に項目を足す":   {map[string]string{"api/a.json": strings.Replace(spec, closed, withProp, 1)}, nil, true},
		"応答の項目を消す":      {map[string]string{"api/a.json": strings.Replace(spec, `"properties":{"x":{"type":"string"}}`, `"properties":{}`, 1)}, []string{"/a"}, false},
		"internal を変える": {map[string]string{"internal/i.go": "package internal\n"}, nil, true},
		"Go の関数を消す":     {map[string]string{"a/a.go": "package a\n"}, []string{"example.com/m/a: A: removed"}, false},
		"Go のパッケージを消す":  {map[string]string{"a/a.go": ""}, []string{"example.com/m/a: "}, false},
		"口を消す":          {map[string]string{"api/a.json": strings.Replace(spec, `"/b"`, `"/c"`, 1)}, []string{"/b"}, false},
		"定義を消す":         {map[string]string{"api/a.json": ""}, []string{"api/a.json: "}, false},
		"書いてから消す":       {map[string]string{"a/a.go": "package a\n", "CHANGELOG.md": declared}, []string{"A: removed"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			write := func(files map[string]string) {
				for f, s := range files {
					if s == "" {
						if err := os.Remove(f); err != nil {
							t.Fatal(err)
						}
						continue
					}
					if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			git := func(args ...string) {
				if _, err := command("", "git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...); err != nil {
					t.Fatal(err)
				}
			}
			git("init", "-q")
			write(base)
			git("add", ".")
			git("commit", "-qm", "base")
			write(c.change)

			var out strings.Builder
			err := run([]string{"-base", "HEAD", "-go", "./...", "-openapi", "api/*.json"}, &out)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v\n%s", err, out.String())
			}
			if len(c.found) == 0 && !strings.Contains(out.String(), "壊れる変更はありません") {
				t.Errorf("見つけるはずのないもの:\n%s", out.String())
			}
			for _, f := range c.found {
				if !strings.Contains(out.String(), f) {
					t.Errorf("%q が無い:\n%s", f, out.String())
				}
			}
			if left, _ := command("", "git", "worktree", "list"); strings.Count(left, "\n") != 1 {
				t.Errorf("worktree が残っている:\n%s", left)
			}
		})
	}
}
