// breaking は、公開した約束（Go の公開 API と OpenAPI）を壊す変更を見つける CI 用のコマンド（VERSIONING.md）。
//
//	go run github.com/imohiyoko/imohiyoko-go/cmd/breaking@latest -go ./... -openapi 'api/*.json'
//
// 今の作業ツリーを -base のコミットと比べる。壊れる変更があるのに、CHANGELOG.md の「### 壊れる変更」に
// 新しい行が無ければ失敗する。行があれば、わざと壊したものとして通す。
//
// 比べるのは golang.org/x/exp/cmd/apidiff と github.com/oasdiff/oasdiff。どちらもその場で go install するので、
// このモジュールの依存は増えない。
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	apidiff = "golang.org/x/exp/cmd/apidiff@v0.0.0-20261221221335-b60be12c2001"
	oasdiff = "github.com/oasdiff/oasdiff@v1.46.0"
)

// severity は、oasdiff の既定のうち VERSIONING.md の決まりと違うもの。応答の項目を消すことは壊れる変更、
// 応答の項目を足すことと、応答の形を閉じなくすることは足すだけの変更とする。
const severity = `response-optional-property-removed err
response-optional-property-added info
response-required-property-added info
response-body-additional-properties-widened info
response-property-additional-properties-widened info
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "breaking:", err)
		}
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) (err error) {
	fl := flag.NewFlagSet("breaking", flag.ContinueOnError)
	base := fl.String("base", "HEAD^", "比べる元のコミット。CI では PR をマージしたコミットの 1 つ目の親（マージ先）")
	goPkgs := fl.String("go", "", "Go の公開 API を比べるパッケージ（カンマ区切り。例：./...）。internal と main は除く")
	specs := fl.String("openapi", "", "比べる OpenAPI のファイル（カンマ区切り。* も使える）")
	changelog := fl.String("changelog", "CHANGELOG.md", "変更の記録")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *goPkgs == "" && *specs == "" {
		return errors.New("-go か -openapi が要る")
	}

	tmp, err := os.MkdirTemp("", "breaking-")
	if err != nil {
		return err
	}
	old := filepath.Join(tmp, "base")
	if _, err := command("", "git", "worktree", "add", "--detach", "--force", old, *base); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("%s を取り出せない（CI では checkout の fetch-depth: 2 が要る）: %w", *base, err)
	}
	defer func() {
		_, werr := command("", "git", "worktree", "remove", "--force", old)
		err = errors.Join(err, werr, os.RemoveAll(tmp))
	}()

	var breaks []string
	if *specs != "" {
		found, err := diffOpenAPI(tmp, old, strings.Split(*specs, ","))
		if err != nil {
			return err
		}
		breaks = append(breaks, found...)
	}
	if *goPkgs != "" {
		found, err := diffGo(tmp, old, strings.Split(*goPkgs, ","))
		if err != nil {
			return err
		}
		breaks = append(breaks, found...)
	}

	before, err := readChangelog(filepath.Join(old, *changelog))
	if err != nil {
		return err
	}
	after, err := readChangelog(*changelog)
	if err != nil {
		return err
	}
	if err := checkVersions(after); err != nil {
		return err
	}
	if len(breaks) == 0 {
		fmt.Fprintln(out, "壊れる変更はありません")
		return nil
	}
	fmt.Fprintf(out, "壊れる変更が %d 件あります\n\n%s\n\n", len(breaks), strings.Join(breaks, "\n"))
	declared := added(before, after)
	if len(declared) == 0 {
		return fmt.Errorf("壊さない形に直すか、わざと壊すなら %s の「## 未公開」の「%s」に、何が変わり、使う側が何をすればよいかを書いてください", *changelog, heading)
	}
	fmt.Fprintf(out, "%s に書いてあるので通します\n\n%s\n", *changelog, strings.Join(declared, "\n"))
	return nil
}

// diffOpenAPI は、元のコミットにあった OpenAPI のファイルを今のものと比べる。
func diffOpenAPI(tmp, old string, patterns []string) ([]string, error) {
	bin, err := install(tmp, oasdiff)
	if err != nil {
		return nil, err
	}
	levels := filepath.Join(tmp, "severity.txt")
	if err := os.WriteFile(levels, []byte(severity), 0o600); err != nil {
		return nil, err
	}
	var breaks []string
	matched := false
	for _, p := range patterns {
		now, err := filepath.Glob(p)
		if err != nil {
			return nil, err
		}
		matched = matched || len(now) > 0
		files, err := filepath.Glob(filepath.Join(old, p))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			matched = true
			rel, err := filepath.Rel(old, f)
			if err != nil {
				return nil, err
			}
			if _, err := os.Stat(rel); errors.Is(err, fs.ErrNotExist) {
				breaks = append(breaks, rel+": ファイルが無くなった")
				continue
			}
			// --fail-on を付けないので、終了コードは比べられたかどうかだけを表す。
			res, err := command("", bin, "breaking", "--severity-levels", levels, "--format", "singleline", "--color", "never", f, rel)
			if err != nil {
				return nil, err
			}
			for line := range strings.Lines(res) {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "error") || strings.HasPrefix(line, "warning") {
					breaks = append(breaks, rel+": "+strings.ReplaceAll(line, old+string(filepath.Separator), ""))
				}
			}
		}
	}
	if !matched {
		return nil, fmt.Errorf("OpenAPI のファイルが見つからない: %s", strings.Join(patterns, ","))
	}
	return breaks, nil
}

// diffGo は、元のコミットにあったパッケージの公開 API を今のものと比べる。
func diffGo(tmp, old string, patterns []string) ([]string, error) {
	bin, err := install(tmp, apidiff)
	if err != nil {
		return nil, err
	}
	before, err := packages(old, patterns)
	if err != nil {
		return nil, err
	}
	after, err := packages("", patterns)
	if err != nil {
		return nil, err
	}
	var breaks []string
	was, is := filepath.Join(tmp, "old.export"), filepath.Join(tmp, "new.export")
	for _, p := range before {
		if !slices.Contains(after, p) {
			breaks = append(breaks, p+": パッケージが無くなった")
			continue
		}
		if _, err := command(old, bin, "-w", was, p); err != nil {
			return nil, err
		}
		if _, err := command("", bin, "-w", is, p); err != nil {
			return nil, err
		}
		res, err := command("", bin, "-incompatible", was, is)
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(res) {
			if change, ok := strings.CutPrefix(strings.TrimSpace(line), "- "); ok {
				breaks = append(breaks, p+": "+change)
			}
		}
	}
	return breaks, nil
}

// packages は dir の、ほかのモジュールから import できるパッケージ。
func packages(dir string, patterns []string) ([]string, error) {
	out, err := command(dir, "go", append([]string{"list", "-f", `{{if ne .Name "main"}}{{.ImportPath}}{{end}}`}, patterns...)...)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Fields(out), func(p string) bool {
		return slices.Contains(strings.Split(p, "/"), "internal")
	}), nil
}

// install は道具を tmp に入れ、実行ファイルの場所を返す。
func install(tmp, tool string) (string, error) {
	cmd := exec.Command("go", "install", tool)
	cmd.Env = append(os.Environ(), "GOBIN="+tmp, "GOFLAGS=", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go install %s: %w\n%s", tool, err, b)
	}
	path, _, _ := strings.Cut(tool, "@")
	return filepath.Join(tmp, filepath.Base(path)), nil
}

func command(dir, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s%s", filepath.Base(name), strings.Join(args, " "), err, stdout.Bytes(), stderr.Bytes())
	}
	return stdout.String(), nil
}
