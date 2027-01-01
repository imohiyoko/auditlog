// cve は、依存に見つかった脆弱性（CVE・GHSA など）を取り寄せ、版を上げるか下げるかを選ぶ CI 用のコマンド。
//
//	go run github.com/imohiyoko/imohiyoko-go/cmd/cve@latest -min-age 7
//
// 下のディレクトリーの go.mod と package-lock.json を読み、OSV（https://osv.dev）に問い合わせる。
// 脆弱性のある依存ごとに、次の順で 1 つを選んで表に出す。対応の要るものがあれば失敗する。
//
//  1. 上げる：どの脆弱性にも当たらず、公開から -min-age 日たった新しい版のうち、いちばん近いもの
//  2. 下げる：1 が無いとき、同じメジャー版の中で、どの脆弱性にも当たらない古い版のうち、いちばん近いもの
//  3. 急ぎで上げる：直した版はあるが、公開から -min-age 日たっていない。中身を読んでから上げる
//  4. 版が無い：使うのをやめるか、当たらないことを確かめて -ignore のファイルに書く
//
// 版は変えない。GitHub Actions と Go の標準ライブラリは見ない。呼んでいる関数までは見ないので、Go では govulncheck と合わせて使う。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	src := &online{client: &http.Client{Timeout: 30 * time.Second}}
	if err := run(ctx, os.Args[1:], os.Stdout, src, time.Now()); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "cve:", err)
		}
		os.Exit(1)
	}
}

// source は外から取るもの。
type source interface {
	// vulnerable は、脆弱性が 1 つでもある依存だけを返す。
	vulnerable(context.Context, []dep) ([]dep, error)
	// advisories は、その名前のパッケージの、すべての版の脆弱性。
	advisories(ctx context.Context, ecosystem, name string) ([]advisory, error)
	// releases は、選んでよい版（撤回・非推奨を除く）。
	releases(ctx context.Context, ecosystem, name string) ([]string, error)
	// published は、その版が公開された時刻。
	published(ctx context.Context, ecosystem, name, version string) (time.Time, error)
}

func run(ctx context.Context, args []string, out io.Writer, src source, now time.Time) error {
	fl := flag.NewFlagSet("cve", flag.ContinueOnError)
	dir := fl.String("dir", ".", "依存を探すディレクトリー")
	minAge := fl.Int("min-age", 7, "公開からこの日数がたつまで、新しい版を選ばない")
	ignoreFile := fl.String("ignore", ".cve-ignore", "対応しないと決めたもの。1 行に「ID 期限（2027-03-31） 理由」")
	annotate := fl.Bool("annotate", os.Getenv("GITHUB_ACTIONS") == "true", "GitHub Actions の注釈（::error::）も出す")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *minAge < 0 {
		return errors.New("-min-age は 0 以上")
	}
	ignored, err := readIgnore(*ignoreFile, now)
	if err != nil {
		return err
	}
	deps, err := findDeps(ctx, *dir)
	if err != nil {
		return err
	}
	hit, err := src.vulnerable(ctx, deps)
	if err != nil {
		return err
	}
	var results []result
	for _, d := range hit {
		r, err := decide(ctx, src, d, ignored, now, time.Duration(*minAge)*24*time.Hour)
		if err != nil {
			return fmt.Errorf("%s: %w", d.name, err)
		}
		if len(r.found) > 0 {
			results = append(results, r)
		}
	}
	fmt.Fprintf(out, "依存 %d 件のうち、対応の要るもの %d 件\n", len(deps), len(results))
	if len(results) == 0 {
		return nil
	}
	fmt.Fprint(out, "\n| 選んだもの | 依存 | いま | 変える先 | ほかの候補 | 脆弱性 | 場所 |\n|---|---|---|---|---|---|---|\n")
	for _, r := range results {
		fmt.Fprintf(out, "| %s | %s | %s | %s | %s | %s | %s |\n", r.action, r.dep.name, r.dep.version,
			dash(r.target), dash(r.other), strings.Join(r.found, "<br>"), strings.Join(r.dep.files, "<br>"))
	}
	if *annotate {
		fmt.Fprintln(out)
		for _, r := range results {
			to := ""
			if r.target != "" {
				to = " -> " + r.target
			}
			fmt.Fprintf(out, "::error::%s: %s %s%s（%s）%s\n", r.action, r.dep.name, r.dep.version, to,
				strings.Join(r.found, ", "), strings.Join(r.dep.files, ", "))
		}
	}
	return fmt.Errorf("脆弱性のある依存が %d 件ある", len(results))
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// readIgnore は、期限の切れていない ID を返す。期限の無い行は、忘れられて残るので受け付けない。
func readIgnore(name string, now time.Time) (map[string]bool, error) {
	b, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	n := 0
	for line := range strings.Lines(string(b)) {
		n++
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 3 {
			return nil, fmt.Errorf("%s:%d: 「ID 期限 理由」の 3 つが要る", name, n)
		}
		until, err := time.Parse(time.DateOnly, f[1])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: 期限は 2027-03-31 の形で書く", name, n)
		}
		if now.Before(until.AddDate(0, 0, 1)) {
			out[f[0]] = true
		}
	}
	return out, nil
}
