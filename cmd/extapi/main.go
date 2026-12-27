// Command extapi は、外部の API を手元の端末やスクリプトから呼ぶ。自社の業務で使う SaaS のためのもので、
// 接続先の定義と認証情報は、利用者のディレクトリーだけに置く（製品のリポジトリやデータベースには入れない）。
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/imohiyoko-go/extapi"
	"github.com/imohiyoko/imohiyoko-go/usage"
)

const help = `usage: extapi [-dir DIR] [-account NAME] <command>

  list                          接続先と、つないであるか
  set <接続先>                  アプリの認証情報か API キーを入れる（標準入力から）
  login <接続先>                ブラウザーで許可して、つなぐ（oauth2 だけ）
  call <接続先> <METHOD> <パス> API を呼び、応答の本文を標準出力に出す。2xx でなければ終了コード 1
       [-d 本文 | -d @ファイル | -d @-] [-type application/json]
  logout [-all] <接続先>        トークンを消す。-all なら認証情報も消す

接続先は DIR/services.json に書く。DIR の既定は EXTAPI_DIR か、利用者の設定のディレクトリーの extapi。
call のパスと本文の {company_id} などは、つないだときに取っておいた項目（list に出る）の値に置き換える。
`

// errStatus は、応答が 2xx でなかったこと。中身はもう出してある。
var errStatus = errors.New("")

type app struct {
	dir, account string
	in           *bufio.Reader
	out, err     io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	if err != nil {
		if err != errStatus {
			fmt.Fprintln(os.Stderr, "extapi:", err)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) error {
	a := app{in: bufio.NewReader(in), out: out, err: errOut}
	fs := flag.NewFlagSet("extapi", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, help) }
	fs.StringVar(&a.dir, "dir", os.Getenv("EXTAPI_DIR"), "")
	fs.StringVar(&a.account, "account", "default", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if a.dir == "" {
		d, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		a.dir = filepath.Join(d, "extapi")
	}
	args = fs.Args()
	if len(args) == 0 {
		fs.Usage()
		return errors.New("a command is required")
	}
	switch args[0] {
	case "list":
		return a.list(ctx)
	case "set":
		return a.set(ctx, args[1:])
	case "login":
		return a.login(ctx, args[1:])
	case "call":
		return a.call(ctx, args[1:])
	case "logout":
		return a.logout(ctx, args[1:])
	}
	fs.Usage()
	return fmt.Errorf("unknown command %q", args[0])
}

func (a app) services() (map[string]extapi.Service, error) {
	f, err := os.Open(filepath.Join(a.dir, "services.json"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return extapi.ParseServices(f)
}

func (a app) client(s extapi.Service) (*extapi.Client, error) {
	key, err := usage.LoadOrCreateKey(filepath.Join(a.dir, "key"))
	if err != nil {
		return nil, err
	}
	return extapi.New(extapi.Config{Service: s, Account: a.account, Key: key, Store: extapi.DirStore{Dir: filepath.Join(a.dir, "credentials")}})
}

// open は、名前で選んだ接続先と、その Client を返す。
func (a app) open(args []string) (extapi.Service, *extapi.Client, error) {
	if len(args) != 1 {
		return extapi.Service{}, nil, errors.New("one service name is required")
	}
	all, err := a.services()
	if err != nil {
		return extapi.Service{}, nil, err
	}
	s, ok := all[args[0]]
	if !ok {
		return s, nil, fmt.Errorf("%s is not in services.json", args[0])
	}
	c, err := a.client(s)
	return s, c, err
}

func (a app) list(ctx context.Context) error {
	all, err := a.services()
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		c, err := a.client(all[name])
		if err != nil {
			return err
		}
		v, err := c.Info(ctx)
		if err != nil {
			return err
		}
		state := "認証情報なし"
		if v.Connected {
			state = "接続済み"
		} else if v.HasApp {
			state = "未接続（login が要る）"
		}
		fmt.Fprintf(a.out, "%s\t%s\t%s", name, all[name].BaseURL, state)
		for _, k := range slices.Sorted(maps.Keys(v.Fields)) {
			fmt.Fprintf(a.out, "\t%s=%s", k, v.Fields[k])
		}
		fmt.Fprintln(a.out)
	}
	return nil
}

func (a app) set(ctx context.Context, args []string) error {
	s, c, err := a.open(args)
	if err != nil {
		return err
	}
	var v extapi.App
	if s.Auth.Type == extapi.AuthKey {
		v.Key, err = a.ask(ctx, "API キー", true)
	} else if v.ClientID, err = a.ask(ctx, "Client ID", false); err == nil {
		v.ClientSecret, err = a.ask(ctx, "Client Secret", true)
	}
	if err != nil {
		return err
	}
	if err := c.SetApp(ctx, v); err != nil {
		return err
	}
	fmt.Fprintln(a.err, "保存しました。")
	return nil
}

// ask は1行を読む。hidden なら、端末に入力を映さない（stty の無い環境では映る）。
func (a app) ask(ctx context.Context, label string, hidden bool) (string, error) {
	fmt.Fprint(a.err, label+": ")
	if hidden {
		if stty("-echo") {
			defer func() { stty("echo"); fmt.Fprintln(a.err) }()
		}
	}
	type result struct {
		line string
		err  error
	}
	got := make(chan result, 1)
	go func() { line, err := a.in.ReadString('\n'); got <- result{strings.TrimSpace(line), err} }()
	select {
	case v := <-got:
		if v.line != "" && errors.Is(v.err, io.EOF) {
			v.err = nil
		}
		return v.line, v.err
	case <-ctx.Done(): // Ctrl-C でも、映さない設定を戻してから終わる
		return "", ctx.Err()
	}
}

func stty(arg string) bool {
	if st, err := os.Stdin.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	c := exec.Command("stty", arg)
	c.Stdin = os.Stdin
	return c.Run() == nil
}

const loginTimeout = 10 * time.Minute

func (a app) login(ctx context.Context, args []string) error {
	s, c, err := a.open(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	l, err := c.Begin(ctx)
	if errors.Is(err, extapi.ErrNotConnected) {
		return fmt.Errorf("先に extapi set %s で認証情報を入れてください", s.Name)
	}
	if err != nil {
		return err
	}
	u, err := url.Parse(s.Auth.RedirectURL)
	if err != nil {
		return err
	}
	state, code := l.State, ""
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		state, code, err = a.receive(ctx, u, l)
	} else { // 画面にコードを出す相手（urn:ietf:wg:oauth:2.0:oob など）
		fmt.Fprintf(a.err, "次の URL をブラウザーで開いて許可し、出たコードを貼り付けてください。\n%s\n", l.URL)
		code, err = a.ask(ctx, "コード", false)
	}
	if err != nil {
		return err
	}
	if err := c.Finish(ctx, l, state, code); err != nil {
		return err
	}
	fmt.Fprintln(a.err, "つなぎました。")
	return nil
}

// receive は、許可の後にブラウザーが戻ってくるのを手元で待つ。
func (a app) receive(ctx context.Context, u *url.URL, l extapi.Login) (state, code string, err error) {
	port := u.Port()
	if port == "" {
		port = "80"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return "", "", err
	}
	got := make(chan url.Values, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// state の合わない要求（ほかのページからのいたずらなど）では、待つのをやめない
		if r.Method != http.MethodGet || r.URL.Path != max(u.Path, "/") || q.Get("state") != l.State {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "受け取りました。この画面を閉じて、端末に戻ってください。")
		select {
		case got <- q:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second) // 返事を送り終えてから閉じる
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	fmt.Fprintf(a.err, "次の URL をブラウザーで開いて許可してください。\n%s\n", l.URL)
	select {
	case q := <-got:
		if e := q.Get("error"); e != "" {
			return "", "", fmt.Errorf("許可されませんでした: %q %q", e, q.Get("error_description"))
		}
		return q.Get("state"), q.Get("code"), nil
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

func (a app) call(ctx context.Context, args []string) error {
	if len(args) < 3 {
		return errors.New("usage: extapi call <接続先> <METHOD> <パス> [-d 本文]")
	}
	fs := flag.NewFlagSet("call", flag.ContinueOnError)
	fs.SetOutput(a.err)
	data := fs.String("d", "", "本文。@ファイル か @-（標準入力）も使える")
	typ := fs.String("type", "application/json", "本文の Content-Type")
	if err := fs.Parse(args[3:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	s, c, err := a.open(args[:1])
	if err != nil {
		return err
	}
	body := []byte(*data)
	if name, ok := strings.CutPrefix(*data, "@"); ok {
		if name == "-" {
			body, err = io.ReadAll(a.in)
		} else {
			body, err = os.ReadFile(name)
		}
		if err != nil {
			return err
		}
	}
	info, err := c.Info(ctx)
	if err != nil {
		return err
	}
	path := args[2]
	for k, v := range info.Fields {
		path = strings.ReplaceAll(path, "{"+k+"}", url.QueryEscape(v))
		quoted, _ := json.Marshal(v)
		body = bytes.ReplaceAll(body, []byte("{"+k+"}"), quoted[1:len(quoted)-1])
	}
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := c.NewRequest(ctx, strings.ToUpper(args[1]), path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if r != nil {
		req.Header.Set("Content-Type", *typ)
	}
	resp, err := c.Do(req)
	switch {
	case errors.Is(err, extapi.ErrReconnect):
		return fmt.Errorf("接続が切れています。extapi login %s でつなぎ直してください (%w)", s.Name, err)
	case errors.Is(err, extapi.ErrNotConnected):
		return fmt.Errorf("まだつないでいません。extapi set %[1]s、oauth2 なら続けて extapi login %[1]s を行ってください", s.Name)
	case err != nil:
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(a.out, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		fmt.Fprintln(a.err, resp.Status)
		return errStatus
	}
	return nil
}

func (a app) logout(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	fs.SetOutput(a.err)
	all := fs.Bool("all", false, "認証情報も消す")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, c, err := a.open(fs.Args())
	if err != nil {
		return err
	}
	if *all {
		err = c.Forget(ctx)
	} else {
		err = c.Disconnect(ctx)
	}
	if err == nil {
		fmt.Fprintln(a.err, "消しました。相手の側の許可は残るので、要らなければ相手の画面でも外してください。")
	}
	return err
}
