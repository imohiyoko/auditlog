# imohiyoko-go

サービスで共通に使う機能の Go ライブラリ。依存は標準ライブラリだけ。

```sh
go get github.com/imohiyoko/imohiyoko-go
```

| パッケージ | 中身 |
|---|---|
| [`audit`](audit) | 操作ログの共通の形と出力。認証から操作、ログアウトまでを、SIEM で 1 本にたどれるようにする |
| [`trace`](trace) | 1 つの要求がサービスをまたいでも変わらない ID（W3C Trace Context） |
| [`netguard`](netguard) | 利用者が渡した URL へサーバーからつなぐときに、サーバーの内側へ届かないようにする（SSRF の対策） |
| [`introspect`](introspect) | Bearer で受けたアクセストークンを、認可サーバーに問い合わせて確かめる（RFC 7662） |
| [`webhook`](webhook) | Webhook の署名と確かめ。Standard Webhooks と、今の `t=…,v1=…` の形 |
| [`bff`](bff) | 画面を配る Go のサーバー（BFF）の OpenID Connect のログインとセッション。トークンはブラウザに渡さない |
| [`extapi`](extapi) | 外部の SaaS などの API を呼ぶ口。認証（OAuth 2.0・API キー）、トークンの保存と取り直し、宛先の限定、やり直し。手元から呼ぶコマンドは [`cmd/extapi`](cmd/extapi) |
| [`usage`](usage) | API の呼び出しを「だれが・どの連携先で・どの操作を・どの種類のアプリで・どのネットワークから・何回」と 1 時間ごとにまとめる。振る舞いの変化の検知と SIEM での調べものに使う |
| [`usage/baseline`](usage/baseline) | `usage` のまとめを主体ごとの「いつもの値」（1 人 1 行、約 3 KB）と比べ、使い方の変化を見つける。結果は OCSF と CAEP の risk-level-change で出す |
| [`ssf`](ssf) | OpenID Shared Signals Framework の部品。SET の署名、push での送り（送り直し付き）と受け、CAEP の risk-level-change、IAM のストリームへの対象の追加。`usage/baseline` の変化を IAM に知らせ、本人の答えを検知に戻すのに使う |

- 言語によらない決まりは [`spec`](spec) に、JSON Schema とテスト例で置く。別の言語で作るときは `imohiyoko-<言語名>` とし、同じテスト例を通す
- 版の付け方と、何を壊さないかは [VERSIONING.md](VERSIONING.md)。版ごとの変更は [CHANGELOG.md](CHANGELOG.md)。壊れる変更は CI の [`cmd/breaking`](cmd/breaking) が見つける
- 依存の脆弱性は [`cmd/cve`](cmd/cve) が見つけ、上げるか下げるかを選ぶ
- 新しい機能は、2 つ以上のサービスで同じものが要るときに、パッケージを分けて足す。パッケージどうしの依存は少なく保つ

## audit

項目の名前と意味は [iam](https://github.com/imohiyoko/iam) の監査ログに合わせてある。`sid` で検索すれば、iam のログインとログアウト、各サービスの操作が並ぶ。

```
iam       session.created     sid=ses_A  actor=usr_1  org=org_X
sales     deals.update        sid=ses_A  actor=usr_1  org=org_X  trace=T1
billing   quotes.create       sid=ses_A  actor=usr_1  org=org_X  trace=T1  act=sales
iam       session.ended       sid=ses_A
```

### 使い方

```go
rec, err := audit.New("sales", audit.NewWriter(os.Stdout))

// 要求を認証したところで 1 度だけ
ctx = audit.WithSubject(ctx, audit.Subject{
    Actor: audit.Actor{Type: audit.ActorUser, ID: "usr_…"},
    OrgID: "org_…",
    SID:   "ses_…", // iam のイントロスペクションの sid
})

// 操作のところでは、だれの操作かを書かなくてよい
err = rec.Record(ctx, audit.Event{Type: "deals.update", Result: audit.Success,
    Resource: &audit.Resource{Type: "deal", ID: "dea_…"}})
```

### 項目

| 項目 | 中身 |
|---|---|
| `v`・`id`・`time` | 形の版、イベントの ID、時刻（UTC） |
| `service` | 出したサービス |
| `type`・`result` | 種類（`deals.update` など。サービスの中で重ならない名前）と `success` か `failure` |
| `actor` | 主体の種類と公開 ID |
| `org_id` | どの Org（テナント）の操作か |
| `sid` | ログインの系列の ID。認証からログアウトまで変わらない |
| `act` | 主体の代わりに呼んだサービスか運営者（RFC 8693 の `act`） |
| `impersonation`・`impersonation_request` | 運営者のなりすましと、それを許した依頼 |
| `trace_id` | 1 つの要求がサービスをまたいでも変わらない ID（W3C Trace Context） |
| `resource`・`reasons`・`details` | 対象、失敗の理由のコード、補足 |

### 決めごと

- 個人情報と秘密を入れない。人は公開 ID で書く。`details` の秘密らしい項目（`password`・`token` など）と値（Bearer、JWT、秘密鍵など）は伏せるが、最後の網であって頼らない
- 主体を書いたイベントに、`ctx` の主体を混ぜない。別の人の `sid` や Org が付かないようにするため
- `Record` のエラーは「出ていない」こと。操作を止めるか通すかは、呼び出し側が決める
- 種類・結果・主体の無いイベントは出さずにエラーにする
- 転送・保管・改ざん検知は持たない。標準出力に 1 行ずつの JSON で出し、収集の仕組みに任せる。別の出力先は `Sink` を実装する（JSON にするときは `Marshal` を使う）
- 項目を足すときは `v` を上げない。名前や意味を変えるときに上げる

## usage

API を持つサービスが、呼び出しを 1 時間ごと（`Options.Window`）にまとめて出す。1 回ごとの記録は出さない。

```go
c, err := usage.New("sales", usage.NewOCSFWriter(os.Stdout), usage.Options{
    Networks:  asnTable,  // IP から ASN を引く表（usage.NetworkResolver）。無ければ範囲の HMAC
    PrefixKey: key,       // 範囲の HMAC の鍵。再起動しても同じものを渡す
})
go c.Run(ctx, func(err error) { slog.Warn("usage", "error", err) })

// 認証（audit.WithSubject）の後ろに置く
mux.Handle("/v1/", auth(c.Middleware(api, usage.HTTPOptions{
    ClientID: func(r *http.Request) string { return tokenFrom(r).ClientID },
})))
```

```json
{"v":1,"type":"usage.rollup","service":"sales","start":"2026-12-27T03:00:00Z","end":"2026-12-27T04:00:00Z",
 "actor":{"type":"user","id":"usr_1"},"org_id":"org_X","client_id":"cli_web","operation":"GET /v1/deals/{id}",
 "ua_class":"browser/chrome/windows","network":{"id":"as2516","asn":2516,"org":"KDDI"},"success":182,"failure":3}
```

- IP アドレスは、数える前に ASN（`as2516`）か、IPv4 /24・IPv6 /48 を鍵付きで HMAC にした値（`pfx:…`）に変える。アドレスそのものはどこにも残らない
- User-Agent は、版を含まない種類（`browser/chrome/windows`、`cli/curl`、`lib/go` など）にする。規則は [`spec/usage/ua_class.json`](spec/usage/ua_class.json)
- 操作の名前は既定で `http.ServeMux` の pattern。URL のパスをそのまま使わない（ID が入ると数が際限なく増える）
- 4xx は `failure`、5xx は数えない（サービスの側の失敗で、使う人の振る舞いではない）
- 1 つの枠で数える組み合わせは `MaxKeys`（既定 10 万）、そのうち 1 人の主体の分は `MaxKeysPerActor`（既定 2,000）まで。超えたら主体と Org ごとに `_other` にまとめ（1 人の主体のまとめが上限の 1 割を超えたら Org も `_other` にする）、それも置けなければ数えずに `Dropped` に足す
- `NewOCSFWriter` は OCSF 1.3 の API Activity（class 6003）で出す。回数は `count`、枠は `start_time`・`end_time`
- 数は統計で、監査の記録ではない。プロセスが落ちれば、その枠の分は失う。課金のように正確な数が要るものには使わない

## usage/baseline

`usage` のまとめを受け、主体ごとの「いつもの値」と比べる。過去のログは検索しない。届いたまとめと、その人の 1 行だけを読む。

```go
d, err := baseline.New(store, hashKey, baseline.Config{
    Sensitivity: catalog.Lookup, // API ごとの重要度（各サービスの宣言を集めたもの）
})
c, err := usage.New("sales", usage.Tee(usage.NewOCSFWriter(os.Stdout), baseline.Sink{
    Detector: d,
    OnFinding: func(ctx context.Context, f baseline.Finding) error {
        return push(ctx, baseline.CAEP(f)) // iam へ（SSF の risk-level-change）。SIEM には baseline.OCSF(f)
    },
}), usage.Options{PrefixKey: key})
```

- いつもの値は、組み合わせ（サービス・操作・連携先・UA の種類・ネットワーク）を鍵付きのハッシュで 128 の入れ物に分けて足したもの（Count-Min Sketch と同じ考え方）。半減期 7 日で古い使い方を忘れる。入れ物が重なると見逃しになるが、誤検知は増えない
- 見るもの：いつもは使わないネットワーク・UA の種類・組み合わせ、組み合わせの割合の変化、曜日と時刻ごとの量、失敗の割合、サービスアカウントのブラウザ。重なり方で LOW・MEDIUM・HIGH を決める
- 使い始めの人は、同じグループ（既定は Org・主体の種類・主な連携先。`Config.Group` で監査担当などの役割に分けられる）のいつもの値と比べ、強さを 1 段下げる
- MEDIUM 以上を知らせた枠は、すぐにはいつもの値に入れない（既定 72 時間）。`Confirm` で本人が確かめれば入れ、`Reject` で捨てる。攻撃者の使い方を覚えないため

### API の重要度

各サービスは API の定義と一緒に、操作ごとの重要度を宣言する。重要度は費用の重み（`Config.Weight`）とは別に持つ。

```json
{"GET /v1/deals": "internal", "GET /v1/customers/{id}": "confidential", "GET /v1/export": "restricted", "GET /v1/me": "public"}
```

| 重要度 | 例 |
|---|---|
| `public` | だれに見えても困らない情報、本人だけの情報 |
| `internal` | 組織の中のふつうの情報。宣言の無い操作もこれとして扱う |
| `confidential` | 他人の個人情報、取引の中身など、まとまって見られると困るもの |
| `restricted` | 全件の書き出し、権限や鍵の設定、監査ログなど、1 回でも影響の大きいもの |

- 重要な API の割合がいつもより大幅に高い（`usage.sensitive_shift`）、いつもは触らない重要な API を 1 つの枠でいくつも呼んだ（`usage.sensitive_breadth`）、重要な API での拒否が続いた（`usage.sensitive_probing`）を知らせる。割合と広さが重なるか、ほかの変化と重なれば HIGH
- 監査担当のように、ふだんから重要な API を広く使う人は、その人のいつもの値に入っているので知らせない
- CI では `Tiers.Missing` で、すべての操作に宣言があることを確かめる。動いているときに宣言の無かった操作は `Detector.Undeclared` で分かる

合成データでの測り方は [`usage/baseline/evaluate`](usage/baseline/evaluate)。実際のサービスで測った数ではない。

## netguard

Webhook の送り先や IdP のメタデータなど、利用者が渡した URL へつなぐときに使う。名前を引いたあとの、実際につなぐアドレスで確かめるので、DNS rebinding も防ぐ。転送は追わず、プロキシは使わない。

```go
c := netguard.Client(netguard.Options{})
resp, err := c.Do(req)
if errors.Is(err, netguard.ErrNotPublic) {
    // ループバック・社内のアドレス・クラウドのメタデータなど
}
```

自分で `net.Dialer` を組むときは `Control: netguard.Control` を渡す。公開とみなすアドレスのテスト例は [`spec/netguard/addresses.json`](spec/netguard/addresses.json)。

## introspect

API を持つサービス（リソースサーバー）が、受けたアクセストークンを認可サーバーに問い合わせる。標準の項目だけで確かめるので iam 以外でも使え、iam が足す項目（`org_id`・`sid`・`principal_type`・`act` など）はあれば `Token` に載る。

```go
c := &introspect.Client{
    Endpoint: "https://iam.example.com/oauth2/introspect", // 空なら Issuer のディスカバリーから引く
    Issuer:   "https://iam.example.com",
    ClientID: "…", ClientSecret: "…",                     // このサービスの認証情報（client_secret_basic）
    Audience: "https://api.example.com",                    // このサービスのリソースの URI
}
tok, err := c.Check(ctx, bearer, introspect.Proof{})
switch {
case errors.Is(err, introspect.ErrInactive): // 401
case err != nil:                              // 503（認可サーバーにつながらない・設定の誤り）
}
// スコープや Org での判定は呼び出し側で：tok.HasScope("deals:write")、tok.OrgID
```

- 確かめるのは、`active`・`exp`・`nbf`・`iss`・`aud`、それに送信者制約（`cnf`）。DPoP や mTLS に結び付いたトークンは、要求から確かめた鍵（`Proof`）と合うときだけ受ける。知らない種類の `cnf` が付いたトークンは、確かめられないので受けない
- 認証の強さは `tok.MeetsAAL(2)` で比べる（NIST SP 800-63B の AAL。iam が `aal` で返す）。足りなければ、401 を返し、`WWW-Authenticate` に `introspect.StepUpChallenge(2)` を入れる（RFC 9470）。強さが分からないトークン（`aal` の無い答え）は足りないものとして扱い、ログインしないサービスアカウントには求めない。`ACR` は連携先が求めた値のことがあり、大小では比べられない
- `Audience` は必ず設定する。空にすると、ほかの API に向けたトークンも受けてしまう
- `CacheTTL` を設定すると答えを覚える（トークンの `exp` まで）。覚えた分だけ失効の反映が遅れるので、既定は覚えない
- テスト例は [`spec/introspect`](spec/introspect)

## webhook

新しく作る Webhook は [Standard Webhooks](https://www.standardwebhooks.com/) にする。iam の `X-IAM-Signature` と billing の `Billing-Signature` が使う `t=<UNIX 秒>,v1=<16 進の HMAC-SHA256>`（Stripe と同じ形）も、受け手がいるので持つ。

```go
// 送る側
webhook.Sign(req.Header, secret, "msg_…", time.Now(), body)

// 受ける側。鍵の入れ替えの間は、新旧の鍵を両方渡す
id, err := webhook.Verify(r.Header, body, [][]byte{newKey, oldKey}, webhook.Options{})
if err != nil {
    // errors.Is(err, webhook.ErrInvalid) か webhook.ErrExpired。送り手には 401 だけを返す
}
// id が前に受けたものなら、処理せずに 2xx を返す（送り手のやり直しで同じものが来る）
```

- 署名の時刻と今の差は、既定で前後 5 分まで受け付ける。署名が合わないときは、時刻が外れていても `ErrInvalid` にする
- 鍵は `webhook.NewSecret()` で作る（`whsec_` と 32 バイトの base64）。空の鍵では何も受け付けない
- テスト例は [`spec/webhook`](spec/webhook)。Standard Webhooks の仕様の例を含む

## bff

画面を配る Go のサーバーが、OpenID Connect の秘密のクライアント（confidential client）としてログインし、トークンをサーバーの側だけに置く（[OAuth 2.0 for Browser-Based Applications](https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/) の BFF）。ブラウザが持つのは、意味の無い値の `HttpOnly` の Cookie だけ。iam の管理画面（iam の ADR 0145）と suite・mdm の画面で同じものを使う。

```go
c := &bff.Client{
    Issuer: "https://iam.example.com", ClientID: "…", ClientSecret: "…",
    RedirectURL: "https://app.example.com/auth/callback",
    Scopes:   []string{"openid", "profile", "offline_access"},
    Resource: "https://app.example.com/v1", // RFC 8707。空なら付けない
    DPoP:     true,                          // アクセストークンをこのサーバーの鍵に結び付ける（RFC 9449）
}
m, err := bff.New(bff.Config{Client: c, Store: store, Key: key32}) // store は複数のプロセスなら共有のもの

mux.HandleFunc("GET /auth/login", m.Login)       // ?return_to=/deals/1、直近の認証は ?max_age=300
mux.HandleFunc("GET /auth/callback", m.Callback)
mux.HandleFunc("POST /auth/logout", m.Logout)
mux.HandleFunc("POST /auth/backchannel-logout", m.BackChannelLogout)
mux.Handle("/api/", m.Require(api))               // セッションが無ければ 401 {"error":"login_required"}

// API の中で：セッションと、リソースへの要求
s, _ := m.Session(r)                 // s.Subject・s.SID・s.Claims・s.Data
resp, err := m.Do(r, out, nil)       // out にトークン（と DPoP の証明）を付けて送る
```

- ログインは認可コードと PKCE（S256）、`state`・`nonce`。プロバイダーが求めれば PAR（RFC 9126）。ID トークンは署名（RS・PS・ES・EdDSA。HS と none は受けない）・`iss`・`aud`・`azp`・`exp`・`nonce`・`auth_time` を確かめる
- ログインの往復の間の値は、封をした（AES-256-GCM）`__Host-` の Cookie に 10 分だけ預ける。戻り先は同じオリジンのパスに限る
- セッションの Cookie は `__Host-`・`HttpOnly`・`Secure`。既定は `SameSite=Lax`、`Strict` にもできる。保存先には Cookie の値の SHA-256 と、封をした中身だけを置く
- アクセストークンは期限の 30 秒前に、セッションごとに 1 つずつ取り直す。リフレッシュトークンが失効していたらセッションも終える
- 書き込み（GET・HEAD・OPTIONS 以外）とログアウトは、別のオリジンからなら断る（`http.CrossOriginProtection`。`Sec-Fetch-Site` と `Origin` を見る）
- ログアウトはリフレッシュトークンを失効させ（RFC 7009）、セッションを消す。Back-Channel Logout は同じ `sid`（無ければ `sub`）のセッションをすべて消す
- 画面の側は、401 の `login_required` を受けたら `/auth/login?return_to=…` へ移すだけ。API が直近の認証を求めたら（RFC 9470 の `insufficient_user_authentication`）、`max_age` を、強い認証を求めたら `acr_values` を付けて移す（例：`/auth/login?acr_values=urn:iam:aal2&return_to=…`）
- iam の Org を選ばせるなど、ログインの要求に足すものは `Config.AuthOptions`、ログインのときの確かめや値の追加は `Config.OnLogin`
- ログインやセッションの判定は、このサーバーで終える。画面（imohiyoko-ui）は API を呼ぶだけ

## extapi

外部の API（会計や決済の SaaS など）を呼ぶ共通の口。どの相手につなぐかは定義（`Service`）で渡し、このライブラリは特定の SaaS を知らない。

```go
c, err := extapi.New(extapi.Config{
    Service: services["freee"], // extapi.ParseServices で読む。例は extapi/examples/services.json
    Account: "org_…",           // 同じ相手への接続を見分ける名前
    Store:   store,             // 封をした認証情報の保存先（Store を実装する）
    Key:     key32,
})
l, err := c.Begin(ctx)                 // l.URL を開かせ、l はサーバーの側に取っておく
err = c.Finish(ctx, l, state, code)    // 戻ってきたらトークンを取って保存する

req, err := c.NewRequest(ctx, "GET", "/api/1/deals?company_id=…", nil)
resp, err := c.Do(req)
if errors.Is(err, extapi.ErrReconnect) { /* 人がもう一度許可する */ }
```

- 認証は、認可コード（PKCE）・client credentials・API キー
- 認証情報は `base_url` の下への要求にだけ付ける。外への要求は断り、転送は追わない
- リフレッシュトークンが一度しか使えない相手（freee など）でも切れないように、取り直しは接続ごとに1つずつ行い、呼び出し元が途中で諦めても保存まで続ける。`Store.Update` は、プロセスをまたいで1つずつ動くように実装する
- 送り直すのは本文の無い GET と HEAD だけ（401 は1回、429・503 は `Retry-After` が 30 秒以内なら2回まで）。書き込みは、二重の登録を避けるため送り直さない
- `Config.OnCall` で、呼んだ記録を残せる。クエリと本文は渡らない
- 相手ごとの回数の上限は見ない。freee 会計は、事業所とアプリごとに1日 3,000 回から 10,000 回まで（契約による）。短い間に呼びすぎると、429 ではなく 403 が返る（[仕様](https://github.com/freee/freee-api-schema)）

### 製品と自社用を分ける

顧客に出す製品と、自社の業務とで、コードは共有し、次の3つは共有しない。

| | 製品 | 自社の業務 |
|---|---|---|
| 接続先の定義 | 製品のリポジトリ | 手元の `services.json` |
| 認証情報の保存先 | 製品のデータベース（顧客の Org ごと） | 手元のディレクトリー |
| 封をする鍵 | 製品の環境 | 手元のディレクトリー |

### コマンド

自社で使う SaaS を、端末やスクリプトから呼ぶ。

```sh
go install github.com/imohiyoko/imohiyoko-go/cmd/extapi@latest
extapi list                 # DIR/services.json の接続先（-dir か EXTAPI_DIR で変えられる）
extapi set freee            # 相手に登録したアプリの Client ID と Client Secret
extapi login freee          # ブラウザーで許可する
extapi call freee GET '/api/1/deals?company_id={company_id}&limit=10'
extapi call freee POST /api/1/deals -d @deal.json
```

鍵（`key`）は認証情報と同じディレクトリーに、本人だけが読める形で置く。封は、保存したファイルだけが漏れたときの備えで、そのディレクトリーを丸ごと読まれたら守れない。

## 開発への参加

足りないものや不具合があれば、気軽に Issue や Pull Request をください（[CONTRIBUTING.md](CONTRIBUTING.md)）。脆弱性は公開の場所に書かず、[SECURITY.md](SECURITY.md) の方法で報告してください。

## ライセンス

[Apache License 2.0](LICENSE)
