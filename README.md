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

- 言語によらない決まりは [`spec`](spec) に、JSON Schema とテスト例で置く。別の言語で作るときは `imohiyoko-<言語名>` とし、同じテスト例を通す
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

- 確かめるのは、`active`・`exp`・`nbf`・`iss`・`aud`、それに送信者制約（`cnf`）。DPoP や mTLS に結び付いたトークンは、要求から確かめた鍵（`Proof`）と合うときだけ受ける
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
