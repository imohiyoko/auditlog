# 仕様

どの言語の実装でも同じ動きになるように、決まりを JSON で置く。このリポジトリの Go の実装も、テストでこれを通している。

| ファイル | 中身 |
|---|---|
| `audit/v1/event.schema.json` | 操作ログ 1 件の JSON Schema |
| `audit/v1/record.json` | 記録のテスト例。`context_subject`（要求の主体）と `context_trace_id` がある所で `event` を記録すると、`want` が出る。`want` が `null` なら、出さずにエラーにする |
| `audit/v1/redaction.json` | `details` の秘密らしい項目を伏せるテスト例 |
| `trace/traceparent.json` | `traceparent` から trace-id を取り出すテスト例。`want` が `null` なら受け付けない |
| `introspect/responses.json` | イントロスペクションの応答の確かめのテスト例。`config`（`issuer`・`audience`）で、`now` に `response` を受け、要求の証し `proof` を添えると、`want`（`ok`・`inactive`・`error`）になる |
| `webhook/v1.json`・`webhook/standard.json` | Webhook の署名の確かめのテスト例。`now`（UNIX 秒）に確かめると、`want`（`ok`・`invalid`・`expired`）になる。時刻の幅は前後 5 分 |
| `usage/ua_class.json` | User-Agent を種類にするテスト例（`usage.UAClass`）。版の数字が変わっても同じ種類になる |
| `netguard/addresses.json` | サーバーからつないでよい公開のアドレスかのテスト例。`public` が `false` ならつながない |

- JSON は、項目の順を問わず値で比べる
- 項目を足すだけなら `v` を上げない。名前や意味を変えるときは `v2` を作る
- `details` の JSON が 16 KiB を超えたら中身を捨て、`{"details_dropped": 元のバイト数}` にする（バイト数は言語の JSON の書き方で変わってよい）
