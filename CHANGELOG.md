# 変更の記録

書き方と版の付け方は [VERSIONING.md](VERSIONING.md)。

## 未公開

- `publish.yml` の `tag_only`：タグだけを付け、Release はファイルごと別のワークフローで出す
- `cmd/cve`：依存の脆弱性（CVE など）を OSV から取り寄せ、公開から一定の日数がたった版の中から、上げるか下げるかを選ぶ

## v0.1.0（2026-12-30）

最初の版。

- `audit`・`trace`・`netguard`・`introspect`・`webhook`・`bff`・`extapi`・`usage`・`usage/baseline`・`ssf`
- 外部の API を手元から呼ぶ `cmd/extapi`
- OpenAPI と Go の公開 API を壊す変更を CI で見つける `cmd/breaking`
- 変更の記録に書いた版を CI から出す `.github/workflows/publish.yml`
- `introspect`：トークンの認証の強さ `Token.AAL` と、操作ごとの下限を確かめる `MeetsAAL`、足りないときの `WWW-Authenticate` を作る `StepUpChallenge`・`ACRForAAL`
- `bff`：ログインのクエリの `acr_values` を、認可要求に渡す（`Config.AuthOptions` を設定していないとき）
