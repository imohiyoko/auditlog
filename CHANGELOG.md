# 変更の記録

書き方と版の付け方は [VERSIONING.md](VERSIONING.md)。

## 未公開

- `introspect`：トークンの認証の強さ `Token.AAL` と、操作ごとの下限を確かめる `MeetsAAL`、足りないときの `WWW-Authenticate` を作る `StepUpChallenge`・`ACRForAAL`
- `bff`：ログインのクエリの `acr_values` を、認可要求に渡す（`Config.AuthOptions` を設定していないとき）

## v0.1.0（2026-12-30）

最初の版。

- `audit`・`trace`・`netguard`・`introspect`・`webhook`・`bff`・`extapi`・`usage`・`usage/baseline`・`ssf`
- 外部の API を手元から呼ぶ `cmd/extapi`
- OpenAPI と Go の公開 API を壊す変更を CI で見つける `cmd/breaking`
