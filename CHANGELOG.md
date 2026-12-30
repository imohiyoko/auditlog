# 変更の記録

書き方と版の付け方は [VERSIONING.md](VERSIONING.md)。

## 未公開

## v0.1.0（2026-12-30）

最初の版。

- `audit`・`trace`・`netguard`・`introspect`・`webhook`・`bff`・`extapi`・`usage`・`usage/baseline`・`ssf`
- 外部の API を手元から呼ぶ `cmd/extapi`
- OpenAPI と Go の公開 API を壊す変更を CI で見つける `cmd/breaking`
