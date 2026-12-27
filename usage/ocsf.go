package usage

// OCSF のクラスと値（OCSF 1.3 の API Activity、class 6003、Application Activity カテゴリ 6）。
const (
	ocsfVersion  = "1.3.0"
	ocsfCategory = 6
	ocsfClass    = 6003
	ocsfOther    = 99 // activity_id：Other（まとめは作成・読み取りなどのどれでもない）
)

// OCSF はまとめを OCSF 1.3 の API Activity にする。成功と失敗は status_id の違う記録に分け、回数は count、枠は
// start_time と end_time（ミリ秒）に入れる。このパッケージに固有の項目（Org・連携先・ネットワークの ID）は unmapped に置く。
func OCSF(r Rollup) []map[string]any {
	var out []map[string]any
	add := func(n uint64, status int, name string) {
		if n == 0 {
			return
		}
		src := map[string]any{"uid": r.Network.ID}
		if r.Network.ASN != 0 {
			src["autonomous_system"] = map[string]any{"number": r.Network.ASN, "name": r.Network.Org}
		}
		out = append(out, map[string]any{
			"category_uid":  ocsfCategory,
			"class_uid":     ocsfClass,
			"activity_id":   ocsfOther,
			"activity_name": "Rollup",
			"type_uid":      ocsfClass*100 + ocsfOther,
			"severity_id":   1, // Informational
			"status_id":     status,
			"status":        name,
			"time":          r.End.UnixMilli(),
			"start_time":    r.Start.UnixMilli(),
			"end_time":      r.End.UnixMilli(),
			"count":         n,
			"metadata": map[string]any{
				"version":  ocsfVersion,
				"product":  map[string]any{"name": "imohiyoko-go usage", "vendor_name": "imohiyoko"},
				"log_name": Type,
			},
			"actor": map[string]any{
				"user": map[string]any{"uid": r.Actor.ID, "type": r.Actor.Type},
			},
			"api": map[string]any{
				"operation": r.Operation,
				"service":   map[string]any{"name": r.Service},
			},
			"http_request": map[string]any{"user_agent": r.UAClass},
			"src_endpoint": src,
			"cloud":        map[string]any{"provider": "unknown"},
			"osint":        []any{},
			"unmapped": map[string]any{
				"org_id":    r.OrgID,
				"client_id": r.ClientID,
			},
		})
	}
	add(r.Success, 1, "Success")
	add(r.Failure, 2, "Failure")
	return out
}
