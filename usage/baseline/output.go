package baseline

import "strings"

// CAEP の risk-level-change のイベントの種類（OpenID CAEP 1.0 の 3.8 節）。
const EventRiskLevelChange = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change"

// CAEP は Finding を CAEP 1.0 の risk-level-change のイベントの中身にする。SET（RFC 8417）の events に
// EventRiskLevelChange をキーにして入れ、sub_id は受け手（iam）の主体を指す iss_sub にする。
//
// 数や接続元は入れない。理由のコードとサービスの名前だけを reason_admin に書く。
func CAEP(f Finding) map[string]any {
	ev := map[string]any{
		"principal":       "USER",
		"current_level":   f.Level.String(),
		"event_timestamp": f.End.Unix(),
	}
	if f.Previous > None {
		ev["previous_level"] = f.Previous.String()
	}
	if len(f.Reasons) > 0 {
		ev["risk_reason"] = f.Reasons[0]
		ev["reason_admin"] = map[string]string{"en": strings.Join(f.Reasons, " ")}
	}
	return ev
}

// OCSF は Finding を OCSF 1.3 の Detection Finding（class 2004、Findings カテゴリ 2）にする。SIEM での調べものの入口にする。
func OCSF(f Finding) map[string]any {
	sev := map[Level]int{Low: 2, Medium: 3, High: 4}[f.Level]
	return map[string]any{
		"category_uid":  2,
		"class_uid":     2004,
		"activity_id":   1, // Create
		"activity_name": "Create",
		"type_uid":      200401,
		"severity_id":   sev,
		"severity":      f.Level.String(),
		"status_id":     1, // New
		"time":          f.End.UnixMilli(),
		"start_time":    f.Start.UnixMilli(),
		"end_time":      f.End.UnixMilli(),
		"count":         f.Calls,
		"metadata": map[string]any{
			"version":  "1.3.0",
			"product":  map[string]any{"name": "imohiyoko-go usage/baseline", "vendor_name": "imohiyoko"},
			"log_name": "usage.finding",
		},
		"finding_info": map[string]any{
			"uid":   f.Actor.Type + ":" + f.Actor.ID + ":" + f.End.UTC().Format("20060102T150405Z"),
			"title": "API usage differs from the usual pattern",
			"types": f.Reasons,
			"desc":  strings.Join(f.New, "; "),
		},
		"actor": map[string]any{"user": map[string]any{"uid": f.Actor.ID, "type": f.Actor.Type}},
		"unmapped": map[string]any{
			"org_id":     f.OrgID,
			"previous":   f.Previous.String(),
			"usual":      f.Usual,
			"cold_start": f.ColdStart,
		},
	}
}
