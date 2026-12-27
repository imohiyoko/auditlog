package ssf

import (
	"crypto/rand"
	"encoding/json"
	"time"
)

// EventRiskLevelChange は CAEP 1.0 の risk-level-change（3.8 節）。
const EventRiskLevelChange = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change"

// RiskChange は risk-level-change の中身。主体は IAM でログインした人で、IAM の issuer と sub で指す。
type RiskChange struct {
	Issuer  string // 主体の IAM の issuer
	Subject string // 主体の IAM の sub
	// Event は risk-level-change のイベントの中身（principal・current_level など。usage/baseline の CAEP）。
	Event map[string]any
}

// NewJTI は SET の jti（16 バイトの乱数）を作る。
func NewJTI() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b64(b)
}

// RiskSET は risk-level-change の SET の claims を作る。sub_id は iss_sub（IAM が発行した sub）。
func RiskSET(issuer, audience string, c RiskChange, now time.Time) map[string]any {
	return map[string]any{
		"iss": issuer, "aud": audience, "iat": now.Unix(), "jti": NewJTI(),
		"sub_id": map[string]string{"format": "iss_sub", "iss": c.Issuer, "sub": c.Subject},
		"events": map[string]any{EventRiskLevelChange: c.Event},
	}
}

// Configuration は /.well-known/ssf-configuration（SSF 1.0 の 6 章）。受け手の側のストリームの管理は持たず、push だけで送る。
func Configuration(issuer string) []byte {
	b, _ := json.Marshal(map[string]any{
		"spec_version":               "1_0",
		"issuer":                     issuer,
		"jwks_uri":                   issuer + "/.well-known/jwks.json",
		"delivery_methods_supported": []string{"urn:ietf:rfc:8935"},
		"default_subjects":           "NONE",
	})
	return b
}
