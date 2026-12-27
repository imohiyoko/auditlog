package auditlog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Redacted は伏せた値の代わりに入れる文字列。
const Redacted = "[redacted]"

// MaxDetails は details の JSON の上限（バイト）。超えたら中身を捨て、{"details_dropped": <元の大きさ>} にする。
const MaxDetails = 16 << 10

// Marshal は e を 1 行の JSON にする。details の秘密らしい項目を伏せる。Sink の実装はこれを使う。
func Marshal(e Event) ([]byte, error) {
	if len(e.Details) > 0 {
		d, err := cleanDetails(e.Details)
		if err != nil {
			return nil, fmt.Errorf("auditlog: %s: details: %w", e.Type, err)
		}
		e.Details = d
	}
	return json.Marshal(e)
}

// cleanDetails は、構造体や json.RawMessage の中の項目も伏せられるように、一度 JSON にしてから見る。
func cleanDetails(d map[string]any) (map[string]any, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDetails {
		return map[string]any{"details_dropped": len(b)}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // 大きな整数の桁を落とさない
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	redactMap(out)
	return out, nil
}

func redactMap(m map[string]any) {
	for k, v := range m {
		if secretKey(k) {
			m[k] = Redacted
			continue
		}
		m[k] = redact(v)
	}
}

func redact(v any) any {
	switch v := v.(type) {
	case map[string]any:
		redactMap(v)
	case []any:
		for i := range v {
			v[i] = redact(v[i])
		}
	case string:
		if secretValueRE.MatchString(v) {
			return Redacted
		}
	}
	return v
}

var secretWords = []string{"password", "passwd", "passphrase", "secret", "token", "cookie", "authorization", "apikey", "privatekey"}

// secretKey は名前から秘密とみなすか。秘密そのものではない名前（…_id・…_type）は残す。
func secretKey(k string) bool {
	n := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(strings.ToLower(k))
	if l := strings.ToLower(k); strings.HasSuffix(l, "_id") || strings.HasSuffix(l, "_type") {
		return false
	}
	for _, w := range secretWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// secretValueRE は、名前によらず値の形で分かる秘密：Authorization の値、JWT、iam のトークンとキー（<公開 ID>.<秘密> と iampat_…）、
// 秘密鍵の PEM。公開 ID だけ（sat_… など）は秘密ではないので残す。
var secretValueRE = regexp.MustCompile(`(?i:\b(?:bearer|basic|dpop) [a-z0-9._~+/=-]{8,})|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.|\b[a-z]{3}_[0-9A-Za-z]{26}\.[A-Za-z0-9_-]{8,}|\biampat_[A-Za-z0-9_]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----`)
