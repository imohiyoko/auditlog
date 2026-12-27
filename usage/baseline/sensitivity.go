package baseline

import (
	"fmt"
	"slices"
)

// Tier は API の重要度：呼ぶと、どれだけ重要な情報が見えるか（または変えられるか）。各サービスが API の定義と一緒に宣言する。
//
// 課金の重み（Config.Weight）とは別のものとして扱う。重い API が重要とは限らず、重要な API が重いとも限らない。
type Tier uint8

const (
	// TierPublic は、だれに見えても困らない情報や、本人だけの情報（自分のプロフィールなど）。
	TierPublic Tier = iota
	// TierInternal は、組織の中のふつうの情報。宣言の無い API もこれとして扱う。
	TierInternal
	// TierConfidential は、他人の個人情報や取引の中身など、まとまって見られると困る情報。
	TierConfidential
	// TierRestricted は、全件の書き出し、権限や鍵の設定、監査ログなど、1 回でも影響の大きいもの。
	TierRestricted
)

const tiers = 4

var tierNames = [tiers]string{"public", "internal", "confidential", "restricted"}

func (t Tier) String() string {
	if int(t) < tiers {
		return tierNames[t]
	}
	return fmt.Sprintf("tier(%d)", uint8(t))
}

// MarshalText と UnmarshalText で、宣言を JSON などに "confidential" のように書ける。
func (t Tier) MarshalText() ([]byte, error) {
	if int(t) >= tiers {
		return nil, fmt.Errorf("baseline: unknown tier %d", uint8(t))
	}
	return []byte(tierNames[t]), nil
}

func (t *Tier) UnmarshalText(b []byte) error {
	i := slices.Index(tierNames[:], string(b))
	if i < 0 {
		return fmt.Errorf("baseline: unknown tier %q", b)
	}
	*t = Tier(i)
	return nil
}

// sensitive は「重要な API」として数える段か。
func (t Tier) sensitive() bool { return t >= TierConfidential }

// weight は重要な API の割合を出すときの重み。restricted は confidential の 2 倍に数える。
func (t Tier) weight() float64 {
	switch t {
	case TierConfidential:
		return 1
	case TierRestricted:
		return 2
	}
	return 0
}

// Tiers は 1 つのサービスの宣言（操作の名前 → 重要度）。usage のまとめの Operation と同じ名前で書く
// （http.ServeMux のパターンなら "GET /v1/deals/{id}"）。
type Tiers map[string]Tier

// Lookup は Config.Sensitivity に渡せる形の引き方。service は見ない（サービスごとに Tiers を分けるか、Catalog を使う）。
func (t Tiers) Lookup(_, operation string) (Tier, bool) {
	v, ok := t[operation]
	return v, ok
}

// Missing は、operations のうち宣言の無いものを返す。各サービスの CI で、すべての API に重要度があることを確かめるのに使う。
//
//	for _, op := range baseline.Tiers(decl).Missing(routes) { t.Errorf("%s に重要度がありません", op) }
func (t Tiers) Missing(operations []string) []string {
	var out []string
	for _, op := range operations {
		if _, ok := t[op]; !ok {
			out = append(out, op)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Catalog は複数のサービスの宣言（サービスの名前 → Tiers）。検知の側で、各サービスの宣言を集めて使う。
type Catalog map[string]Tiers

// Lookup は Config.Sensitivity に渡せる形の引き方。
func (c Catalog) Lookup(service, operation string) (Tier, bool) {
	return c[service].Lookup(service, operation)
}
