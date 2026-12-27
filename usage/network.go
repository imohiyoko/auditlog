package usage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
)

// Network は接続元のネットワーク。IP アドレスそのものは持たない。
type Network struct {
	// ID は比べるための値。ASN が引ければ "as<番号>"、引けなければ IPv4 /24・IPv6 /48 を鍵付き HMAC にした "pfx:<16 進>"、
	// アドレスが無ければ "unknown"。
	ID string `json:"id"`
	// ASN と Org は、引けたときの番号と事業者の名前。
	ASN uint32 `json:"asn,omitempty"`
	Org string `json:"org,omitempty"`
}

// NetworkResolver は IP アドレスから ASN を引く（GeoIP の表など）。並行に呼ばれる。
type NetworkResolver interface {
	LookupASN(addr netip.Addr) (asn uint32, org string, ok bool)
}

// NetworkOf は addr のネットワークを決める。r が nil か引けなければ、key で範囲を HMAC にする（元のアドレスに戻せない）。
func NetworkOf(addr netip.Addr, r NetworkResolver, key []byte) Network {
	if !addr.IsValid() {
		return Network{ID: "unknown"}
	}
	addr = addr.Unmap().WithZone("")
	if r != nil {
		if asn, org, ok := r.LookupASN(addr); ok && asn != 0 {
			return Network{ID: "as" + strconv.FormatUint(uint64(asn), 10), ASN: asn, Org: org}
		}
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, _ := addr.Prefix(bits)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(p.String()))
	return Network{ID: "pfx:" + hex.EncodeToString(m.Sum(nil)[:8])}
}
