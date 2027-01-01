package main

import (
	"cmp"
	"strconv"
	"strings"
)

// parseVersion は、SemVer の数の部分と、プレリリースの部分に分ける。頭の v と、+ の後ろは見ない。
func parseVersion(s string) (n [3]uint64, pre string, ok bool) {
	s, _, _ = strings.Cut(strings.TrimPrefix(s, "v"), "+")
	s, pre, _ = strings.Cut(s, "-")
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return n, "", false
	}
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return n, "", false
		}
		n[i] = v
	}
	return n, pre, true
}

// compareVersions は SemVer 2.0.0 の順。読めない版は、いちばん古いものとして扱う。
func compareVersions(a, b string) int {
	an, ap, aok := parseVersion(a)
	bn, bp, bok := parseVersion(b)
	if !aok || !bok {
		return cmp.Compare(btoi(aok), btoi(bok))
	}
	for i := range an {
		if c := cmp.Compare(an[i], bn[i]); c != 0 {
			return c
		}
	}
	if ap == "" || bp == "" {
		return cmp.Compare(btoi(ap == ""), btoi(bp == ""))
	}
	as, bs := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := range min(len(as), len(bs)) {
		x, xerr := strconv.ParseUint(as[i], 10, 64)
		y, yerr := strconv.ParseUint(bs[i], 10, 64)
		var c int
		switch {
		case xerr == nil && yerr == nil:
			c = cmp.Compare(x, y)
		case xerr == nil:
			c = -1
		case yerr == nil:
			c = 1
		default:
			c = strings.Compare(as[i], bs[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(as), len(bs))
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// sameMajor は、互換のはずの範囲か。0.x では 2 つ目の数までを見る。
func sameMajor(a, b string) bool {
	an, _, _ := parseVersion(a)
	bn, _, _ := parseVersion(b)
	return an[0] == bn[0] && (an[0] != 0 || an[1] == bn[1])
}
