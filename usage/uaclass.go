package usage

import "strings"

// UAClass は User-Agent を、版の数字を含まない大まかな種類にする（例：browser/chrome/windows、cli/curl、lib/go）。
//
// 版が上がっても変わらず、別のブラウザ・OS・道具なら変わる。User-Agent は簡単に偽れるので、これだけで判断せず、
// ネットワークや量と組み合わせて使う。規則は言語によらない仕様（spec/usage/ua_class.json）で決める。
func UAClass(ua string) string {
	s := strings.ToLower(strings.TrimSpace(ua))
	if s == "" {
		return "none"
	}
	for _, w := range []string{"bot", "spider", "crawl", "slurp"} {
		if strings.Contains(s, w) {
			return "bot"
		}
	}
	for _, t := range tools {
		if strings.HasPrefix(s, t.prefix) {
			return t.class
		}
	}
	if strings.HasPrefix(s, "mozilla/") {
		return "browser/" + browser(s) + "/" + osOf(s)
	}
	return "other/" + product(s)
}

// IsBrowser は UAClass の結果がブラウザか。
func IsBrowser(class string) bool { return strings.HasPrefix(class, "browser/") }

// tools は先頭の製品名で決める道具とライブラリ。前のものほど優先する。
var tools = []struct{ prefix, class string }{
	{"curl/", "cli/curl"},
	{"wget/", "cli/wget"},
	{"httpie/", "cli/httpie"},
	{"powershell/", "cli/powershell"},
	{"postmanruntime/", "tool/postman"},
	{"insomnia/", "tool/insomnia"},
	{"python-requests/", "lib/python-requests"},
	{"python-urllib", "lib/python-urllib"},
	{"python-httpx/", "lib/python-httpx"},
	{"aiohttp/", "lib/python-aiohttp"},
	{"go-http-client/", "lib/go"},
	{"okhttp/", "lib/okhttp"},
	{"axios/", "lib/axios"},
	{"node-fetch", "lib/node-fetch"},
	{"undici", "lib/node-undici"},
	{"java/", "lib/java"},
	{"apache-httpclient/", "lib/apache-httpclient"},
	{"ruby", "lib/ruby"},
	{"dart/", "lib/dart"},
	{"rust-reqwest", "lib/rust-reqwest"},
	{"reqwest/", "lib/rust-reqwest"},
}

func browser(s string) string {
	switch {
	case strings.Contains(s, "edg/") || strings.Contains(s, "edga/") || strings.Contains(s, "edgios/"):
		return "edge"
	case strings.Contains(s, "opr/") || strings.Contains(s, "opera"):
		return "opera"
	case strings.Contains(s, "samsungbrowser/"):
		return "samsung"
	case strings.Contains(s, "firefox/") || strings.Contains(s, "fxios/"):
		return "firefox"
	case strings.Contains(s, "crios/") || strings.Contains(s, "chrome/") || strings.Contains(s, "chromium/"):
		return "chrome"
	case strings.Contains(s, "safari/") && strings.Contains(s, "version/"):
		return "safari"
	}
	return "other"
}

func osOf(s string) string {
	switch {
	case strings.Contains(s, "windows"):
		return "windows"
	case strings.Contains(s, "iphone") || strings.Contains(s, "ipad") || strings.Contains(s, "ipod"):
		return "ios"
	case strings.Contains(s, "android"):
		return "android"
	case strings.Contains(s, "cros "):
		return "chromeos"
	case strings.Contains(s, "macintosh") || strings.Contains(s, "mac os x"):
		return "macos"
	case strings.Contains(s, "linux"):
		return "linux"
	}
	return "other"
}

// product は先頭の製品名から、英小文字と - だけを残す（版の数字を除く）。最大 24 文字。
func product(s string) string {
	end := strings.IndexAny(s, "/ ;(")
	if end < 0 {
		end = len(s)
	}
	var b strings.Builder
	for _, r := range s[:end] {
		if (r >= 'a' && r <= 'z') || r == '-' {
			b.WriteRune(r)
			if b.Len() == 24 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}
