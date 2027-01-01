package main

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// OSV・Go のプロキシ・npm に実際につなぐ。CI でだけ動かす。
func TestOnline(t *testing.T) {
	if os.Getenv("CVE_E2E") == "" {
		t.Skip("CVE_E2E が無い")
	}
	dir := t.TempDir()
	for name, s := range map[string]string{
		"go.mod":            "module x\n\ngo 1.26\n\nrequire golang.org/x/net v0.30.0\n",
		"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err := run(t.Context(), []string{"-dir", dir, "-ignore", ""}, &out, &online{client: http.DefaultClient}, time.Now())
	t.Log(out.String())
	if err == nil || !strings.Contains(err.Error(), "2 件") {
		t.Errorf("err=%v", err)
	}
	for _, want := range []string{"| 上げる | golang.org/x/net | v0.30.0 | v0.", "| 上げる | lodash | 4.17.20 | 4."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q が無い", want)
		}
	}
}
