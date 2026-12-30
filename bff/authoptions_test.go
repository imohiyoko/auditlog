package bff

import (
	"net/http/httptest"
	"slices"
	"testing"
)

func TestAuthOptionsACRValues(t *testing.T) {
	for q, want := range map[string][]string{
		"":                                    nil,
		"acr_values=urn:iam:aal2":             {"urn:iam:aal2"},
		"acr_values=urn:iam:aal2+phr":         {"urn:iam:aal2", "phr"},
		"acr_values=%22x":                     nil,
		"acr_values=a%5Cb":                    nil,
		"acr_values=urn:iam:aal2%0D%0A%00bad": nil,
	} {
		if got := (&Manager{}).authOptions(httptest.NewRequest("GET", "/auth/login?"+q, nil)).ACRValues; !slices.Equal(got, want) {
			t.Errorf("%q：%q", q, got)
		}
	}
}
