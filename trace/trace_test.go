package trace

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// 言語によらない仕様のテスト例（spec/trace）を通す。
func TestSpec(t *testing.T) {
	b, err := os.ReadFile("../spec/trace/traceparent.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name        string  `json:"name"`
		Traceparent string  `json:"traceparent"`
		Want        *string `json:"want"`
	}
	if err := json.Unmarshal(b, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		got, ok := Parse(c.Traceparent)
		if ok != (c.Want != nil) || (ok && got != *c.Want) {
			t.Errorf("%s: %q %v", c.Name, got, ok)
		}
	}
}

func TestContext(t *testing.T) {
	ctx := WithID(context.Background(), NewID())
	if got, ok := Parse(Parent(ctx)); !ok || got != ID(ctx) {
		t.Fatalf("round trip: %q", got)
	}
	if Parent(context.Background()) != "" || ID(WithID(context.Background(), "bad")) != "" {
		t.Fatal("no trace: want empty")
	}
}
