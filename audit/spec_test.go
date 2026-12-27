package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/imohiyoko/imohiyoko-go/trace"
)

// 言語によらない仕様のテスト例（spec/audit/v1）を通す。

func readSpec(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("../spec/audit/v1/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// decoded は比べるために JSON を値にする（数の桁は落とさない）。
func decoded(t *testing.T, b []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return v
}

func TestSpecRecord(t *testing.T) {
	var cases []struct {
		Name    string          `json:"name"`
		Service string          `json:"service"`
		Subject *Subject        `json:"context_subject"`
		TraceID string          `json:"context_trace_id"`
		Event   Event           `json:"event"`
		Want    json.RawMessage `json:"want"`
	}
	readSpec(t, "record.json", &cases)
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		ctx := trace.WithID(context.Background(), c.TraceID)
		if c.Subject != nil {
			ctx = WithSubject(ctx, *c.Subject)
		}
		var buf bytes.Buffer
		r, err := New(c.Service, NewWriter(&buf))
		if err == nil {
			err = r.Record(ctx, c.Event)
		}
		if string(c.Want) == "null" {
			if err == nil || buf.Len() != 0 {
				t.Errorf("%s: want an error and no output, got %s", c.Name, buf.String())
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if !reflect.DeepEqual(decoded(t, buf.Bytes()), decoded(t, c.Want)) {
			t.Errorf("%s:\ngot  %swant %s", c.Name, buf.String(), c.Want)
		}
	}
}

func TestSpecRedaction(t *testing.T) {
	var cases []struct {
		Name    string                     `json:"name"`
		Details map[string]json.RawMessage `json:"details"`
		Want    json.RawMessage            `json:"want"`
	}
	readSpec(t, "redaction.json", &cases)
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		d := map[string]any{}
		for k, v := range c.Details {
			d[k] = v
		}
		b, err := Marshal(Event{Type: "a.b", Details: d})
		if err != nil {
			t.Fatal(err)
		}
		if got := decoded(t, b).(map[string]any)["details"]; !reflect.DeepEqual(got, decoded(t, c.Want)) {
			t.Errorf("%s: got %v, want %s", c.Name, got, c.Want)
		}
	}
}

// JSON Schema の項目と必須が、Event の JSON と同じ。
func TestSpecSchema(t *testing.T) {
	var schema struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	readSpec(t, "event.schema.json", &schema)
	var names, required []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[Event]()) {
		tag := f.Tag.Get("json")
		if tag == "" { // 埋め込んだ Subject 自身
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		names = append(names, name)
		if !strings.Contains(opts, "omitempty") {
			required = append(required, name)
		}
	}
	var props []string
	for k := range schema.Properties {
		props = append(props, k)
	}
	for _, s := range [][]string{names, required, props, schema.Required} {
		slices.Sort(s)
	}
	if !slices.Equal(names, props) || !slices.Equal(required, schema.Required) {
		t.Fatalf("Go: %v (required %v)\nschema: %v (required %v)", names, required, props, schema.Required)
	}
}
