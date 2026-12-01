package ui

import (
	"net/url"
	"testing"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The submission form's request, and what it refuses.
func TestSubmitRequest(t *testing.T) {
	base := func(kv ...string) url.Values {
		f := url.Values{"endpoint": {"src"}, "path": {"a/b"}, "idempotency_key": {"k1"}, "policy_kind": {"named"}, "policy": {"geo"}}
		for i := 0; i+1 < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		return f
	}
	for _, c := range []struct {
		name string
		form url.Values
		want string // the request as protojson, or "" for a refusal
	}{
		{"named, latest", base(), `{"idempotencyKey":"k1","source":{"endpoint":"src","path":"a/b"},"policyRef":{"name":"geo"}}`},
		{"named, a version, labels", base("version", "3", "labels", "a=1\r\n\r\n b = 2 \n"),
			`{"idempotencyKey":"k1","source":{"endpoint":"src","path":"a/b"},"labels":{"a":"1","b":"2"},"policyRef":{"name":"geo","version":3}}`},
		{"inline", base("policy_kind", "inline", "document", `{"destinations":[{"endpoint":"d","path":"x"}]}`),
			`{"idempotencyKey":"k1","source":{"endpoint":"src","path":"a/b"},"policy":{"destinations":[{"endpoint":"d","path":"x"}]}}`},
		{"oci", base("format", "oci-layout", "platforms", "linux/amd64, linux/arm64/v8", "referrers", "none", "ref_name", "v1"),
			`{"idempotencyKey":"k1","source":{"endpoint":"src","path":"a/b","format":"oci-layout","oci":{"platforms":["linux/amd64","linux/arm64/v8"],"referrers":"none","refName":"v1"}},"policyRef":{"name":"geo"}}`},
		{"no endpoint", base("endpoint", ""), ""},
		{"no path", base("path", " "), ""},
		{"no policy", base("policy", ""), ""},
		{"a bad version", base("version", "x"), ""},
		{"a negative version", base("version", "-1"), ""},
		{"a label without =", base("labels", "a"), ""},
		{"a label without a key", base("labels", "=1"), ""},
		{"inline, not JSON", base("policy_kind", "inline", "document", `{"destinations":`), ""},
		{"inline, empty: {}, which the API refuses", base("policy_kind", "inline"), `{"idempotencyKey":"k1","source":{"endpoint":"src","path":"a/b"},"policy":{}}`},
		{"inline, a form value no number", base("policy_kind", "inline", "tab", "form", "min_copies", "x"), ""},
		{"a format of nobody's", base("format", "tar"), ""},
		{"referrers of nobody's", base("referrers", "some"), ""},
		{"no kind", base("policy_kind", "both"), ""},
	} {
		req, err := submitRequest(c.form)
		if c.want == "" {
			if err == nil {
				t.Errorf("%s: accepted: %v", c.name, req)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want := &vehov1.CreateJobRequest{}
		if err := protojson.Unmarshal([]byte(c.want), want); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(req, want) {
			t.Errorf("%s: %v, want %v", c.name, req, want)
		}
	}
}
