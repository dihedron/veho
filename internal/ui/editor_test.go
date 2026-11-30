package ui

import (
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/veho/internal/policy"
)

// corpus are policies the editor must keep as they are, canonical.
var corpus = []string{
	`{}`,
	`{"destinations": []}`,
	`{"destinations": [{"endpoint": "a", "path": "x/y"}]}`,
	`{"destinations": [{"endpoint": "a", "path": "x"}, {"endpoint": "b", "path": "y"}, {"endpoint": "c", "path": "z"}],
	  "completion": {"min_copies": 2, "spread": [{"level": "region", "min_distinct": 2}, {"level": "zone", "min_distinct": 1}]},
	  "on_satisfied": "stop", "verify": "sha256", "overwrite": "replace", "deadline": "24h",
	  "retry": {"initial": "5s", "max_interval": "10m"}}`,
	`{"destinations": [{"endpoint": "a", "path": "p"}], "completion": {"min_copies": 0}}`,
	`{"destinations": [{"endpoint": "a", "path": "p"}], "completion": {"spread": []}}`,
	`{"destinations": [{"endpoint": "a", "path": "p"}], "retry": {"max_interval": "1h"}}`,
	`{"destinations": [{"endpoint": "<script>", "path": "\"quoted\" & más"}], "overwrite": "skip"}`,
}

// browse is the browser's post of an editor rendered as e, on tab.
func browse(e editor, tab string) url.Values {
	f := url.Values{"tab": {tab}, "document": {e.JSON}, "min_copies": {e.Form.MinCopies}, "on_satisfied": {e.Form.OnSatisfied},
		"verify": {e.Form.Verify}, "overwrite": {e.Form.Overwrite}, "deadline": {e.Form.Deadline},
		"retry_initial": {e.Form.RetryInitial}, "retry_max": {e.Form.RetryMax}}
	for _, d := range e.Form.Destinations {
		f.Add("d_endpoint", d.Endpoint)
		f.Add("d_path", d.Path)
	}
	for _, s := range e.Form.Spread {
		f.Add("s_level", s.Level)
		f.Add("s_min", s.MinDistinct)
	}
	return f
}

func canon(t *testing.T, doc string) string {
	t.Helper()
	d, err := fromJSON(doc)
	if err != nil {
		t.Fatalf("%s: %v", doc, err)
	}
	return canonical(d)
}

// UI-T9: JSON to form and form to JSON give the same canonical document,
// whichever tab the person is on and switches to.
func TestEditorRoundTrip(t *testing.T) {
	for _, doc := range corpus {
		want := canon(t, doc)
		e, _ := edit(url.Values{"tab": {"json"}, "document": {doc}, "show": {"form"}})
		if e.JSON != want || e.JSONError != "" || e.FormError != "" || e.Tab != "form" || len(e.Unknown) != 0 {
			t.Errorf("%s: from JSON: %+v", doc, e)
			continue
		}
		f, d := edit(browse(e, "form"))
		if f.JSON != want || len(f.Form.Errors) != 0 {
			t.Errorf("%s: the form, unchanged, gives %s (%v)", doc, f.JSON, f.Form.Errors)
		}
		if canonical(d) != want {
			t.Errorf("%s: the form's document %s", doc, canonical(d))
		}
		if back, _ := edit(url.Values{"tab": {"form"}, "show": {"json"}, "document": {f.JSON}}); back.Tab != "json" {
			t.Errorf("%s: no switch to Advanced", doc)
		}
	}
}

// UI-T9: a form edit changes what it edits and keeps the fields the form
// cannot show, which it names.
func TestEditorKeepsUnknown(t *testing.T) {
	doc := `{"future": {"x": [1, 2]}, "destinations": [{"endpoint": "a", "path": "p", "region": "eu"}],
	  "completion": {"min_copies": 1, "later": true}, "retry": {"initial": "1s", "jitter": 0.5}}`
	e, _ := edit(url.Values{"tab": {"json"}, "document": {doc}})
	if want := []string{"completion.later", "destinations[0].region", "future", "retry.jitter"}; !slices.Equal(e.Unknown, want) {
		t.Errorf("unknown: %v, want %v", e.Unknown, want)
	}
	f := browse(e, "form")
	f.Set("min_copies", "2")
	f["d_endpoint"][1], f["d_path"][1] = "b", "q" // the empty row
	got, _ := edit(f)
	want := canon(t, `{"future": {"x": [1, 2]}, "destinations": [{"endpoint": "a", "path": "p", "region": "eu"}, {"endpoint": "b", "path": "q"}],
	  "completion": {"min_copies": 2, "later": true}, "retry": {"initial": "1s", "jitter": 0.5}}`)
	if got.JSON != want {
		t.Errorf("after a form edit:\n%s\nwant\n%s", got.JSON, want)
	}
	// clearing a field removes it; clearing a row removes the destination
	f = browse(got, "form")
	f.Set("on_satisfied", "")
	f.Set("retry_initial", "")
	f["d_endpoint"][1], f["d_path"][1] = "", ""
	got, _ = edit(f)
	if want := canon(t, `{"future": {"x": [1, 2]}, "destinations": [{"endpoint": "a", "path": "p", "region": "eu"}],
	  "completion": {"min_copies": 2, "later": true}, "retry": {"jitter": 0.5}}`); got.JSON != want {
		t.Errorf("after clearing:\n%s\nwant\n%s", got.JSON, want)
	}
}

// UI-T9: JSON that does not parse keeps the text as typed, with its line,
// and the form as it was; a document the form cannot show keeps Advanced.
func TestEditorInvalid(t *testing.T) {
	good, _ := edit(url.Values{"tab": {"json"}, "document": {corpus[3]}})
	f := browse(good, "json")
	typed := "{\n  \"destinations\": [\n    {\"endpoint\": }\n]}"
	f.Set("document", typed)
	f.Set("show", "form")
	e, doc := edit(f)
	if doc != nil || e.JSON != typed || !strings.Contains(e.JSONError, "line 3") || e.Tab != "json" || !reflect.DeepEqual(e.Form, good.Form) {
		t.Errorf("invalid JSON: %+v", e)
	}
	for _, d := range []string{`[]`, `{"destinations": "a"}`, `{"destinations": [1]}`, `{"completion": {"min_copies": "2"}}`,
		`{"completion": {"spread": [{"level": 3}]}}`, `{"deadline": 5}`, `{"retry": []}`, `{} {}`} {
		e, _ := edit(url.Values{"tab": {"json"}, "document": {d}, "show": {"form"}})
		if e.Tab != "json" || e.FormError == "" && e.JSONError == "" {
			t.Errorf("%s: %+v", d, e)
		}
	}
	// a form value that is no number is the field's error; the document keeps the last good one
	g := browse(good, "form")
	g.Set("min_copies", "two")
	e, _ = edit(g)
	if e.Form.Errors["min_copies"] == "" || e.JSON != good.JSON || e.Form.MinCopies != "two" {
		t.Errorf("min_copies two: %+v", e)
	}
}

// FuzzEditor is UI-T9's round trip over any document: a policy through the
// form is the same policy.
func FuzzEditor(f *testing.F) {
	for _, d := range corpus {
		f.Add(d)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		want, err := policy.Parse([]byte(doc))
		e, _ := edit(url.Values{"tab": {"json"}, "document": {doc}})
		if err != nil || e.FormError != "" {
			return
		}
		// the form has no row for an empty destination or statement
		for _, d := range want.Destinations {
			if d == (policy.Destination{}) {
				return
			}
		}
		for _, s := range want.Completion.Spread {
			if s == (policy.Statement{}) {
				return
			}
		}
		g, d := edit(browse(e, "form"))
		if len(g.Form.Errors) != 0 || d == nil {
			t.Fatalf("%q: through the form: %v", doc, g.Form.Errors)
		}
		got, err := policy.Parse([]byte(canonical(d)))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: %v\n%+v\nwant\n%+v", doc, err, got, want)
		}
	})
}
