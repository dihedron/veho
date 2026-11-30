package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The policy editor (veho-webui.md §3a): a form and the policy's JSON over
// one document, aligned by the server. The document is kept as decoded
// JSON, not as a policy.Policy, so that the fields the form does not know
// survive a form edit; the API validates it.

// editor is the editor's state, as rendered.
type editor struct {
	Tab       string // the tab shown: form or json (Advanced)
	JSON      string // the Advanced tab's text: canonical, or as typed when it does not parse
	JSONError string // why the text does not parse, with its line
	FormError string // why the form cannot show the document
	Form      policyForm
	Unknown   []string // the document's fields the form cannot show
	Problem   string   // the API's validation of the document
	Endpoints []string // the tenant's, for the destinations
	OOB       bool     // the tabs are swapped out of band (the sync)
}

type destRow struct{ Endpoint, Path string }

type spreadRow struct{ Level, MinDistinct string }

// policyForm is the form tab's values, as text.
type policyForm struct {
	Destinations []destRow
	MinCopies    string
	Spread       []spreadRow
	OnSatisfied  string
	Verify       string
	Overwrite    string
	Deadline     string
	RetryInitial string
	RetryMax     string
	Errors       map[string]string // by field
}

// edit is the editor after the browser's post f (its tab, its show, the
// document, the form's fields), and the document, nil when the JSON does
// not parse.
func edit(f url.Values) (editor, map[string]any) {
	e := editor{Tab: "json"}
	if f.Get("tab") == "form" {
		e.Tab = "form"
	}
	posted := postedForm(f)
	var doc map[string]any
	if e.Tab == "json" {
		d, err := fromJSON(f.Get("document"))
		if err != nil {
			e.JSON, e.JSONError, e.Form = f.Get("document"), err.Error(), posted.padded()
			return e, nil
		}
		doc = d
	} else {
		base, err := fromJSON(f.Get("document"))
		if err != nil { // the hidden Advanced text is the last canonical one
			base = map[string]any{}
		}
		doc, posted.Errors = applyForm(base, posted)
	}
	e.JSON = canonical(doc)
	form, unknown, err := formOf(doc)
	switch {
	case err != nil:
		e.FormError, e.Tab, e.Form = err.Error(), "json", posted
	case e.Tab == "form":
		e.Form, e.Unknown = posted, unknown // as typed, with its errors
	default:
		e.Form, e.Unknown = form, unknown
	}
	if show := f.Get("show"); show == "json" || show == "form" && e.FormError == "" {
		e.Tab = show
	}
	e.Form = e.Form.padded()
	return e, doc
}

// padded is the form with an empty row last in each list, to add one.
func (p policyForm) padded() policyForm {
	if n := len(p.Destinations); n == 0 || p.Destinations[n-1] != (destRow{}) {
		p.Destinations = append(slices.Clip(p.Destinations), destRow{})
	}
	if n := len(p.Spread); n == 0 || p.Spread[n-1] != (spreadRow{}) {
		p.Spread = append(slices.Clip(p.Spread), spreadRow{})
	}
	return p
}

func postedForm(f url.Values) policyForm {
	p := policyForm{MinCopies: f.Get("min_copies"), OnSatisfied: f.Get("on_satisfied"), Verify: f.Get("verify"), Overwrite: f.Get("overwrite"),
		Deadline: f.Get("deadline"), RetryInitial: f.Get("retry_initial"), RetryMax: f.Get("retry_max")}
	ends, paths := f["d_endpoint"], f["d_path"]
	for i := range max(len(ends), len(paths)) {
		p.Destinations = append(p.Destinations, destRow{Endpoint: at(ends, i), Path: at(paths, i)})
	}
	levels, mins := f["s_level"], f["s_min"]
	for i := range max(len(levels), len(mins)) {
		p.Spread = append(p.Spread, spreadRow{Level: at(levels, i), MinDistinct: at(mins, i)})
	}
	return p
}

func at(v []string, i int) string {
	if i < len(v) {
		return v[i]
	}
	return ""
}

// fromJSON decodes a JSON object, numbers kept as written; empty is {}. Its
// error names the line.
func fromJSON(text string) (map[string]any, error) {
	if strings.TrimSpace(text) == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	if err == nil {
		if _, e := dec.Token(); !errors.Is(e, io.EOF) {
			err = fmt.Errorf("unexpected data after the document")
		}
	}
	if err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) {
			return nil, fmt.Errorf("line %d: %s", 1+strings.Count(text[:min(int(se.Offset), len(text))], "\n"), se.Error())
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("line %d: the document ends too early", 1+strings.Count(text, "\n"))
		}
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("a policy is a JSON object")
	}
	return m, nil
}

// canonical is the document's JSON: keys sorted, indented.
func canonical(doc map[string]any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc) // decoded JSON always encodes
	return strings.TrimSuffix(b.String(), "\n")
}

// The fields the form shows, by object.
var (
	topFields        = []string{"destinations", "completion", "on_satisfied", "verify", "overwrite", "deadline", "retry"}
	destFields       = []string{"endpoint", "path"}
	completionFields = []string{"min_copies", "spread"}
	statementFields  = []string{"level", "min_distinct"}
	retryFields      = []string{"initial", "max_interval"}
)

// formOf is the form of doc and the fields it cannot show; an error when a
// field it shows has a type it cannot.
func formOf(doc map[string]any) (policyForm, []string, error) {
	var p policyForm
	var unknown []string
	extra := func(prefix string, m map[string]any, known []string) {
		for k := range m {
			if !slices.Contains(known, k) {
				unknown = append(unknown, prefix+k)
			}
		}
	}
	extra("", doc, topFields)
	dests, err := objects(doc, "destinations")
	if err != nil {
		return p, nil, err
	}
	for i, d := range dests {
		extra(fmt.Sprintf("destinations[%d].", i), d, destFields)
		var r destRow
		if r.Endpoint, err = str(d, "endpoint", "destinations[].endpoint"); err != nil {
			return p, nil, err
		}
		if r.Path, err = str(d, "path", "destinations[].path"); err != nil {
			return p, nil, err
		}
		p.Destinations = append(p.Destinations, r)
	}
	completion, err := object(doc, "completion")
	if err != nil {
		return p, nil, err
	}
	extra("completion.", completion, completionFields)
	if p.MinCopies, err = number(completion, "min_copies", "completion.min_copies"); err != nil {
		return p, nil, err
	}
	spread, err := objects(completion, "spread")
	if err != nil {
		return p, nil, err
	}
	for i, s := range spread {
		extra(fmt.Sprintf("completion.spread[%d].", i), s, statementFields)
		var r spreadRow
		if r.Level, err = str(s, "level", "completion.spread[].level"); err != nil {
			return p, nil, err
		}
		if r.MinDistinct, err = number(s, "min_distinct", "completion.spread[].min_distinct"); err != nil {
			return p, nil, err
		}
		p.Spread = append(p.Spread, r)
	}
	for k, to := range map[string]*string{"on_satisfied": &p.OnSatisfied, "verify": &p.Verify, "overwrite": &p.Overwrite, "deadline": &p.Deadline} {
		if *to, err = str(doc, k, k); err != nil {
			return p, nil, err
		}
	}
	retry, err := object(doc, "retry")
	if err != nil {
		return p, nil, err
	}
	extra("retry.", retry, retryFields)
	if p.RetryInitial, err = str(retry, "initial", "retry.initial"); err != nil {
		return p, nil, err
	}
	if p.RetryMax, err = str(retry, "max_interval", "retry.max_interval"); err != nil {
		return p, nil, err
	}
	slices.Sort(unknown)
	return p, unknown, nil
}

func notA(field, what string) error {
	return fmt.Errorf("the form cannot show %s, which is not %s: edit it in Advanced", field, what)
}

func object(m map[string]any, k string) (map[string]any, error) {
	v, ok := m[k]
	if !ok || v == nil {
		return nil, nil
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, notA(k, "an object")
	}
	return o, nil
}

func objects(m map[string]any, k string) ([]map[string]any, error) {
	v, ok := m[k]
	if !ok || v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, notA(k, "a list")
	}
	var out []map[string]any
	for _, e := range list {
		o, ok := e.(map[string]any)
		if !ok {
			return nil, notA(k, "a list of objects")
		}
		out = append(out, o)
	}
	return out, nil
}

func str(m map[string]any, k, field string) (string, error) {
	v, ok := m[k]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", notA(field, "a string")
	}
	return s, nil
}

func number(m map[string]any, k, field string) (string, error) {
	v, ok := m[k]
	if !ok || v == nil {
		return "", nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return "", notA(field, "a number")
	}
	return n.String(), nil
}

// applyForm is base with the form's fields set from p, the others kept;
// a field cleared is removed. A value the form refuses is the field's
// error, and the field keeps base's value.
func applyForm(base map[string]any, p policyForm) (map[string]any, map[string]string) {
	doc := maps.Clone(base)
	errs := map[string]string{}
	set := func(m map[string]any, k, v string) {
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	setInt := func(m map[string]any, k, v, field string) {
		if v == "" {
			delete(m, k)
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			errs[field] = "a whole number"
			return
		}
		m[k] = json.Number(strconv.Itoa(n))
	}
	// rows: the ones not left empty, each over base's object at its index
	oldDests, _ := objects(base, "destinations")
	var dests []any
	for i, r := range p.Destinations {
		if r == (destRow{}) {
			continue
		}
		d := map[string]any{}
		if i < len(oldDests) {
			d = maps.Clone(oldDests[i])
		}
		set(d, "endpoint", r.Endpoint)
		set(d, "path", r.Path)
		dests = append(dests, d)
	}
	if _, had := base["destinations"]; had || len(dests) > 0 {
		doc["destinations"] = orEmpty(dests)
	}
	oldCompletion, _ := object(base, "completion")
	completion := maps.Clone(oldCompletion)
	if completion == nil {
		completion = map[string]any{}
	}
	setInt(completion, "min_copies", p.MinCopies, "min_copies")
	oldSpread, _ := objects(oldCompletion, "spread")
	var spread []any
	for i, r := range p.Spread {
		if r == (spreadRow{}) {
			continue
		}
		s := map[string]any{}
		if i < len(oldSpread) {
			s = maps.Clone(oldSpread[i])
		}
		set(s, "level", r.Level)
		setInt(s, "min_distinct", r.MinDistinct, fmt.Sprintf("spread.%d.min_distinct", i))
		spread = append(spread, s)
	}
	switch old, had := oldCompletion["spread"]; {
	case len(spread) > 0:
		completion["spread"] = spread
	case had && isEmptyList(old):
	default:
		delete(completion, "spread")
	}
	if _, had := base["completion"]; had || len(completion) > 0 {
		doc["completion"] = completion
	}
	set(doc, "on_satisfied", p.OnSatisfied)
	set(doc, "verify", p.Verify)
	set(doc, "overwrite", p.Overwrite)
	set(doc, "deadline", p.Deadline)
	oldRetry, _ := object(base, "retry")
	retry := maps.Clone(oldRetry)
	if retry == nil {
		retry = map[string]any{}
	}
	set(retry, "initial", p.RetryInitial)
	set(retry, "max_interval", p.RetryMax)
	if _, had := base["retry"]; had && oldRetry != nil || len(retry) > 0 {
		doc["retry"] = retry
	} else {
		delete(doc, "retry")
	}
	if len(errs) == 0 {
		errs = nil
	}
	return doc, errs
}

func orEmpty(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}

func isEmptyList(v any) bool {
	l, ok := v.([]any)
	return ok && len(l) == 0
}
