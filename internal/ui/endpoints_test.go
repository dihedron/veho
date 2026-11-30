package ui

import (
	"encoding/json"
	"net/url"
	"reflect"
	"testing"
)

// a schema with every kind of field the drivers' schemas use
const testSchema = `{"type": "object", "required": ["region", "bucket"], "additionalProperties": false, "properties": {
	"region": {"type": "string", "minLength": 1, "description": "the region"},
	"bucket": {"type": "string"},
	"path_style": {"type": "boolean"},
	"upload": {"enum": ["put", "glance-direct"], "default": "put"},
	"parts": {"type": "integer"},
	"ratio": {"type": "number"},
	"stores": {"type": "array", "items": {"type": "string"}},
	"properties": {"type": "object", "additionalProperties": {"type": "string"}},
	"auth": {"$ref": "#/$defs/auth"}}}`

func schemaOf(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The form of a driver's configuration: a field per property, by kind,
// filled from a configuration, and the configuration it posts back.
func TestConfigFields(t *testing.T) {
	cfg := map[string]any{"region": "eu", "bucket": "b", "path_style": true, "upload": "put", "parts": float64(4), "ratio": 0.5,
		"stores": []any{"a", "b"}, "properties": map[string]any{"k": "v"}, "auth": map[string]any{"user": "u"}}
	fields := configFields(schemaOf(t, testSchema), cfg)
	kinds := map[string]string{}
	values := url.Values{}
	for _, f := range fields {
		kinds[f.Name] = f.Kind
		values.Set("c."+f.Name, f.Value)
	}
	want := map[string]string{"region": "string", "bucket": "string", "path_style": "bool", "upload": "enum", "parts": "integer", "ratio": "number",
		"stores": "lines", "properties": "json", "auth": "json"}
	if !reflect.DeepEqual(kinds, want) {
		t.Errorf("kinds %v, want %v", kinds, want)
	}
	if fields[0].Name != "bucket" || !fields[0].Required || fields[1].Name != "region" || fields[1].Description != "the region" {
		t.Errorf("the required fields first, by name: %+v", fields[:2])
	}
	back, err := configFrom(fields, values)
	if err != nil || !reflect.DeepEqual(back, cfg) {
		t.Errorf("round trip: %v\n%v\nwant\n%v", err, back, cfg)
	}
	// an empty field is left out; a wrong value is refused
	values.Set("c.ratio", "")
	values.Set("c.path_style", "")
	if back, _ := configFrom(fields, values); back["ratio"] != nil || back["path_style"] != nil {
		t.Errorf("empty fields kept: %v", back)
	}
	for k, v := range map[string]string{"c.parts": "four", "c.ratio": "x", "c.path_style": "maybe", "c.properties": "{", "c.upload": "ftp"} {
		bad := url.Values{}
		for kk, vv := range values {
			bad[kk] = vv
		}
		bad.Set(k, v)
		if _, err := configFrom(fields, bad); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
