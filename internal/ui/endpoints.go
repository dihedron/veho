package ui

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

// configField is a field of an endpoint's configuration form, from a
// property of its driver's schema.
type configField struct {
	Name, Description string
	// Kind: string, integer, number, bool, enum, lines (a list of
	// strings, one a line) or json (anything else, as JSON).
	Kind     string
	Options  []string // an enum's
	Required bool
	Value    string // the configuration's, as text
}

// configFields are the form's fields for schema's properties, filled from
// cfg: the required ones first, then by name.
func configFields(schema, cfg map[string]any) []configField {
	props, _ := schema["properties"].(map[string]any)
	required := map[string]bool{}
	if r, ok := schema["required"].([]any); ok {
		for _, n := range r {
			if s, ok := n.(string); ok {
				required[s] = true
			}
		}
	}
	var out []configField
	for name, p := range props {
		prop, _ := p.(map[string]any)
		f := configField{Name: name, Required: required[name], Kind: "json"}
		f.Description, _ = prop["description"].(string)
		items, _ := prop["items"].(map[string]any)
		switch enum, _ := prop["enum"].([]any); {
		case len(enum) > 0:
			f.Kind = "enum"
			for _, e := range enum {
				f.Options = append(f.Options, fmt.Sprint(e))
			}
		case prop["type"] == "string", prop["type"] == "integer", prop["type"] == "number":
			f.Kind = prop["type"].(string)
		case prop["type"] == "boolean":
			f.Kind = "bool"
		case prop["type"] == "array" && items["type"] == "string":
			f.Kind = "lines"
		}
		if v, ok := cfg[name]; ok && v != nil {
			f.Value = text(f.Kind, v)
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b configField) int {
		if a.Required != b.Required {
			if a.Required {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

// text is a configuration's value v in a field of kind.
func text(kind string, v any) string {
	switch kind {
	case "string", "enum":
		if s, ok := v.(string); ok {
			return s
		}
	case "integer", "number":
		if n, ok := v.(float64); ok {
			return strconv.FormatFloat(n, 'f', -1, 64)
		}
	case "bool":
		if b, ok := v.(bool); ok {
			return strconv.FormatBool(b)
		}
	case "lines":
		if l, ok := v.([]any); ok {
			var s []string
			for _, e := range l {
				s = append(s, fmt.Sprint(e))
			}
			return strings.Join(s, "\n")
		}
	}
	b, _ := json.Marshal(v) // a value of another type: as JSON, which the driver's schema refuses
	return string(b)
}

// configFrom is the configuration the form f posts for fields; an empty
// field is left out. Its error is for the person.
func configFrom(fields []configField, f url.Values) (map[string]any, error) {
	cfg := map[string]any{}
	for _, fd := range fields {
		raw := f.Get("c." + fd.Name)
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		switch fd.Kind {
		case "string":
			cfg[fd.Name] = raw
		case "enum":
			if !slices.Contains(fd.Options, v) {
				return nil, refusal(fd.Name + " is one of " + strings.Join(fd.Options, ", ") + ".")
			}
			cfg[fd.Name] = v
		case "integer":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, refusal(fd.Name + " is a whole number.")
			}
			cfg[fd.Name] = float64(n)
		case "number":
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil, refusal(fd.Name + " is a number.")
			}
			cfg[fd.Name] = n
		case "bool":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, refusal(fd.Name + " is true or false.")
			}
			cfg[fd.Name] = b
		case "lines":
			var l []any
			for line := range strings.Lines(raw) {
				if line = strings.TrimSpace(line); line != "" {
					l = append(l, line)
				}
			}
			cfg[fd.Name] = l
		default:
			var j any
			if err := json.Unmarshal([]byte(v), &j); err != nil {
				return nil, refusal(fd.Name + " is not valid JSON: " + err.Error())
			}
			cfg[fd.Name] = j
		}
	}
	return cfg, nil
}

// drivers are the node's drivers' schemas, by name.
func (s *Server) drivers(r *http.Request) (map[string]map[string]any, []string, error) {
	list, err := vehov1.NewEndpointServiceClient(s.conn).ListDrivers(call(r, current(r)), &vehov1.ListDriversRequest{})
	if err != nil {
		return nil, nil, err
	}
	out := map[string]map[string]any{}
	var names []string
	for _, d := range list.GetDrivers() {
		out[d.GetName()] = d.GetConfigSchema().AsMap()
		names = append(names, d.GetName())
	}
	return out, names, nil
}

type endpointRow struct {
	Endpoint *vehov1.Endpoint
	Check    string // the last network check's problem, or "ok"; "" unknown
}

type endpointsPage struct {
	Admin     bool
	Endpoints []endpointRow
}

// endpoints is GET /ui/endpoints: the tenant's endpoints; an admin sees
// their last network checks (NC-5).
func (s *Server) endpoints(w http.ResponseWriter, r *http.Request) {
	ctx := call(r, current(r))
	ec := vehov1.NewEndpointServiceClient(s.conn)
	list, err := ec.ListEndpoints(ctx, &vehov1.ListEndpointsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Endpoints", "/ui/endpoints")
	ep := endpointsPage{Admin: p.Role == "admin"}
	for _, e := range list.GetEndpoints() {
		row := endpointRow{Endpoint: e}
		if ep.Admin {
			checks, err := ec.ListEndpointChecks(ctx, &vehov1.EndpointName{Name: e.GetName()})
			if err != nil {
				s.apiError(w, r, err)
				return
			}
			if len(checks.GetChecks()) > 0 {
				row.Check = cmp.Or(checkProblem(checks.GetChecks()), "ok")
			}
		}
		ep.Endpoints = append(ep.Endpoints, row)
	}
	p.Content = ep
	s.page(w, r, http.StatusOK, "endpoints", p)
}

type endpointPage struct {
	Admin    bool
	Endpoint *vehov1.Endpoint
	Config   string // as JSON
	Checks   []*vehov1.EndpointCheck
}

// endpoint is GET /ui/endpoints/{name}: its configuration, and for an
// admin its checks and actions.
func (s *Server) endpoint(w http.ResponseWriter, r *http.Request) {
	ctx, name := call(r, current(r)), r.PathValue("name")
	ec := vehov1.NewEndpointServiceClient(s.conn)
	e, err := ec.GetEndpoint(ctx, &vehov1.EndpointName{Name: name})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Endpoint "+name, "/ui/endpoints")
	cfg, _ := json.MarshalIndent(e.GetConfig().AsMap(), "", "  ")
	ep := endpointPage{Admin: p.Role == "admin", Endpoint: e, Config: string(cfg)}
	if ep.Admin {
		checks, err := ec.ListEndpointChecks(ctx, &vehov1.EndpointName{Name: name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		ep.Checks = checks.GetChecks()[:min(3, len(checks.GetChecks()))]
	}
	p.Content = ep
	s.page(w, r, http.StatusOK, "endpoint", p)
}

type endpointForm struct {
	Name, Driver, Location, CredentialRef string
	New                                   bool
	Drivers                               []string
	Fields                                []configField
}

// endpointEdit is GET /ui/endpoints/new[?driver=d] and
// /ui/endpoints/{name}/edit: the form, its configuration's fields from the
// driver's schema.
func (s *Server) endpointEdit(w http.ResponseWriter, r *http.Request) {
	schemas, names, err := s.drivers(r)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	f := endpointForm{Name: r.PathValue("name"), Drivers: names, New: r.PathValue("name") == ""}
	cfg := map[string]any{}
	if f.New {
		f.Driver = r.URL.Query().Get("driver")
	} else {
		e, err := vehov1.NewEndpointServiceClient(s.conn).GetEndpoint(call(r, current(r)), &vehov1.EndpointName{Name: f.Name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		f.Driver, f.Location, f.CredentialRef, cfg = e.GetDriver(), e.GetLocation(), e.GetCredentialRef(), e.GetConfig().AsMap()
	}
	if schema, ok := schemas[f.Driver]; ok {
		f.Fields = configFields(schema, cfg)
	} else if !f.New {
		s.message(w, r, http.StatusConflict, "Endpoint", "This node has no driver "+f.Driver+".")
		return
	}
	title := "New endpoint"
	if !f.New {
		title = "Endpoint " + f.Name
	}
	p := s.frame(r, title, "/ui/endpoints")
	p.Content = f
	s.page(w, r, http.StatusOK, "endpoint-edit", p)
}

// endpointSave is POST /ui/endpoints (create) and /ui/endpoints/{name}
// (update): sensitive, so the API may ask for a step-up first.
func (s *Server) endpointSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Endpoint", "The form cannot be read.")
		return
	}
	f := r.PostForm
	ctx, name, update := call(r, current(r)), r.PathValue("name"), r.PathValue("name") != ""
	ec := vehov1.NewEndpointServiceClient(s.conn)
	e := &vehov1.Endpoint{Name: strings.TrimSpace(f.Get("name")), Driver: f.Get("driver"), Location: strings.TrimSpace(f.Get("location")),
		CredentialRef: strings.TrimSpace(f.Get("credential_ref"))}
	if update {
		old, err := ec.GetEndpoint(ctx, &vehov1.EndpointName{Name: name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		e.Name, e.Driver = old.GetName(), old.GetDriver()
	}
	schemas, _, err := s.drivers(r)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	schema, ok := schemas[e.Driver]
	if e.Name == "" || !ok {
		s.message(w, r, http.StatusUnprocessableEntity, "Endpoint", "Give the endpoint a name and choose its driver.")
		return
	}
	cfg, err := configFrom(configFields(schema, nil), f)
	if err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Endpoint", err.Error())
		return
	}
	if e.Config, err = structpb.NewStruct(cfg); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Endpoint", "The configuration cannot be read: "+err.Error())
		return
	}
	if update {
		_, err = ec.UpdateEndpoint(ctx, e)
	} else {
		_, err = ec.CreateEndpoint(ctx, e)
	}
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/endpoints/"+url.PathEscape(e.Name))
}

// endpointTest is POST /ui/endpoints/{name}/test: the probe's outcome, in
// place.
func (s *Server) endpointTest(w http.ResponseWriter, r *http.Request) {
	res, err := vehov1.NewEndpointServiceClient(s.conn).TestEndpoint(call(r, current(r)), &vehov1.EndpointName{Name: r.PathValue("name")})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	s.fragment(w, r, http.StatusOK, "endpoint-test", res)
}

// endpointCheck is POST /ui/endpoints/{name}/check: a network check
// started, then the endpoint's page, which lists it.
func (s *Server) endpointCheck(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, err := vehov1.NewEndpointServiceClient(s.conn).CheckEndpoint(call(r, current(r)), &vehov1.EndpointName{Name: name}); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/endpoints/"+url.PathEscape(name))
}
