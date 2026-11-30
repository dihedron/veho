package ui

import (
	"net/http"
	"strings"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
)

// secretsPage is GET /ui/secrets: the tenant's secrets, never their values
// (SEC-9), and the form to set one.
func (s *Server) secretsPage(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewSecretServiceClient(s.conn).ListSecrets(call(r, current(r)), &vehov1.ListSecretsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Secrets", "/ui/secrets")
	p.Content = list.GetSecrets()
	s.page(w, r, http.StatusOK, "secrets", p)
}

// secretPut is POST /ui/secrets: a secret set, or replaced by a new
// version. The value is the form's as typed, but for the browser's CRLF.
func (s *Server) secretPut(w http.ResponseWriter, r *http.Request) {
	name, value := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("value")
	if name == "" || value == "" {
		s.message(w, r, http.StatusUnprocessableEntity, "Secrets", "Give the secret a name and a value.")
		return
	}
	v := []byte(strings.ReplaceAll(value, "\r\n", "\n"))
	defer clear(v)
	if _, err := vehov1.NewSecretServiceClient(s.conn).PutSecret(call(r, current(r)), &vehov1.PutSecretRequest{Name: name, Value: v}); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/secrets")
}

// secretDelete is POST /ui/secrets/{name}/delete.
func (s *Server) secretDelete(w http.ResponseWriter, r *http.Request) {
	if _, err := vehov1.NewSecretServiceClient(s.conn).DeleteSecret(call(r, current(r)), &vehov1.SecretName{Name: r.PathValue("name")}); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/secrets")
}
