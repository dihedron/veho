//go:build integration

package engine

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/dbos-inc/dbos-transact-golang/dbos"
)

// OCI-T9 (veho-oci.md §3.1, §6.2): a source's format and options are
// checked at submission, recorded with the job, and shown.
func TestSubmitSourceOptions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.fileEndpoint(t, "files", "file", "lab-a")
	f.fileEndpoint(t, "reg", "ocisink", "lab-a")
	f.fileEndpoint(t, "d", "file", "lab-b")
	pol := []byte(`{"destinations": [{"endpoint": "d", "path": "x"}]}`)
	submit := func(src, format string, o SourceOptions) (JobStatus, error) {
		id, _, err := f.e.Submit(ctx, f.tenant, Request{CreatedBy: "key:test", SourceEndpoint: src, SourcePath: "r:1", Policy: pol,
			SourceFormat: format, SourceOptions: o})
		if err != nil {
			return JobStatus{}, err
		}
		if err := dbos.CancelWorkflow(f.e.dbos, JobWorkflowID(id)); err != nil {
			t.Fatal(err)
		}
		return f.e.Status(ctx, f.tenant, id)
	}
	for name, c := range map[string]struct {
		src, format string
		o           SourceOptions
	}{
		"options on a file source":  {"files", "", SourceOptions{Platforms: []string{"linux/amd64"}}},
		"ref_name without a layout": {"reg", "", SourceOptions{RefName: "v1"}},
		"a bad platform":            {"reg", "", SourceOptions{Platforms: []string{"linux"}}},
		"bad referrers":             {"reg", "", SourceOptions{Referrers: "some"}},
		"an unknown format":         {"files", "tar", SourceOptions{}},
	} {
		if _, err := submit(c.src, c.format, c.o); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	s, err := submit("reg", "", SourceOptions{Platforms: []string{"linux/amd64", "linux/arm64/v8"}, Referrers: "none"})
	if err != nil || !slices.Equal(s.SourceOptions.Platforms, []string{"linux/amd64", "linux/arm64/v8"}) || s.SourceOptions.Referrers != "none" {
		t.Errorf("an OCI source's options: %+v, %v", s.SourceOptions, err)
	}
	if _, err := submit("files", "", SourceOptions{}); err != nil {
		t.Errorf("no options: %v", err)
	}
}
