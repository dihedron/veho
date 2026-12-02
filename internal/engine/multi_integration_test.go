//go:build integration

package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/dbos-inc/dbos-transact-golang/dbos"
	"github.com/dihedron/veho/internal/store"
	"github.com/dihedron/veho/pkg/plugin"
	"github.com/dihedron/veho/pkg/plugin/file"
	"github.com/jackc/pgx/v5"
)

// sets is file with what the tests of veho-multi-object.md need: the
// source's items decorated (phases, media types, digests), the destination's
// sha256 checksums, a hook before each Begin, and a record of the reads,
// the commits and the uploads open at once.
type sets struct {
	plugin.Driver
	name, keys string

	mu       sync.Mutex
	decorate func(*plugin.Item)
	extra    []plugin.Item         // added to each expansion
	checksum func(key string) bool // Stat reports the content's sha256
	begin    func(key string) error
	reads    map[string]int
	commits  map[string][]time.Time
	open     int
	peak     int
}

func newSets(name, keys string) *sets {
	return &sets{Driver: file.New(), name: name, keys: keys, reads: map[string]int{}, commits: map[string][]time.Time{}}
}

func (s *sets) Name() string { return s.name }

func (s *sets) Capabilities() plugin.Capabilities {
	c := s.Driver.Capabilities()
	c.Keys = s.keys
	return c
}

func (s *sets) Open(ctx context.Context, cfg plugin.Config, creds plugin.Credentials) (plugin.Client, error) {
	c, err := s.Driver.Open(ctx, cfg, creds)
	return setsClient{Client: c, s: s}, err
}

func (s *sets) set(fn func(s *sets)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

// committed is when the objects named by key were committed.
func (s *sets) committed(key string) []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.commits[key])
}

func (s *sets) read(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads[key]
}

type setsClient struct {
	plugin.Client
	s *sets
}

func (c setsClient) Expand(ctx context.Context, ref plugin.Ref, opts plugin.ExpandOptions) (plugin.Expansion, error) {
	ex, err := c.Client.(plugin.Expander).Expand(ctx, ref, opts)
	c.s.mu.Lock()
	decorate, extra := c.s.decorate, c.s.extra
	c.s.mu.Unlock()
	if err == nil {
		ex.Items = append(ex.Items, extra...)
	}
	for i := range ex.Items {
		if decorate != nil {
			decorate(&ex.Items[i])
		}
	}
	return ex, err
}

func (c setsClient) ReadRange(ctx context.Context, ref plugin.Ref, off, length int64, ifVersion string) (io.ReadCloser, error) {
	c.s.mu.Lock()
	c.s.reads[ref.Key]++
	c.s.mu.Unlock()
	return c.Client.ReadRange(ctx, ref, off, length, ifVersion)
}

func (c setsClient) Stat(ctx context.Context, ref plugin.Ref) (plugin.ObjectInfo, error) {
	info, err := c.Client.Stat(ctx, ref)
	c.s.mu.Lock()
	checksum := c.s.checksum
	c.s.mu.Unlock()
	if err != nil || checksum == nil || !checksum(ref.Key) {
		return info, err
	}
	r, err := c.Client.ReadRange(ctx, ref, 0, info.Size, "")
	if err != nil {
		return info, err
	}
	defer func() { _ = r.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return info, err
	}
	info.Checksums = map[string]string{"sha256": hex.EncodeToString(h.Sum(nil))}
	return info, nil
}

func (c setsClient) Begin(ctx context.Context, ref plugin.Ref, info plugin.ObjectInfo, opts plugin.PutOptions) (plugin.Upload, error) {
	c.s.mu.Lock()
	begin := c.s.begin
	c.s.mu.Unlock()
	if begin != nil {
		if err := begin(ref.Key); err != nil {
			return nil, err
		}
	}
	u, err := c.Client.Begin(ctx, ref, info, opts)
	if err != nil {
		return nil, err
	}
	c.s.mu.Lock()
	c.s.open++
	c.s.peak = max(c.s.peak, c.s.open)
	c.s.mu.Unlock()
	return setsUpload{Upload: u, s: c.s, key: ref.Key}, nil
}

func (c setsClient) Resume(ctx context.Context, ref plugin.Ref, token []byte) (plugin.Upload, error) {
	u, err := c.Client.Resume(ctx, ref, token)
	return setsUpload{Upload: u, s: c.s, key: ref.Key}, err
}

type setsUpload struct {
	plugin.Upload
	s   *sets
	key string
}

func (u setsUpload) Commit(ctx context.Context, parts []plugin.PartResult) (plugin.ObjectInfo, error) {
	info, err := u.Upload.Commit(ctx, parts)
	if err == nil {
		u.s.mu.Lock()
		if len(u.s.commits[u.key]) == 0 {
			u.s.open--
		}
		u.s.commits[u.key] = append(u.s.commits[u.key], time.Now())
		u.s.mu.Unlock()
	}
	return info, err
}

// tree writes files of the given sizes under dir and returns their bytes.
func tree(t *testing.T, dir string, files map[string]int) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for name, n := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		data := make([]byte, n)
		_, _ = rand.Read(data)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		out[name] = data
	}
	return out
}

// submitSet submits a job of the policy from source's path.
func (f fixture) submitSet(t *testing.T, path, pol string) uuid.UUID {
	t.Helper()
	id, _, err := f.e.Submit(context.Background(), f.tenant, Request{CreatedBy: "key:test", SourceEndpoint: "source", SourcePath: path, Policy: []byte(pol)})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// setTransfer is a transfer of a job of many objects.
type setTransfer struct {
	Dest, Key, State, Skipped string
	Attempt                   int
	BytesDone                 int64
}

func (f fixture) setTransfers(t *testing.T, job uuid.UUID) []setTransfer {
	t.Helper()
	ctx := context.Background()
	var out []setTransfer
	if err := store.InTenant(ctx, f.api, f.tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select e.name, o.key, t.state, t.skipped, t.attempt, t.bytes_done from veho.transfers t
			join veho.endpoints e on e.id = t.destination_endpoint_id join veho.job_objects o on o.job_id = t.job_id and o.object_no = t.object_no
			where t.job_id = $1 order by t.dest_no, t.object_no`, job)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[setTransfer])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f fixture) destState(t *testing.T, job uuid.UUID, dest int) string {
	t.Helper()
	ctx := context.Background()
	var state string
	if err := store.InTenant(ctx, f.api, f.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select state from veho.job_destinations where job_id = $1 and dest_no = $2", job, dest).Scan(&state)
	}); err != nil {
		t.Fatal(err)
	}
	return state
}

// phaseOf is the phase of the keys "<phase>/<name>".
func phaseOf(it *plugin.Item) { it.Phase = int(it.Key[0] - '0') }

const fastRetry = `"retry": {"initial": "100ms", "max_interval": "400ms"}`

// MO-T2, MO-T5: phases in order at each destination, the window bounding
// the uploads open at once; a destination failing in phase 0 never starts
// phase 1 while the other one goes on to the end.
func TestJobPhases(t *testing.T) {
	f := setup(t)
	f.e.cfg.Engine.JobWindow = 3
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	f.fileEndpoint(t, "a", "sets", "lab-a")
	f.fileEndpoint(t, "b", "sets", "lab-b")
	tree(t, src, map[string]int{"set/0/a": 1 << 10, "set/0/b": 1 << 10, "set/0/c": 0, "set/1/d": 1 << 10, "set/1/e": 1, "set/2/f": 1 << 10})
	f.sets.set(func(s *sets) {
		s.decorate = phaseOf
		s.begin = func(key string) error {
			switch key {
			case "bad/0/a":
				return plugin.Wrapf(plugin.Permanent, "refused")
			case "ok/0/c": // slow: the next phase must still wait
				time.Sleep(time.Second)
			}
			return nil
		}
	})
	f.launch(t)
	job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "a", "path": "ok"}, {"endpoint": "b", "path": "bad"}],
		"completion": {"min_copies": 1}, `+fastRetry+`}`)
	s := f.wait(t, job, isSettled)
	if s.Copies != 1 {
		t.Fatalf("job: %+v", s)
	}
	if st := f.destState(t, job, 0); st != "SUCCEEDED" {
		t.Errorf("destination a: %s", st)
	}
	if st := f.destState(t, job, 1); st != "FAILED" {
		t.Errorf("destination b: %s", st)
	}
	// at a, every write of a phase before any of the next
	byPhase := map[int][]time.Time{}
	for _, k := range []string{"0/a", "0/b", "0/c", "1/d", "1/e", "2/f"} {
		ts := f.sets.committed("ok/" + k)
		if len(ts) != 1 {
			t.Fatalf("ok/%s committed %d times", k, len(ts))
		}
		byPhase[int(k[0]-'0')] = append(byPhase[int(k[0]-'0')], ts[0])
	}
	for p := range 2 {
		if slices.MaxFunc(byPhase[p], time.Time.Compare).After(slices.MinFunc(byPhase[p+1], time.Time.Compare)) {
			t.Errorf("phase %d written after phase %d began: %v", p, p+1, byPhase)
		}
	}
	for _, k := range []string{"1/d", "1/e", "2/f"} {
		if ts := f.sets.committed("bad/" + k); len(ts) > 0 {
			t.Errorf("bad/%s written after the destination failed", k)
		}
	}
	for _, tr := range f.setTransfers(t, job) {
		if tr.Dest == "b" && tr.Key[0] != '0' && tr.State != "CANCELLED" {
			t.Errorf("a later phase at the failed destination: %+v", tr)
		}
	}
	f.sets.mu.Lock()
	defer f.sets.mu.Unlock()
	if f.sets.peak > 3 {
		t.Errorf("%d uploads open at once, the window is 3", f.sets.peak)
	}
}

// MO-T6: an object present by checksum or by content-addressed name and
// size is not read and is recorded skipped: content, whatever the
// overwrite policy; the overwrite policy's skip is recorded skipped:
// overwrite; what veho wrote is exactly the transfers not skipped.
func TestJobSkip(t *testing.T) {
	f := setup(t)
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	dst := f.fileEndpoint(t, "d", "sets", "lab-b")
	y := make([]byte, 2<<10)
	_, _ = rand.Read(y)
	sum := sha256.Sum256(y)
	blob := "blobs/sha256/" + hex.EncodeToString(sum[:])
	data := tree(t, src, map[string]int{"set/x": 1 << 10, "set/w": 1 << 10, "one": 100})
	if err := os.MkdirAll(filepath.Join(src, "set", "blobs", "sha256"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "set", filepath.FromSlash(blob)), y, 0o600); err != nil {
		t.Fatal(err)
	}
	data["set/"+blob] = y
	// at the destination: x by its content, the blob by its name and size
	// (the same size, other bytes: R-21), one under the overwrite policy
	other := make([]byte, len(y))
	_, _ = rand.Read(other)
	for name, b := range map[string][]byte{"copy/x": data["set/x"], "copy/" + blob: other, "single/one": make([]byte, 100)} {
		p := filepath.Join(dst, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.sets.set(func(s *sets) {
		s.decorate = func(it *plugin.Item) {
			sum := sha256.Sum256(data["set/"+it.Key])
			it.SHA256 = hex.EncodeToString(sum[:])
		}
		s.checksum = func(key string) bool { return key == "copy/x" }
	})
	f.launch(t)
	job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}], "overwrite": "fail"}`)
	if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("job: %+v", s)
	}
	for _, k := range []string{"set/x", "set/" + blob} {
		if n := f.sets.read(k); n != 0 {
			t.Errorf("%s read %d times", k, n)
		}
	}
	want := map[string]string{"x": "content", blob: "content", "w": ""}
	for _, tr := range f.setTransfers(t, job) {
		if tr.State != "SUCCEEDED" || tr.Skipped != want[tr.Key] || (tr.Skipped != "" && tr.BytesDone != 0) {
			t.Errorf("%+v, want skipped %q", tr, want[tr.Key])
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "copy", "w")); string(got) != string(data["set/w"]) {
		t.Error("w not written")
	}
	written := true
	if trs, _, err := f.e.ListTransfers(context.Background(), f.tenant, job, TransferFilter{Written: &written}); err != nil || len(trs) != 1 || trs[0].Object != "w" {
		t.Errorf("written: %+v, %v", trs, err)
	}
	f.sets.set(func(s *sets) { s.decorate = nil })
	job = f.submitSet(t, "one", `{"destinations": [{"endpoint": "d", "path": "single/one"}], "overwrite": "skip"}`)
	if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("job: %+v", s)
	}
	if trs := f.setTransfers(t, job); len(trs) != 1 || trs[0].Skipped != "overwrite" {
		t.Errorf("overwrite skip: %+v", trs)
	}
}

// MO-T7: a retry after one object failed runs only the failed and
// cancelled transfers, the later phase included.
func TestJobRetrySet(t *testing.T) {
	f := setup(t)
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	f.fileEndpoint(t, "d", "sets", "lab-b")
	tree(t, src, map[string]int{"set/0/a": 10, "set/0/b": 10, "set/1/c": 10})
	var job atomic.Value // the job's ID, once submitted
	// 0/a succeeded, so not cancelled with the destination when 0/b fails
	// (a cancel after its commit unpublishes it, and the retry copies it
	// again: found by CI)
	succeeded := func(key string) bool {
		id, ok := job.Load().(uuid.UUID)
		if !ok {
			return false
		}
		var state string
		_ = store.InTenant(context.Background(), f.api, f.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `select t.state from veho.transfers t join veho.job_objects o
				on o.job_id = t.job_id and o.object_no = t.object_no where t.job_id = $1 and o.key = $2`, id, key).Scan(&state)
		})
		return state == "SUCCEEDED"
	}
	f.sets.set(func(s *sets) {
		s.decorate = phaseOf
		s.begin = func(key string) error {
			if key == "copy/0/b" {
				for deadline := time.Now().Add(30 * time.Second); !succeeded("0/a") && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				}
				return plugin.Wrapf(plugin.Permanent, "refused")
			}
			return nil
		}
	})
	f.launch(t)
	id := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}], `+fastRetry+`}`)
	job.Store(id)
	if s := f.wait(t, id, isSettled); s.State != "FAILED" {
		t.Fatalf("job: %+v", s)
	}
	if ts := f.sets.committed("copy/1/c"); len(ts) > 0 {
		t.Fatal("phase 1 written after phase 0 failed")
	}
	f.sets.set(func(s *sets) { s.begin = nil })
	if err := f.e.Retry(context.Background(), f.tenant, id); err != nil {
		t.Fatal(err)
	}
	if s := f.wait(t, id, func(s JobStatus) bool { return s.State == "SUCCEEDED" && s.SettledAt != nil }); s.Copies != 1 {
		t.Fatalf("after retry: %+v", s)
	}
	for k, n := range map[string]int{"copy/0/a": 1, "copy/0/b": 1, "copy/1/c": 1} {
		if got := len(f.sets.committed(k)); got != n {
			t.Errorf("%s committed %d times, want %d", k, got, n)
		}
	}
	for _, tr := range f.setTransfers(t, id) {
		if tr.Key == "0/a" && tr.Attempt != 1 {
			t.Errorf("the object that succeeded ran again: %+v", tr)
		}
	}
}

// MO-T8: each quota of a set fails the job with quota_exceeded, naming it.
func TestJobSetQuotas(t *testing.T) {
	f := setup(t)
	src := f.fileEndpoint(t, "source", "file", "lab-a")
	f.fileEndpoint(t, "a", "file", "lab-a")
	f.fileEndpoint(t, "b", "file", "lab-b")
	tree(t, src, map[string]int{"set/x": 11, "set/y": 11, "set/z": 11})
	f.launch(t)
	ctx := context.Background()
	// each limit is checked before the one of the previous case
	for _, c := range []struct {
		q    Quotas
		name string
	}{
		{Quotas{MaxObjectSize: 10}, "max_object_size"},
		{Quotas{MaxObjectSize: 10, MaxTransfersPerJob: 5}, "max_transfers_per_job"},
		{Quotas{MaxObjectSize: 10, MaxTransfersPerJob: 5, MaxObjectsPerJob: 2}, "max_objects_per_job"},
	} {
		if _, err := f.e.UpdateTenant(ctx, f.tenant, nil, &c.q); err != nil {
			t.Fatal(err)
		}
		job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "a", "path": "c"}, {"endpoint": "b", "path": "c"}], "completion": {"min_copies": 2}}`)
		s := f.wait(t, job, isSettled)
		if s.State != "FAILED" || !strings.Contains(string(s.LastError), "quota_exceeded: "+c.name) {
			t.Errorf("%s: %s %s", c.name, s.State, s.LastError)
		}
	}
	if _, err := f.e.UpdateTenant(ctx, f.tenant, nil, &Quotas{MaxObjectsPerJob: platformMaxObjects + 1}); !errors.Is(err, ErrInvalid) {
		t.Errorf("beyond the platform's cap: %v", err)
	}
}

// MO-T9: a cancel in the middle of phase 0 starts no later phase and leaves
// every transfer terminal.
func TestJobCancelSet(t *testing.T) {
	f := setup(t)
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	f.fileEndpoint(t, "d", "sets", "lab-b")
	tree(t, src, map[string]int{"set/0/a": 10, "set/0/b": 10, "set/1/c": 10})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.sets.set(func(s *sets) {
		s.decorate = phaseOf
		s.begin = func(key string) error {
			if key == "copy/0/a" {
				once.Do(func() { close(entered) })
				<-release
			}
			return nil
		}
	})
	f.launch(t)
	job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}]}`)
	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatal("no upload began")
	}
	if err := f.e.Cancel(context.Background(), f.tenant, job); err != nil {
		t.Fatal(err)
	}
	close(release)
	if s := f.wait(t, job, isSettled); s.State != "CANCELLED" {
		t.Fatalf("job: %+v", s)
	}
	if ts := f.sets.committed("copy/1/c"); len(ts) > 0 {
		t.Error("phase 1 written after the cancel")
	}
	for _, tr := range f.setTransfers(t, job) {
		if !slices.Contains(terminal, tr.State) {
			t.Errorf("open after the cancel: %+v", tr)
		}
	}
}

// MO-T10: a set to a destination of one object per path (Glance, a maven2
// repository) is refused at submission; items without a media type to an
// oci-keyed destination fail the job at resolve.
func TestJobSetCompatibility(t *testing.T) {
	f := setup(t)
	src := f.fileEndpoint(t, "source", "file", "lab-a")
	tree(t, src, map[string]int{"set/x": 10, "one": 10})
	f.endpoint(t, "g", "glance", "lab-b", map[string]any{"auth_url": "https://keystone.example.com/v3", "region": "r"}, "")
	f.endpoint(t, "m", "nexus", "lab-b", map[string]string{"url": "https://nexus.example.com/", "repository": "r", "format": "maven2"}, "")
	f.endpoint(t, "r", "nexus", "lab-b", map[string]string{"url": "https://nexus.example.com/", "repository": "r", "format": "raw"}, "")
	f.fileEndpoint(t, "o", "ocisink", "lab-b")
	ctx := context.Background()
	submit := func(path, dest string) (uuid.UUID, error) {
		id, _, err := f.e.Submit(ctx, f.tenant, Request{CreatedBy: "key:test", SourceEndpoint: "source", SourcePath: path,
			Policy: []byte(`{"destinations": [{"endpoint": "` + dest + `", "path": "p"}]}`)})
		if err == nil { // not run: only the submission is checked
			err = dbos.CancelWorkflow(f.e.dbos, JobWorkflowID(id))
		}
		return id, err
	}
	for _, dest := range []string{"g", "m"} {
		if _, err := submit("set/", dest); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), `"`+dest+`"`) {
			t.Errorf("a set to %s: %v", dest, err)
		}
	}
	for _, c := range [][2]string{{"one", "g"}, {"one", "m"}, {"set/", "r"}, {"set/", "o"}} {
		if _, err := submit(c[0], c[1]); err != nil {
			t.Errorf("%s to %s: %v", c[0], c[1], err)
		}
	}
	f.launch(t)
	job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "o", "path": "img"}]}`)
	if s := f.wait(t, job, isSettled); s.State != "FAILED" || !strings.Contains(string(s.LastError), "takes only OCI items") {
		t.Errorf("a file to a registry: %s %s", s.State, s.LastError)
	}
}

// MO-T2, the window refills as any transfer ends (found by AC-27): with a
// window of 2 and one slow object, every other object is written while the
// slow one is still in flight.
func TestJobWindowRefill(t *testing.T) {
	f := setup(t)
	f.e.cfg.Engine.JobWindow = 2
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	f.fileEndpoint(t, "d", "sets", "lab-b")
	files := map[string]int{"set/a": 10}
	for i := range 8 {
		files[fmt.Sprintf("set/f%d", i)] = 10
	}
	tree(t, src, files)
	fast := func() int {
		n := 0
		for i := range 8 {
			n += len(f.sets.committed(fmt.Sprintf("copy/f%d", i)))
		}
		return n
	}
	f.sets.set(func(s *sets) {
		s.begin = func(key string) error {
			if key != "copy/a" {
				return nil
			}
			// slow: in flight until the others are written, or 30 s
			for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
				if fast() == 8 {
					break
				}
			}
			return nil
		}
	})
	f.launch(t)
	job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}]}`)
	if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("job: %+v", s)
	}
	slow := f.sets.committed("copy/a")[0]
	for i := range 8 {
		if ts := f.sets.committed(fmt.Sprintf("copy/f%d", i)); len(ts) != 1 || ts[0].After(slow) {
			t.Errorf("f%d written after the slow object: the window waited for it", i)
		}
	}
}

// veho-oci.md §12: an object the expansion made is written from the job,
// never read from the source; one that is not its size fails the job.
func TestJobInline(t *testing.T) {
	f := setup(t)
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	dst := f.fileEndpoint(t, "d", "sets", "lab-b")
	tree(t, src, map[string]int{"set/a": 10})
	data := []byte(`{"schemaVersion":2}`)
	sum := sha256.Sum256(data)
	f.sets.set(func(s *sets) {
		s.extra = []plugin.Item{{Key: "index.json", Size: int64(len(data)), Phase: 1, SHA256: hex.EncodeToString(sum[:]), Data: data}}
	})
	f.launch(t)
	job := f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}]}`)
	if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("job: %+v", s)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "copy", "index.json")); err != nil || string(got) != string(data) {
		t.Errorf("index.json: %q, %v", got, err)
	}
	if n := f.sets.read("set/index.json"); n != 0 {
		t.Errorf("the inline object was read %d times from the source", n)
	}
	f.sets.set(func(s *sets) { s.extra[0].Size++ })
	job = f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "again"}]}`)
	if s := f.wait(t, job, isSettled); s.State != "FAILED" || !strings.Contains(string(s.LastError), "not its size or digest") {
		t.Errorf("a wrong size: %s %s", s.State, s.LastError)
	}
}

// deadTransfer runs a set of two objects to one destination with the
// transfer of copy/a held in its upload until kill ended its workflow
// without marking its row, then waits for the job's workflow to end, the job
// still RUNNING with the row COPYING; it returns the job and that transfer.
func deadTransfer(t *testing.T, f fixture, kill func(transfer uuid.UUID)) (job, dead uuid.UUID) {
	t.Helper()
	saved := recvWait
	recvWait = 2 * time.Second
	t.Cleanup(func() { recvWait = saved })
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	f.fileEndpoint(t, "d", "sets", "lab-b")
	tree(t, src, map[string]int{"set/a": 10, "set/b": 10})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.sets.set(func(s *sets) {
		s.begin = func(key string) error {
			if key == "copy/a" {
				first := false
				once.Do(func() { first = true; close(entered) })
				if first {
					<-release
					kill(dead)
				}
			}
			return nil
		}
	})
	f.launch(t)
	job = f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}]}`)
	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatal("no upload began")
	}
	for _, tr := range f.transfers(t, job) {
		if tr.Object == "a" {
			dead = tr.ID
		}
	}
	close(release)
	deadline := time.Now().Add(60 * time.Second)
	for {
		h, err := dbos.RetrieveWorkflow[string](f.e.dbos, JobWorkflowID(job))
		if err == nil {
			if st, _ := h.GetStatus(); ended(st.Status) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the job's workflow waits for a dead transfer")
		}
		time.Sleep(200 * time.Millisecond)
	}
	f.sql(t, "update veho.jobs set updated_at = now() - interval '1 hour' where id = $1", job)
	return job, dead
}

// A transfer whose workflow ended without marking its row does not hold its
// job's workflow forever: the job's workflow ends, and housekeeping rewinds
// the transfer's workflow, which copies again; the job succeeds. Cancelled
// (a workflow fenced by DBOS after a pause, found by the soak of 2026-11-30)
// or failed (a system-database call that failed in a failover, found by the
// soak of 2026-12-02; a panic here).
func TestJobDeadTransfer(t *testing.T) {
	for name, kill := range map[string]func(fixture) func(uuid.UUID){
		"cancelled": func(f fixture) func(uuid.UUID) {
			return func(tr uuid.UUID) {
				if err := dbos.CancelWorkflow(f.e.dbos, TransferWorkflowID(tr)); err != nil {
					t.Error(err)
				}
			}
		},
		"failed": func(fixture) func(uuid.UUID) {
			return func(uuid.UUID) { panic("the system database went away") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			job, dead := deadTransfer(t, f, kill(f))
			f.housekeep(t)
			if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" {
				t.Errorf("job: %+v", s)
			}
			for _, tr := range f.transfers(t, job) {
				if tr.ID == dead && tr.State != "SUCCEEDED" {
					t.Errorf("the dead transfer: %+v", tr)
				}
			}
			if n := f.jobEvents("SYSTEM_TRANSFER_REWOUND", job); n != 1 {
				t.Errorf("%d SYSTEM_TRANSFER_REWOUND, want 1", n)
			}
			// rewound on the transfers' queue, not DBOS's internal one
			ws, err := dbos.ListWorkflows(f.e.dbos, dbos.WithFilterWorkflowIDPrefix(TransferWorkflowID(dead)), dbos.WithFilterLoadInput(false), dbos.WithFilterLoadOutput(false))
			if err != nil || len(ws) != 1 || ws[0].QueueName != QueueTransfer {
				t.Errorf("the dead transfer's workflows: %+v, %v", ws, err)
			}
		})
	}
}

// A transfer rewound maxRewinds times already is not rewound again: it
// FAILED, the job is decided.
func TestJobDeadTransferCap(t *testing.T) {
	f := setup(t)
	job, dead := deadTransfer(t, f, func(tr uuid.UUID) {
		if err := dbos.CancelWorkflow(f.e.dbos, TransferWorkflowID(tr)); err != nil {
			t.Error(err)
		}
	})
	f.sql(t, "update veho.transfers set rewinds = $2 where id = $1", dead, maxRewinds)
	f.housekeep(t)
	if s := f.wait(t, job, isSettled); s.State != "FAILED" {
		t.Errorf("job: %+v", s)
	}
	for _, tr := range f.transfers(t, job) {
		if tr.ID == dead && (tr.State != "FAILED" || !strings.Contains(string(tr.LastError), "without marking")) {
			t.Errorf("the dead transfer: %+v", tr)
		}
	}
}
