//go:build acceptance

package acceptance

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/test/labtest"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"google.golang.org/protobuf/types/known/structpb"
)

// registry is one of the lab's OCI registries (lab.sh oci up).
type registry struct {
	url, host, password string
}

func registries(t *testing.T) (zot, dist registry, ca []byte) {
	t.Helper()
	if os.Getenv("VEHO_TEST_ZOT_URL") == "" {
		t.Skip("the OCI registries are not up: lab.sh oci up")
	}
	ca, err := os.ReadFile(os.Getenv("VEHO_TEST_OCI_CA"))
	if err != nil {
		t.Fatal(err)
	}
	return registry{os.Getenv("VEHO_TEST_ZOT_URL"), os.Getenv("VEHO_TEST_ZOT_HOST"), os.Getenv("VEHO_TEST_ZOT_PASSWORD")},
		registry{os.Getenv("VEHO_TEST_DIST_URL"), os.Getenv("VEHO_TEST_DIST_HOST"), os.Getenv("VEHO_TEST_DIST_PASSWORD")}, ca
}

// ociEndpoint registers an oci endpoint of the tenant, with credentials
// when password is not empty.
func ociEndpoint(t *testing.T, c labtest.Clients, name, region string, cfg map[string]any, password string) {
	t.Helper()
	ctx := context.Background()
	ref := ""
	if password != "" {
		secret, _ := json.Marshal(map[string]string{"username": "veho", "password": password})
		if _, err := c.Secrets.PutSecret(ctx, &vehov1.PutSecretRequest{Name: name, Value: secret}); err != nil {
			t.Fatalf("put secret %s: %v", name, err)
		}
		ref = "db://" + name
	}
	st, _ := structpb.NewStruct(cfg)
	if _, err := c.Endpoints.CreateEndpoint(ctx, &vehov1.Endpoint{Name: name, Driver: "oci", Location: "region-" + region, Config: st, CredentialRef: ref}); err != nil {
		t.Fatalf("create endpoint %s: %v", name, err)
	}
}

// head is the digest of ref on a lab registry, seen from the host.
func head(t *testing.T, r registry, ca []byte, ref string) v1.Hash {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	n, err := name.ParseReference(r.host + "/" + ref)
	if err != nil {
		t.Fatal(err)
	}
	d, err := remote.Head(n, remote.WithTransport(tr), remote.WithAuth(&authn.Basic{Username: "veho", Password: r.password}))
	if err != nil {
		t.Fatalf("HEAD %s: %v", ref, err)
	}
	return d.Digest
}

func copyImage(t *testing.T, tn *labtest.Tenant, l *labtest.Lab, c labtest.Clients, src, path, dest, destPath string, platforms []string) *vehov1.Job {
	t.Helper()
	pol, _ := structpb.NewStruct(map[string]any{"destinations": []any{map[string]any{"endpoint": dest, "path": destPath}}})
	j, err := c.Jobs.CreateJob(context.Background(), &vehov1.CreateJobRequest{
		Source: &vehov1.ObjectRef{Endpoint: src, Path: path, Oci: &vehov1.OCIOptions{Platforms: platforms}}, Policy: pol})
	if err != nil {
		t.Fatalf("copy %s:%s: %v", src, path, err)
	}
	l.Track(j.GetId())
	got := tn.Wait(c, j.GetId(), 30*time.Minute)
	if got.GetState() != "SUCCEEDED" {
		t.Fatalf("copy %s:%s to %s:%s: %s (%v)", src, path, dest, destPath, got.GetState(), got.GetLastError())
	}
	return got
}

// AC-28 (veho-oci.md OCI-T8), real registries: Ubuntu 26.04 for linux/amd64
// from Docker Hub into zot (region a), run from there with podman; then from
// zot to CNCF distribution (region c), whose digest is zot's.
func TestAC28OCIImages(t *testing.T) {
	zot, dist, ca := registries(t)
	l := labtest.New(t)
	tn := l.Tenant()
	c := tn.Clients("veho-a1")
	ociEndpoint(t, c, "hub", "a", map[string]any{"url": "https://registry-1.docker.io", "token_realms": []any{"https://auth.docker.io/token"}}, "")
	ociEndpoint(t, c, "zot", "a", map[string]any{"url": zot.url, "ca_cert": string(ca)}, zot.password)
	ociEndpoint(t, c, "dist", "c", map[string]any{"url": dist.url, "ca_cert": string(ca)}, dist.password)
	repo := strings.ToLower(tn.Prefix) + "ubuntu"
	repo = strings.Trim(strings.ReplaceAll(repo, "/", "-"), "-")

	j := copyImage(t, tn, l, c, "hub", "library/ubuntu:26.04", "zot", repo, []string{"linux/amd64"})
	t.Logf("Docker Hub to zot: %d objects, %d bytes", j.GetSource().GetObjects(), j.GetSource().GetSize())
	inZot := head(t, zot, ca, repo+":26.04")

	// run it from zot
	if _, err := exec.LookPath("podman"); err != nil {
		t.Log("no podman on this host: the image is not run")
	} else {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca, 0o600); err != nil {
			t.Fatal(err)
		}
		image := zot.host + "/" + repo + ":26.04"
		pull := exec.Command("podman", "pull", "--cert-dir", dir, "--creds", "veho:"+zot.password, image) //nolint:gosec // the lab's
		if out, err := pull.CombinedOutput(); err != nil {
			t.Fatalf("podman pull %s: %v\n%s", image, err, out)
		}
		t.Cleanup(func() { _ = exec.Command("podman", "rmi", "-f", image).Run() })
		out, err := exec.Command("podman", "run", "--rm", image, "cat", "/etc/os-release").CombinedOutput() //nolint:gosec // the lab's
		if err != nil || !strings.Contains(string(out), `VERSION_ID="26.04"`) {
			t.Fatalf("podman run %s: %v\n%s", image, err, out)
		}
		t.Logf("ran from zot: %s", strings.SplitN(string(out), "\n", 2)[0])
	}

	// signed in zot with cosign (its signature a referrer), copied to
	// distribution across regions (no Referrers API: the fallback tag),
	// verified there; the same digest
	cosign := os.Getenv("VEHO_TEST_COSIGN")
	keys := t.TempDir()
	run := func(r registry, args ...string) string {
		t.Helper()
		cmd := exec.Command(cosign, append(args, "--registry-cacert", os.Getenv("VEHO_TEST_OCI_CA"), "--registry-username", "veho", //nolint:gosec // the lab's
			"--registry-password", r.password)...)
		cmd.Dir, cmd.Env = keys, append(os.Environ(), "COSIGN_PASSWORD=")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cosign %s: %v\n%s", args[0], err, out)
		}
		return string(out)
	}
	for _, args := range [][]string{{"generate-key-pair"}, {"signing-config", "create", "--out", "offline.json"}} {
		cmd := exec.Command(cosign, args...) //nolint:gosec // the lab's
		cmd.Dir, cmd.Env = keys, append(os.Environ(), "COSIGN_PASSWORD=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cosign %v: %v\n%s", args, err, out)
		}
	}
	run(zot, "sign", "--key", "cosign.key", "--signing-config", "offline.json", "-y", zot.host+"/"+repo+"@"+inZot.String())
	run(zot, "verify", "--key", "cosign.pub", "--insecure-ignore-tlog=true", zot.host+"/"+repo+"@"+inZot.String())
	j = copyImage(t, tn, l, c, "zot", repo+":26.04", "dist", repo, nil)
	t.Logf("zot to distribution: %d objects", j.GetSource().GetObjects())
	if inDist := head(t, dist, ca, repo+":26.04"); inDist != inZot {
		t.Errorf("distribution has %s, zot %s", inDist, inZot)
	}
	run(dist, "verify", "--key", "cosign.pub", "--insecure-ignore-tlog=true", dist.host+"/"+repo+"@"+inZot.String())
	t.Log("the signature verifies in distribution")

	// to Garage as an OCI layout, and back into zot from it: the same
	// digest, the signature with it
	copyImage(t, tn, l, c, "dist", repo+":26.04", "a-dest-1", tn.Prefix+"layouts/ubuntu", nil)
	pol, _ := structpb.NewStruct(map[string]any{"destinations": []any{map[string]any{"endpoint": "zot", "path": repo + "-back"}}})
	back, err := c.Jobs.CreateJob(context.Background(), &vehov1.CreateJobRequest{
		Source: &vehov1.ObjectRef{Endpoint: "a-dest-1", Path: tn.Prefix + "layouts/ubuntu", Format: "oci-layout"}, Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	l.Track(back.GetId())
	if got := tn.Wait(c, back.GetId(), 30*time.Minute); got.GetState() != "SUCCEEDED" {
		t.Fatalf("from the layout: %s (%v)", got.GetState(), got.GetLastError())
	}
	if again := head(t, zot, ca, repo+"-back:26.04"); again != inZot {
		t.Errorf("back from Garage: %s, want %s", again, inZot)
	}
	run(zot, "verify", "--key", "cosign.pub", "--insecure-ignore-tlog=true", zot.host+"/"+repo+"-back@"+inZot.String())
	t.Log("through a layout on Garage and back: the same digest, the signature verifies")
}
