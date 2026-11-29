//go:build acceptance

package acceptance

import (
	"context"
	"fmt"
	"testing"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/test/labtest"
)

// AC-27 (veho-multi-object.md MO-T13): a prefix of 200 objects from region
// a to b and c, the executor of a running transfer killed and kept down
// (no fault delay: the tenant runs engine.tenant_concurrency transfers at
// once across the cluster, so a delayed bucket makes 200 objects last
// longer than the test):
// every transfer finishes or is adopted, both destinations hold every
// object, and no part is recorded twice.
func TestAC27Prefix(t *testing.T) {
	l := labtest.New(t)
	tn := l.Tenant()
	const n = 200
	want := map[string]string{}
	for i := range n {
		key := fmt.Sprintf("d%d/obj-%03d", i%7, i)
		want[key] = tn.Put("a", "set/"+key, int64(1+i)<<14)
	}
	c := tn.Clients("veho-b1")
	j := tn.Submit(c, "a", "set/", tn.Policy("copy/", bc, map[string]any{"completion": map[string]any{"min_copies": 2}}))
	var owner string
	until(t, 5*time.Minute, "a transfer copying", func() bool {
		_ = l.DB().QueryRow(context.Background(), `select coalesce(lease_owner, '') from veho.transfers
			where job_id = $1 and state = 'COPYING' and lease_owner is not null limit 1`, j.GetId()).Scan(&owner)
		return owner != ""
	})
	if owner == "veho-b1" {
		c = tn.Clients("veho-c1")
	}
	l.Kill(owner, true)
	got := tn.Wait(c, j.GetId(), 20*time.Minute)
	if got.GetState() != "SUCCEEDED" || got.GetCopies().GetDone() != 2 || got.GetSource().GetObjects() != n {
		t.Fatalf("job %s: %s, copies %v, source %v (%v)", got.GetId(), got.GetState(), got.GetCopies(), got.GetSource(), got.GetLastError())
	}
	for _, d := range got.GetDestinations() {
		if d.GetState() != "SUCCEEDED" || d.GetObjects().GetDone() != n || d.GetObjects().GetTotal() != n {
			t.Errorf("destination %s: %v", d.GetEndpoint(), d)
		}
	}
	for _, d := range bc {
		for key, sum := range want {
			if got := tn.SHA256(d.Region, d.Bucket, "copy/"+key); got != sum {
				t.Errorf("%s-%s: %s: sha256 %q, want %q", d.Region, d.Bucket, key, got, sum)
			}
		}
	}
	var open, adopted, twice int
	if err := l.DB().QueryRow(context.Background(), `select
			count(*) filter (where t.state <> 'SUCCEEDED'),
			count(*) filter (where t.adoptions > 0),
			count(*) filter (where (select count(*) from veho.parts p where p.transfer_id = t.id) <>
				(select count(distinct p.part_no) from veho.parts p where p.transfer_id = t.id))
		from veho.transfers t where t.job_id = $1`, j.GetId()).Scan(&open, &adopted, &twice); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d transfers adopted after killing %s", adopted, owner)
	if open != 0 || twice != 0 {
		t.Errorf("%d transfers not succeeded, %d with a part recorded twice", open, twice)
	}
	// the transfers are listed in pages, and every one was written by veho
	trs, err := c.Jobs.ListTransfers(context.Background(), &vehov1.ListTransfersRequest{Id: j.GetId(), Written: new(bool), Limit: 1000})
	if err != nil || len(trs.GetTransfers()) != 0 {
		t.Errorf("skipped transfers: %d, %v", len(trs.GetTransfers()), err)
	}
}
