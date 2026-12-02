//go:build acceptance && campaign

package acceptance

import (
	"context"
	"math/rand/v2"
	"strconv"
	"testing"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/test/labtest"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestCampaignFailover reproduces the soak's failure of 2026-12-02 (a copy
// verified but counted FAILED, "the workflow ended without marking the
// transfer"): LAB_FAILOVER_ROUNDS rounds (10), each submitting
// LAB_FAILOVER_JOBS jobs (12) of 20 objects of 1 MiB to two destinations,
// then, while they copy, killing the PostgreSQL leader, starting it again
// once another member leads, and LAB_FAILOVER_GAP later (20s) killing the new
// leader too, so that the nodes have no writable primary for a while. Every
// job must succeed with the source's bytes; the first round with a failure
// ends the campaign.
func TestCampaignFailover(t *testing.T) {
	rounds := envInt(t, "LAB_FAILOVER_ROUNDS", 10)
	jobs := envInt(t, "LAB_FAILOVER_JOBS", 12)
	gap := envDuration(t, "LAB_FAILOVER_GAP", 20*time.Second)
	l := labtest.New(t)
	tn := l.Tenant()
	const mib = 1 << 20
	set := map[string]string{}
	for i := range 20 {
		key := "o" + strconv.Itoa(i)
		set[key] = tn.Put("a", "set/"+key, mib)
	}
	dests := all9()
	r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 2))
	sh := func(args ...string) {
		if _, err := l.TrySh(args...); err != nil {
			t.Logf("chaos: %v", err)
		}
	}
	// newLeader waits up to a minute for a leader other than old
	newLeader := func(old string) string {
		for range 60 {
			if x := l.Leader(); x != "" && x != old {
				return x
			}
			time.Sleep(time.Second)
		}
		return ""
	}
	failed := 0
	for round := range rounds {
		type job struct {
			id   string
			pair []labtest.Dest
			path string
		}
		var js []job
		for n := range jobs {
			first := r.IntN(len(dests))
			pair := []labtest.Dest{dests[first], dests[(first+1+r.IntN(len(dests)-1))%len(dests)]}
			path := "r" + strconv.Itoa(round) + "-" + strconv.Itoa(n)
			req := &vehov1.CreateJobRequest{Source: &vehov1.ObjectRef{Endpoint: "a-source", Path: tn.Prefix + "set/"},
				Policy: tn.Policy(path, pair, map[string]any{"retry": map[string]any{"initial": "5s", "max_interval": "1m"}}), IdempotencyKey: "failover-" + tn.Prefix + path}
			for try := 0; ; try++ {
				j, err := tn.Clients(l.Nodes()[r.IntN(6)]).Jobs.CreateJob(context.Background(), req)
				if err == nil {
					l.Track(j.GetId())
					js = append(js, job{j.GetId(), pair, path})
					break
				}
				if c := status.Code(err); try > 30 || (c != codes.Unavailable && c != codes.DeadlineExceeded && c != codes.ResourceExhausted) {
					t.Fatalf("round %d: submit: %v", round, err)
				}
				time.Sleep(2 * time.Second)
			}
		}
		time.Sleep(3 * time.Second) // the copies under way
		first := l.Leader()
		if first == "" {
			t.Fatalf("round %d: no leader", round)
		}
		t.Logf("round %d: kill the leader %s", round, first)
		sh("db", "kill", first[len("db-"):])
		second := newLeader(first)
		sh("db", "start", first[len("db-"):])
		time.Sleep(gap)
		if second != "" {
			t.Logf("round %d: kill the new leader %s, %v after", round, second, gap)
			sh("db", "kill", second[len("db-"):])
			time.Sleep(time.Minute)
			sh("db", "start", second[len("db-"):])
		}
		for _, j := range js {
			got := waitAny(tn, l, j.id, 30*time.Minute)
			if got.GetState() != "SUCCEEDED" {
				failed++
				t.Errorf("round %d: job %s: %s: %s", round, j.id, got.GetState(), got.GetLastError().GetMessage())
			} else {
				for _, d := range j.pair {
					for key, sha := range set {
						if s := tn.SHA256(d.Region, d.Bucket, j.path+"/"+key); s != sha {
							failed++
							t.Errorf("round %d: job %s, %s-%s %s: sha256 %s, want %s", round, j.id, d.Region, d.Bucket, key, s, sha)
						}
					}
				}
			}
			for _, d := range j.pair {
				for key := range set {
					tn.Delete(d.Region, d.Bucket, j.path+"/"+key)
				}
			}
		}
		t.Logf("round %d: done, %d failed so far", round, failed)
		if failed > 0 {
			return // reproduced: the nodes' logs of this round tell why
		}
	}
}
