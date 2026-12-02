//go:build integration

package engine

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/dihedron/veho/internal/policy"
	"github.com/dihedron/veho/internal/store"
	"github.com/jackc/pgx/v5"
)

// blockedTransfer launches the engine on a job of one object whose upload
// blocks until the test ends, and returns the job, its transfer and the
// transfer's fence.
func blockedTransfer(t *testing.T, f fixture) (job, transfer uuid.UUID, fence int64) {
	t.Helper()
	ctx := context.Background()
	src := f.fileEndpoint(t, "source", "sets", "lab-a")
	f.fileEndpoint(t, "d", "sets", "lab-b")
	tree(t, src, map[string]int{"set/a": 10})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.sets.set(func(s *sets) {
		s.begin = func(string) error {
			once.Do(func() { close(entered) })
			<-release
			return nil
		}
	})
	t.Cleanup(func() { close(release) })
	f.launch(t)
	job = f.submitSet(t, "set/", `{"destinations": [{"endpoint": "d", "path": "copy"}]}`)
	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatal("no upload began")
	}
	if err := store.InTenant(ctx, f.api, f.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select id, fence from veho.transfers where job_id = $1", job).Scan(&transfer, &fence)
	}); err != nil {
		t.Fatal(err)
	}
	return job, transfer, fence
}

// TestLockOrder: a transaction that changes a transfer's state locks its job
// first, as a cancel does, so the two cannot deadlock (backlog 57, seen in
// CI as "deadlock detected (SQLSTATE 40P01)" on a cancel). With the job held
// as a cancel holds it, ending or failing a transfer waits for the job,
// within its context, without holding the transfer's row.
func TestLockOrder(t *testing.T) {
	for name, act := range map[string]func(ctx context.Context, f fixture, job, transfer uuid.UUID, fence int64) error{
		"end": func(ctx context.Context, f fixture, job, transfer uuid.UUID, fence int64) error {
			return resultErr(f.e.end(ctx, TransferInput{Tenant: f.tenant, Job: job, Transfer: transfer}, fence, policy.Failed, nil))
		},
		"retry wait": func(ctx context.Context, f fixture, job, transfer uuid.UUID, fence int64) error {
			return f.e.guardedJob(ctx, TransferInput{Tenant: f.tenant, Job: job, Transfer: transfer}, fence, lockShare, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, "update veho.transfers set state = 'RETRY_WAIT' where id = $1", transfer)
				return err
			})
		},
		"failAdopted": func(ctx context.Context, f fixture, _, transfer uuid.UUID, _ int64) error {
			return f.e.failAdopted(ctx, f.tenant, transfer, TransferWorkflowID(transfer))
		},
		"failJob": func(ctx context.Context, f fixture, job, _ uuid.UUID, _ int64) error {
			return resultErr(f.e.failJob(ctx, JobInput{Tenant: f.tenant, Job: job}, result{Err: "test"}))
		},
	} {
		t.Run(name, func(t *testing.T) { lockOrder(t, act) })
	}
}

// lockOrder runs act with the job held as a cancel holds it.
func lockOrder(t *testing.T, act func(ctx context.Context, f fixture, job, transfer uuid.UUID, fence int64) error) {
	f := setup(t)
	ctx := context.Background()
	job, transfer, fence := blockedTransfer(t, f)

	// the job held as a cancel holds it
	held, err := f.migrator.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if _, err := held.Exec(ctx, "select 1 from veho.jobs where id = $1 for update", job); err != nil {
		t.Fatal(err)
	}
	// a wait past the context's deadline ends with an error
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	err = act(short, f, job, transfer, fence)
	cancel()
	if err == nil {
		t.Fatal("it did not wait for the job")
	}

	done := make(chan error, 1)
	go func() { done <- act(ctx, f, job, transfer, fence) }()
	waiting := false
	for range 100 {
		if err := f.migrator.QueryRow(ctx, "select count(*) > 0 from pg_locks where not granted and locktype in ('transactionid', 'tuple')").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("it did not wait for the job")
	}
	// the transfer's row is free while it waits: a cancel can take it
	var free bool
	if err := store.InTenant(ctx, f.api, f.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select count(*) = 1 from (select 1 from veho.transfers where id = $1 for update skip locked) x", transfer).Scan(&free)
	}); err != nil {
		t.Fatal(err)
	}
	if !free {
		t.Error("the transfer's row is held while waiting for the job: a cancel would deadlock")
	}
	if err := held.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("still waiting after the job was released")
	}
}

func resultErr(r result) error {
	if r.Err != "" {
		return errors.New(r.Err)
	}
	return nil
}

// TestRewindSkips: housekeeping rewinds nothing of a job whose transfer's
// workflow still runs (busy), nor of a job being cancelled (not busy: the
// transfer fails).
func TestRewindSkips(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	job, transfer, _ := blockedTransfer(t, f)
	if busy, err := f.e.rewind(ctx, f.tenant, job); err != nil || !busy {
		t.Fatalf("running: busy %v, %v", busy, err)
	}
	if _, err := f.migrator.Exec(ctx, "update veho.jobs set cancel_requested = true where id = $1", job); err != nil {
		t.Fatal(err)
	}
	if busy, err := f.e.rewind(ctx, f.tenant, job); err != nil || busy {
		t.Fatalf("cancelling: busy %v, %v", busy, err)
	}
	var rewinds int
	if err := f.migrator.QueryRow(ctx, "select rewinds from veho.transfers where id = $1", transfer).Scan(&rewinds); err != nil {
		t.Fatal(err)
	}
	if rewinds != 0 {
		t.Errorf("rewinds %d, want 0", rewinds)
	}
}
