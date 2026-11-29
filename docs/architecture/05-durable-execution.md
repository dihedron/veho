# Durable execution

## Acceptance in one transaction

`Submit` inserts the job, one row per destination of its policy, and enqueues the job's `ReplicateJob` workflow, all in one transaction on the primary. The commit waits for a quorum standby in another region. Either everything exists, durably, or nothing does: there is no job without a workflow, and no workflow without its job.

## The workflows

`ReplicateJob` resolves the source into its objects (one, or every object under a prefix), records them with their sizes, versions and part sizes, and creates one transfer per object and destination, in one transaction. It then starts the `Transfer` child workflows on the `transfer` queue, and waits for them: for their results, then, in a durable step that survives a database failover, until every transfer is terminal. `Transfer` copies one object to one destination:

![A transfer, part by part.](transfer.pdf){width=100%}

1. **Claim**: the transfer is taken under a **lease** and its **fence** is incremented. Every later write of the transfer's state carries the fence it claimed; a write with a stale fence changes nothing.
2. **Begin** an upload at the destination, or **resume** one from its stored token. Uploads are invisible under the final name until committed.
3. **Batches**: the next `parts_in_flight` parts not yet recorded are read from the source (each read passing the source's version, so a changed source fails as `SourceChanged`) and written to the destination, in parallel where the driver allows it. Each part's SHA-256 is computed while it streams. The batch's parts, their hashes and the bytes done are recorded in one transaction.
4. **Commit** the upload: the object appears atomically under its final name. Committing again with the same parts returns the same object.
5. **Verify** size and digest, then end the transfer and decide the job, in one transaction under the job's lock.

Each of these is a DBOS step: checkpointed, so that after a crash the workflow replays from the last completed step, not from the beginning.

## Jobs of many objects

A job's source path that ends in `/` is a **prefix**: the source driver lists the objects under it (its `Expander`), at most `max_objects_per_job` of them, within `engine.resolve_timeout`. Every key it returns is checked before anything is recorded: relative, `/`-separated, without empty, `.` or `..` segments or control characters. The objects are rows of `job_objects`, immutable but for their digest; a single object is the same thing with an empty key.

**Phases.** Each object has a phase. At each destination, the transfers of a phase start only once every object of the lower phases has succeeded there. A source that gives phases (an OCI image: blobs, then manifests, then the tag) makes a destination usable only when it is complete; a failed destination never reaches its later phases. A plain prefix is all phase 0.

**The scheduler.** `ReplicateJob` keeps at most `engine.job_window` transfers of the job in flight. Each round, a durable step picks the next transfers: at every destination not failed or cancelled, those of its lowest unfinished phase, the destinations served in turn. Each start is a child workflow with the transfer's deterministic ID, so a replay starts nothing twice. The transfers in flight are counted in the database, so any that ends frees its slot; with nothing to start, the workflow waits for a message that each transfer sends when it ends (a durable `Recv`, at most 30 s), then looks again.

**A destination's state.** `job_destinations` holds each destination's counters of objects succeeded, failed and cancelled, kept by a trigger on the transfers' state; its state follows from them: `SUCCEEDED` when every object succeeded, `FAILED` when one failed, `CANCELLED` when it was stopped and nothing is left running, else `RUNNING`. The job's rule (`min_copies`, the spread) is evaluated over these rows, at most 32, never over every transfer. A failed destination's open transfers are cancelled; the objects it already holds stay, so a prefix copy can be partial there.

**What veho wrote.** A transfer that ends `SUCCEEDED` without writing records why: `content` when the destination already held the object's content (its sha256 checksum, or a content-addressed name and the same size), whatever the overwrite policy, and without reading the source; `overwrite` for the policy's `skip`. The objects veho wrote at a destination are the succeeded transfers not skipped.

## The digest

An object's digest is computed from its parts, not over the whole object at once:

```text
SHA-256("veho-digest/v1" ‖ part size ‖ size ‖ SHA-256(part 0) ‖ … ‖ SHA-256(part n−1))
```

The parts' hashes are recorded with the parts, so a transfer resumed on another node has every hash it needs: a restart never loses checksum state and never forces the copy to begin again. The first transfer to verify an object records its digest on the object; every other copy of it must match. One part size per object makes the digests of its destinations comparable. The digest is not the `sha256sum` of the object.

## Leases, heartbeats and fences

- Every node records a **heartbeat** every 10 s (`engine.heartbeat`) in the executors' table, and renews the leases of its transfers.
- A node that cannot record its heartbeat for half the lease **fences itself**: it stops its own work, because another node may soon take it.
- A transfer's **fence** moves each time a node claims it. A node that was frozen and comes back (a **zombie**) may finish the step it was in, but its next write carries the old fence and is refused. An execution whose write is refused does not give up: it claims again, and DBOS, which lets only the workflow's current owner record a step, stops the stale one at its next step, so exactly one execution goes on. Part writes are idempotent per transfer and part, so a zombie's last part does not corrupt the object; it only costs bandwidth.
- Times are compared on the database's clock, never across nodes' clocks.

## Adoption

DBOS's open-source edition does not detect dead executors by itself. veho's housekeeping does: for each node whose last heartbeat is older than the lease (60 s), it lists that node's pending workflows and resumes them, through DBOS's public API, on the queue, where any live node picks them up. The adopter claims each transfer (moving the fence) and continues from the last recorded batch.

A node that is **stopped** (SIGTERM) leaves its workflows pending for adoption: DBOS's context is deliberately not derived from the signal's context, because DBOS durably cancels a workflow whose context ends for any other reason than its own shutdown. The lab found this: a clean stop cancelled the node's work, and its transfers then failed instead of being adopted.

A node also resumes its **own** pending workflows that it is not executing, every 30 s: during a database failover DBOS can fail to record a workflow's outcome, which ends the execution but leaves the workflow pending under a node that is alive, so adoption does not apply and DBOS would only recover it at the node's next start.

A transfer adopted more than 20 times is failed (class `Internal`): it is a poison pill that crashes whichever node runs it. A workflow DBOS parks after too many recoveries is handled the same way.

## The zombie kinds

| Kind | Housekeeping does |
| :------------------------------------------ | :---------------------------------------------- |
| A dead node's pending workflows | Resumes them elsewhere (adoption) |
| A job whose workflow DBOS no longer knows | Enqueues it again |
| A job whose workflows all ended without recording the outcome | Fails the transfers left open (class `Internal`) and decides the job |
| A lease that expired while its owner lives | Counted (`veho_expired_leases`): a fenced or stuck node; the fence protects the state |

## Retries

A failed step is classified by the driver: `Transient` errors are retried with exponential back-off and jitter (the jitter derived from the transfer's ID and attempt, so a replay computes the same delay), from the policy's `retry.initial` up to `retry.max_interval`, until the deadline; `Integrity` rewrites the part, at most three times; `ResumeInvalid` begins the upload again; `Permanent` and `SourceChanged` fail the transfer; `Unknown` is retried at most ten times in a row. The waits are DBOS durable sleeps: a node can restart during one.

## Cancel

A cancel sets a flag on the job and ends at once the transfers that are pending or waiting to retry, moving their fences; running transfers stop at their next batch and abort their uploads, so no object appears under the final name and no multipart upload is left behind.
