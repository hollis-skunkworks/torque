package service_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/hollis-labs/torque/internal/persistence/sqlstore"
	"github.com/hollis-labs/torque/internal/service"
	"github.com/stretchr/testify/require"
)

const linkedID = "workstream:01M9ZV5VJFKE8FCYPQVYA86XWV"

// drive runs a task through doing and done and returns the status events Torque delivered.
func drive(t *testing.T, svc *service.Service, f *identityFixture, d *service.DispatchSync, id string) []map[string]any {
	t.Helper()
	require.NoError(t, svc.Task.Transition(context.Background(), id, "doing"))
	require.NoError(t, svc.Task.Transition(context.Background(), id, "review"))
	require.NoError(t, svc.Task.Transition(context.Background(), id, "done"))
	require.NoError(t, d.Tick(context.Background()))
	return f.events()
}

// S23b: a task created with metadata.workstream_id reports to that workstream, with no per-task
// workstream ensured and no made-up id on any event.
func TestLinkedTaskReportsToItsWorkstream(t *testing.T) {
	svc := setupService(t)
	f := newIdentityFixture(t)
	d := syncFixture(t, svc, f)
	task, e := svc.Task.Create(service.TaskCreateInput{Title: "thread", Metadata: map[string]any{"workstream_id": linkedID}})
	require.NoError(t, e)
	require.Equal(t, linkedID, service.LinkedWorkstream(task))
	require.NoError(t, d.Prepare(context.Background(), task))
	events := drive(t, svc, f, d, task.ID)
	require.NotEmpty(t, events)
	for _, body := range events {
		require.Equal(t, linkedID, body["workstream_id"])
		require.Equal(t, linkedID, body["data"].(map[string]any)["workstream_id"])
	}
	f.mu.Lock()
	calls := f.registryCalls
	f.mu.Unlock()
	require.Zero(t, calls, "a linked task must not have a workstream ensured for it")
	require.Equal(t, linkedID, taskMeta(t, svc, task.ID)["workstream_id"])
}

// An unlinked task still gets its own binding, as before.
func TestUnlinkedTaskKeepsPerTaskBinding(t *testing.T) {
	svc := setupService(t)
	f := newIdentityFixture(t)
	d := syncFixture(t, svc, f)
	task, e := svc.Task.Create(service.TaskCreateInput{Title: "plain", Metadata: map[string]any{"ops_id": "ops-work"}})
	require.NoError(t, e)
	require.Empty(t, service.LinkedWorkstream(task))
	require.NoError(t, d.Prepare(context.Background(), task))
	for _, body := range drive(t, svc, f, d, task.ID) {
		require.Equal(t, registryID, body["workstream_id"])
	}
	// The binding's own stamp in metadata.workstream_id is not a link.
	rec, e := svc.Task.Get(task.ID)
	require.NoError(t, e)
	require.Empty(t, service.LinkedWorkstream(rec))
}

// Backfill: an existing task, already bound to a per-task workstream, is linked by an update; its
// later events go to the linked workstream and the link survives the binding's retries.
func TestLinkingAnExistingTaskRedirectsItsEvents(t *testing.T) {
	svc := setupService(t)
	f := newIdentityFixture(t)
	d := syncFixture(t, svc, f)
	task, e := svc.Task.Create(service.TaskCreateInput{Title: "old thread", Metadata: map[string]any{"ops_id": "ops-work"}})
	require.NoError(t, e)
	require.NoError(t, d.Prepare(context.Background(), task))
	require.Equal(t, registryID, taskMeta(t, svc, task.ID)["workstream_id"])
	raw, _ := json.Marshal(map[string]any{"workstream_id": linkedID})
	require.NoError(t, svc.Task.Update(task.ID, service.TaskUpdateInput{TaskUpdate: sqlstore.TaskUpdate{Metadata: &sql.NullString{String: string(raw), Valid: true}}}))
	rec, e := svc.Task.Get(task.ID)
	require.NoError(t, e)
	require.Equal(t, linkedID, service.LinkedWorkstream(rec))
	// Re-running the binding does not undo the link.
	require.NoError(t, d.Prepare(context.Background(), rec))
	require.Equal(t, linkedID, taskMeta(t, svc, task.ID)["workstream_id"])
	for _, body := range drive(t, svc, f, d, task.ID) {
		require.Equal(t, linkedID, body["workstream_id"])
	}
	// Setting the same link again changes nothing.
	require.NoError(t, svc.Task.Update(task.ID, service.TaskUpdateInput{TaskUpdate: sqlstore.TaskUpdate{Metadata: &sql.NullString{String: string(raw), Valid: true}}}))
	require.Equal(t, linkedID, taskMeta(t, svc, task.ID)["workstream_id"])
}

func TestMalformedWorkstreamLinkIsRefused(t *testing.T) {
	svc := setupService(t)
	_, e := svc.Task.Create(service.TaskCreateInput{Title: "bad", Metadata: map[string]any{"workstream_id": "workstream:not-a-ulid"}})
	var ve *service.ValidationError
	require.ErrorAs(t, e, &ve)
	require.Equal(t, "metadata.workstream_id", ve.Field)
	task, e := svc.Task.Create(service.TaskCreateInput{Title: "ok", Metadata: map[string]any{"workstream_id": "legacy-ops-slug"}})
	require.NoError(t, e, "a legacy Ops slug in workstream_id is still accepted")
	require.Empty(t, service.LinkedWorkstream(task))
	raw, _ := json.Marshal(map[string]any{"workstream_id": "workstream:nope"})
	require.ErrorAs(t, svc.Task.Update(task.ID, service.TaskUpdateInput{TaskUpdate: sqlstore.TaskUpdate{Metadata: &sql.NullString{String: string(raw), Valid: true}}}), &ve)
}

// The task list can be filtered to the tasks linked to a workstream (what Ops activity reads).
func TestTaskListFiltersByLinkedWorkstream(t *testing.T) {
	svc := setupService(t)
	mk := func(title string, meta map[string]any) string {
		task, e := svc.Task.Create(service.TaskCreateInput{Title: title, Metadata: meta})
		require.NoError(t, e)
		return task.ID
	}
	a := mk("a", map[string]any{"workstream_id": linkedID})
	b := mk("b", map[string]any{"workstream_id": linkedID, "note": "x"})
	mk("other workstream", map[string]any{"workstream_id": "workstream:01M9ZVGBYDHETSGTFE24XEYD9Z"})
	mk("legacy slug", map[string]any{"workstream_id": "ops-work"})
	mk("no metadata", nil)
	res, e := svc.Task.Query(service.TaskQuery{WorkstreamID: linkedID})
	require.NoError(t, e)
	var got []string
	for _, tk := range res.Tasks {
		got = append(got, tk.ID)
	}
	require.ElementsMatch(t, []string{a, b}, got)
}

// The backfill: dry-run writes nothing, applying links, a repeat is a no-op, another workstream
// is refused without force, a legacy Ops slug is kept as ops_id, a missing task is reported.
func TestLinkWorkstreamBackfill(t *testing.T) {
	svc := setupService(t)
	thread, e := svc.Task.Create(service.TaskCreateInput{Title: "CW-20261217-0008 stand-in", Metadata: map[string]any{"note": "keep"}})
	require.NoError(t, e)
	legacy, e := svc.Task.Create(service.TaskCreateInput{Title: "legacy", Metadata: map[string]any{"workstream_id": "ops-manifold"}})
	require.NoError(t, e)

	dry, e := svc.Task.LinkWorkstream(thread.ID, linkedID, true, false)
	require.NoError(t, e)
	require.Equal(t, service.LinkLinked, dry.Action)
	require.True(t, dry.DryRun)
	require.Nil(t, taskMeta(t, svc, thread.ID)["workstream_id"], "a dry run writes nothing")

	res, e := svc.Task.LinkWorkstream(thread.ID, linkedID, false, false)
	require.NoError(t, e)
	require.Equal(t, service.LinkLinked, res.Action)
	m := taskMeta(t, svc, thread.ID)
	require.Equal(t, linkedID, m["workstream_id"])
	require.Equal(t, "keep", m["note"], "other metadata is untouched")

	again, e := svc.Task.LinkWorkstream(thread.ID, linkedID, false, false)
	require.NoError(t, e)
	require.Equal(t, service.LinkAlready, again.Action)

	other := "workstream:01M9ZVGBYDHETSGTFE24XEYD9Z"
	conflict, e := svc.Task.LinkWorkstream(thread.ID, other, false, false)
	require.NoError(t, e)
	require.Equal(t, service.LinkConflict, conflict.Action)
	require.Equal(t, linkedID, taskMeta(t, svc, thread.ID)["workstream_id"])
	forced, e := svc.Task.LinkWorkstream(thread.ID, other, false, true)
	require.NoError(t, e)
	require.Equal(t, service.LinkLinked, forced.Action)
	require.Equal(t, other, taskMeta(t, svc, thread.ID)["workstream_id"])

	_, e = svc.Task.LinkWorkstream(legacy.ID, linkedID, false, false)
	require.NoError(t, e)
	lm := taskMeta(t, svc, legacy.ID)
	require.Equal(t, linkedID, lm["workstream_id"])
	require.Equal(t, "ops-manifold", lm["ops_id"], "the Ops item the slug named is kept")
	rec, e := svc.Task.Get(legacy.ID)
	require.NoError(t, e)
	require.Equal(t, "ops-manifold", service.OpsIDOf(rec))

	missing, e := svc.Task.LinkWorkstream("CW-19990101-0001", linkedID, false, false)
	require.NoError(t, e)
	require.Equal(t, service.LinkMissing, missing.Action)
	_, e = svc.Task.LinkWorkstream(thread.ID, "not-a-workstream", false, false)
	require.Error(t, e)
}
