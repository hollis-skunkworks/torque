package service

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/hollis-labs/torque/internal/persistence/sqlstore"
)

// Workstream link (S23b). A task can be linked to the Registry workstream it belongs to by setting
// metadata.workstream_id to the canonical id (workstream:<ULID>) when it is created, or later by an
// update (the backfill). A linked task reports to that workstream: dispatch does not mint or ensure a
// per-task workstream for it, and its status events carry the linked id.
//
// The dispatch binding also writes metadata.workstream_id (the id it ensured). That one is not a
// link: it equals metadata.dispatch_workstream.id. A link is a canonical id that the dispatch
// binding did not write.

// LinkedWorkstream is the canonical Registry workstream the task is linked to, or "".
func LinkedWorkstream(t *sqlstore.TaskRecord) string {
	return linkedWorkstreamOf(taskMetadata(t))
}

func linkedWorkstreamOf(m map[string]any) string {
	id, _ := m["workstream_id"].(string)
	if !canonicalWorkstream.MatchString(id) {
		return ""
	}
	if d, ok := m["dispatch_workstream"].(map[string]any); ok {
		if bound, _ := d["id"].(string); bound == id {
			return ""
		}
	}
	return id
}

// validateWorkstreamLink refuses a malformed canonical workstream id in metadata. Other
// values (the legacy Ops item slugs older code writes to workstream_id) are left alone.
func validateWorkstreamLink(meta map[string]any) error {
	id, ok := meta["workstream_id"].(string)
	if !ok || len(id) < len("workstream:") || id[:len("workstream:")] != "workstream:" {
		return nil
	}
	if !canonicalWorkstream.MatchString(id) {
		return &ValidationError{Field: "metadata.workstream_id", Message: "a Registry workstream id is workstream:<ULID>"}
	}
	return nil
}

// LinkAction says what LinkWorkstream did, or would do on a dry run.
type LinkAction string

const (
	LinkLinked   LinkAction = "linked"    // metadata.workstream_id set to the workstream
	LinkAlready  LinkAction = "already"   // the task is already linked to it: nothing to do
	LinkConflict LinkAction = "conflict"  // linked to another workstream; refused without Force
	LinkMissing  LinkAction = "not_found" // no such task
)

// LinkResult is one backfill decision. Detail is a log line.
type LinkResult struct {
	TaskID, Workstream string
	Action             LinkAction
	Detail             string
	DryRun             bool
}

// LinkWorkstream links an existing task to a Registry workstream (the S23b backfill). It is
// idempotent: a task already linked to the workstream is left alone. A task linked to a different
// workstream is refused unless force. A legacy Ops item slug held in metadata.workstream_id is kept
// as metadata.ops_id first, so Ops linking does not change. With dryRun nothing is written.
func (s *TaskService) LinkWorkstream(taskID, workstream string, dryRun, force bool) (LinkResult, error) {
	res := LinkResult{TaskID: taskID, Workstream: workstream, DryRun: dryRun}
	if !canonicalWorkstream.MatchString(workstream) {
		return res, &ValidationError{Field: "workstream", Message: "a Registry workstream id is workstream:<ULID>"}
	}
	t, err := s.store.GetTask(taskID)
	if err != nil {
		if errors.Is(err, sqlstore.ErrTaskNotFound) {
			res.Action, res.Detail = LinkMissing, "no such task"
			return res, nil
		}
		return res, err
	}
	switch cur := LinkedWorkstream(t); {
	case cur == workstream:
		res.Action, res.Detail = LinkAlready, "already linked"
		return res, nil
	case cur != "" && !force:
		res.Action, res.Detail = LinkConflict, "linked to "+cur+"; use force to relink"
		return res, nil
	}
	meta := taskMetadata(t)
	detail := "set metadata.workstream_id"
	if old, _ := meta["workstream_id"].(string); old != "" {
		detail += " (was " + old + ")"
	}
	if slug := OpsIDOf(t); slug != "" {
		if cur, _ := meta["ops_id"].(string); cur == "" {
			meta["ops_id"] = slug
			detail += "; kept Ops item " + slug + " as metadata.ops_id"
		}
	}
	meta["workstream_id"] = workstream
	res.Action, res.Detail = LinkLinked, detail
	if dryRun {
		return res, nil
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return res, err
	}
	return res, s.Update(taskID, TaskUpdateInput{TaskUpdate: sqlstore.TaskUpdate{Metadata: &sql.NullString{String: string(raw), Valid: true}}})
}
