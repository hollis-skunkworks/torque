package service

import (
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
