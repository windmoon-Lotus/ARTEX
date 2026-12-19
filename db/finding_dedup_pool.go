package db

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// prefixedNodeCols mirrors nodeCols with an alias, for queries that join
// exploration_nodes with another table carrying an `id` of its own.
const prefixedNodeCols = `n.id, n.kind, n.payload, n.priority, n.state, ` +
	`COALESCE(n.origin,''), COALESCE(n.owner,''), COALESCE(n.blocked_reason,''), ` +
	`COALESCE(n.delete_reason,''), n.created_at`

const findingDedupSelectCols = `
	n.id, COALESCE(n.kind,''), n.payload, COALESCE(n.priority,9), COALESCE(n.state,'confirmed'),
	COALESCE(n.origin,''), COALESCE(n.owner,''), COALESCE(n.blocked_reason,''),
	COALESCE(n.delete_reason,''), n.created_at,
	f.id, COALESCE(f.task_id,0), f.vulnclass, COALESCE(f.name,''), f.severity,
	f.summary, f.evidence, COALESCE(f.worker,''), COALESCE(f.status,'pending'), f.created_at`

func scanDedupFindingNodes(rows *sql.Rows) ([]*Node, error) {
	var out []*Node
	for rows.Next() {
		var (
			nodeID        sql.NullInt64
			kind          string
			payload       []byte
			priority      int
			state         string
			origin        string
			owner         string
			blockedReason string
			deleteReason  string
			nodeCreated   sql.NullTime

			findingID  int64
			taskID     int64
			vulnClass  string
			name       string
			severity   string
			summary    string
			evidence   string
			worker     string
			status     string
			fCreatedAt time.Time
		)
		if err := rows.Scan(
			&nodeID, &kind, &payload, &priority, &state, &origin, &owner,
			&blockedReason, &deleteReason, &nodeCreated,
			&findingID, &taskID, &vulnClass, &name, &severity,
			&summary, &evidence, &worker, &status, &fCreatedAt,
		); err != nil {
			return nil, err
		}
		n := &Node{
			Kind:          KindFinding,
			Priority:      priority,
			State:         state,
			Origin:        origin,
			Owner:         owner,
			BlockedReason: blockedReason,
			DeleteReason:  deleteReason,
			CreatedAt:     fCreatedAt,
			FindingID:     findingID,
			SourceTaskID:  taskID,
			Inherited:     true,
		}
		if nodeID.Valid && len(payload) > 0 {
			n.ID = nodeID.Int64
			if kind != "" {
				n.Kind = kind
			}
			n.Payload = payload
			if nodeCreated.Valid {
				n.CreatedAt = nodeCreated.Time
			}
		} else {
			// Finding belongs to an archived or deleted task whose exploration_nodes
			// were compacted/removed. Synthesize an equivalent payload so both
			// fingerprint dedup and LLM triage see all historical findings.
			synth, _ := json.Marshal(map[string]any{
				"vulnclass": vulnClass,
				"name":      name,
				"severity":  severity,
				"summary":   summary,
				"status":    status,
				"evidence": map[string]any{
					"by":  worker,
					"poc": evidence,
				},
			})
			n.Payload = synth
			if n.Origin == "" {
				n.Origin = worker
			}
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// FindingsSharingAssets returns finding nodes from OTHER tasks (including
// archived tasks and task_id=NULL floating findings) anchored to at least one
// of assetIDs.
func (s *ExplorationStore) FindingsSharingAssets(assetIDs []int64, excludeTask int64, limit int) ([]*Node, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	// One containment per asset, OR-joined: asset_ids is a jsonb array and the GIN
	// index (jsonb_path_ops) serves @>, not a list-membership operator.
	ors := make([]string, 0, len(assetIDs))
	args := []any{excludeTask}
	for _, id := range assetIDs {
		args = append(args, "["+itoa(id)+"]")
		ors = append(ors, "f.asset_ids @> $"+itoa(int64(len(args)))+"::jsonb")
	}
	args = append(args, limit)
	q := `SELECT ` + findingDedupSelectCols + `
	      FROM findings f
	      LEFT JOIN exploration_nodes n ON n.id = f.node_id
	      WHERE COALESCE(f.task_id, 0) <> $1 AND (` + strings.Join(ors, " OR ") + `)
	      ORDER BY f.id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDedupFindingNodes(rows)
}

// FindingsForCompanies returns hot findings belonging to companyIDs from OTHER
// tasks (including archived tasks and findings without live asset links), strictly
// scoped to those companies for multi-SRC isolation.
func (s *ExplorationStore) FindingsForCompanies(companyIDs []int64, excludeTask int64, limit int) ([]*Node, error) {
	if len(companyIDs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT ` + findingDedupSelectCols + `
	      FROM findings f
	      LEFT JOIN exploration_nodes n ON n.id = f.node_id
	      WHERE COALESCE(f.task_id, 0) <> $1 AND f.company_id = ANY($2::bigint[])
	      ORDER BY f.id DESC LIMIT $3`
	rows, err := s.db.Query(q, excludeTask, formatBigintArray(companyIDs), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDedupFindingNodes(rows)
}

// FindingDedupMeta carries the finding metadata needed by deterministic
// fingerprint deduplication (#473) without requiring any schema migration.
type FindingDedupMeta struct {
	AssetIDs []int64
	Status   string
}

// FindingDedupMetadata returns asset_ids and status keyed by finding id.
func (s *ExplorationStore) FindingDedupMetadata(findingIDs []int64) (map[int64]FindingDedupMeta, error) {
	out := make(map[int64]FindingDedupMeta, len(findingIDs))
	if len(findingIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, 0, len(findingIDs))
	args := make([]any, 0, len(findingIDs))
	seen := make(map[int64]struct{}, len(findingIDs))
	for _, id := range findingIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		args = append(args, id)
		placeholders = append(placeholders, "$"+itoa(int64(len(args))))
	}
	if len(args) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(
		`SELECT id, COALESCE(asset_ids, '[]'::jsonb), COALESCE(status, 'pending') FROM findings WHERE id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var rawAssets []byte
		var status string
		if err := rows.Scan(&id, &rawAssets, &status); err != nil {
			return nil, err
		}
		var aids []int64
		_ = json.Unmarshal(rawAssets, &aids)
		out[id] = FindingDedupMeta{AssetIDs: aids, Status: status}
	}
	return out, rows.Err()
}
