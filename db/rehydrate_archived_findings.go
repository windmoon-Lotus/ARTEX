package db

import (
	"context"
	"encoding/json"
	"fmt"
)

// RehydrateArchiveResult reports what RehydrateArchivedFindings recovered from
// one cold archive snapshot without restoring the full bloated task.
type RehydrateArchiveResult struct {
	ArchiveID        int64
	TaskID           int64
	CompanyID        *int64
	FindingsInPack   int
	FindingsInserted int
	FindingsSkipped  int
	TrafficBound     int
	CoverageUpdated  int
}

// RehydrateArchivedFindings extracts findings (and their traffic evidence
// snapshots/bindings) out of a cold TaskArchiveSnapshot directly into the hot
// PostgreSQL findings table with node_id=NULL, stamps authoritative company_id
// from the archive's task_scope onto findings and existing coverage_ledger rows,
// and marks task_archives.aggregate_stats with findings_kept_hot=true so global
// FindingStats never double-counts them.
func (d *DB) RehydrateArchivedFindings(
	ctx context.Context,
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	dryRun bool,
) (RehydrateArchiveResult, error) {
	var res RehydrateArchiveResult
	if snapshot == nil {
		return res, fmt.Errorf("nil archive snapshot")
	}
	res.ArchiveID = archiveID
	res.TaskID = snapshot.TaskID

	// 1. Infer authoritative single company_id from archived task_scope / tasks.
	archiveCompanyID := inferArchiveSingleCompanyID(d, snapshot)
	res.CompanyID = archiveCompanyID

	// 2. Decode archived findings.
	rawFindings, err := fillArchiveDefaults("findings", snapshot.Tables["findings"])
	if err != nil {
		return res, fmt.Errorf("fill finding defaults: %w", err)
	}
	rawFindings, err = normalizeArchivedFindingVersions(rawFindings)
	if err != nil {
		return res, fmt.Errorf("normalize finding versions: %w", err)
	}
	findingRows, err := decodeArchiveRows(rawFindings)
	if err != nil {
		return res, fmt.Errorf("decode archived findings: %w", err)
	}
	res.FindingsInPack = len(findingRows)

	if dryRun {
		for _, row := range findingRows {
			fid, ok := jsonInt64(row["id"])
			if !ok {
				continue
			}
			var exists bool
			if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, fid).Scan(&exists); err != nil {
				return res, err
			}
			if exists {
				res.FindingsSkipped++
			} else {
				res.FindingsInserted++
			}
		}
		return res, nil
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck

	// 3. Attribute existing coverage_ledger & task_credentials rows of this archived task.
	if archiveCompanyID != nil && *archiveCompanyID > 0 {
		tag, err := tx.ExecContext(ctx, `UPDATE coverage_ledger SET company_id=$2 WHERE task_id=$1 AND company_id IS NULL`, snapshot.TaskID, *archiveCompanyID)
		if err != nil {
			return res, fmt.Errorf("update archived coverage company_id: %w", err)
		}
		if n, _ := tag.RowsAffected(); n > 0 {
			res.CoverageUpdated = int(n)
		}
		_, _ = tx.ExecContext(ctx, `UPDATE task_credentials SET company_id=$2 WHERE task_id=$1 AND company_id IS NULL`, snapshot.TaskID, *archiveCompanyID)
	}

	// 4. Rehydrate findings with node_id=NULL (exploration_nodes stays cold).
	if len(findingRows) > 0 {
		// Verify the archived task stub still exists before keeping task_id; if deleted, NULL it.
		var taskExists bool
		_ = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, snapshot.TaskID).Scan(&taskExists)

		preparedRows := make([]map[string]any, 0, len(findingRows))
		for _, row := range findingRows {
			row["node_id"] = nil
			if !taskExists {
				row["task_id"] = nil
			}
			// Resolve company_id from live assets first, fallback to archiveCompanyID.
			var assetIDs []int64
			if rawAids, ok := row["asset_ids"]; ok && rawAids != nil {
				if b, err := json.Marshal(rawAids); err == nil {
					_ = json.Unmarshal(b, &assetIDs)
				}
			}
			cid, err := ResolveFindingCompanyIDTx(tx, 0, assetIDs)
			if err != nil {
				return res, fmt.Errorf("resolve finding company: %w", err)
			}
			if cid == nil {
				cid = archiveCompanyID
			}
			if cid != nil && *cid > 0 {
				row["company_id"] = *cid
			} else if existingCID, ok := jsonInt64(row["company_id"]); ok && existingCID > 0 && !rowExists(tx, "companies", existingCID) {
				row["company_id"] = nil
			}
			preparedRows = append(preparedRows, row)
		}
		encoded, err := json.Marshal(preparedRows)
		if err != nil {
			return res, err
		}
		tag, err := tx.ExecContext(ctx, `
INSERT INTO findings
SELECT * FROM json_populate_recordset(NULL::findings, $1::json)
ON CONFLICT (id) DO UPDATE SET
    company_id = COALESCE(findings.company_id, EXCLUDED.company_id)`, string(encoded))
		if err != nil {
			return res, fmt.Errorf("rehydrate findings: %w", err)
		}
		if n, _ := tag.RowsAffected(); n > 0 {
			res.FindingsInserted = int(n)
		}
		res.FindingsSkipped = res.FindingsInPack - res.FindingsInserted
		if res.FindingsSkipped < 0 {
			res.FindingsSkipped = 0
		}

		// 5. Best-effort rehydrate finding traffic evidence snapshots & bindings.
		if snapshots, err := ArchiveEvidenceSnapshots(snapshot); err == nil && len(snapshots) > 0 {
			allowed := map[string]bool{}
			for _, snap := range snapshots {
				if err := InsertEvidenceSnapshotTx(tx, snap); err != nil {
					return res, fmt.Errorf("rehydrate evidence snapshot %s: %w", snap.ID, err)
				}
				allowed[snap.ID] = true
			}
			if bindRows, err := decodeArchiveRows(snapshot.Tables["finding_traffic_bindings"]); err == nil && len(bindRows) > 0 {
				valid := make([]map[string]any, 0, len(bindRows))
				for _, b := range bindRows {
					sid, _ := b["snapshot_id"].(string)
					if !allowed[sid] {
						continue
					}
					fid, ok := jsonInt64(b["finding_id"])
					if !ok || fid <= 0 {
						continue
					}
					var exists bool
					if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, fid).Scan(&exists); err == nil && exists {
						valid = append(valid, b)
					}
				}
				if len(valid) > 0 {
					bRaw, _ := json.Marshal(valid)
					bTag, err := tx.ExecContext(ctx, `INSERT INTO finding_traffic_bindings SELECT * FROM json_populate_recordset(NULL::finding_traffic_bindings,$1::json) ON CONFLICT DO NOTHING`, string(bRaw))
					if err != nil {
						return res, fmt.Errorf("rehydrate traffic bindings: %w", err)
					}
					if n, _ := bTag.RowsAffected(); n > 0 {
						res.TrafficBound = int(n)
					}
					_, _ = tx.ExecContext(ctx, `UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`)
				}
			}
		}
	}

	// 6. Mark this archive as findings_kept_hot=true so FindingStats never double-counts.
	if archiveID > 0 {
		if _, err := tx.ExecContext(ctx, `
UPDATE task_archives
SET aggregate_stats = COALESCE(aggregate_stats, '{}'::jsonb) || '{"findings_kept_hot":true}'::jsonb
WHERE id = $1`, archiveID); err != nil {
			return res, fmt.Errorf("mark archive findings_kept_hot: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

func inferArchiveSingleCompanyID(d *DB, snapshot *TaskArchiveSnapshot) *int64 {
	seen := map[int64]bool{}
	if scopes, err := decodeArchiveRows(snapshot.Tables["task_scope"]); err == nil {
		for _, row := range scopes {
			kind, _ := row["kind"].(string)
			if kind != "company" {
				continue
			}
			if cid, ok := jsonInt64(row["company_id"]); ok && cid > 0 {
				var exists bool
				if d.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id=$1)`, cid).Scan(&exists) == nil && exists {
					seen[cid] = true
				}
			}
		}
	}
	if len(seen) == 0 {
		if tasks, err := decodeArchiveRows(snapshot.Tables["tasks"]); err == nil && len(tasks) == 1 {
			if cid, ok := jsonInt64(tasks[0]["company_id"]); ok && cid > 0 {
				var exists bool
				if d.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id=$1)`, cid).Scan(&exists) == nil && exists {
					seen[cid] = true
				}
			}
		}
	}
	if len(seen) != 1 {
		return nil
	}
	for cid := range seen {
		id := cid
		return &id
	}
	return nil
}
