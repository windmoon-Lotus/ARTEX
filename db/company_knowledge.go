package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Company Knowledge, Multi-SRC Workstream Briefs, and Cross-Run Coverage Layer.
//
// Design invariants:
//   - Additive, idempotent DDL applied outside numbered schema_migrations so
//     future upstream migrations (0037+) never collide on version or checksum.
//   - Strict multi-SRC isolation:
//       * A task scoped to Company A reads/writes only Company A's knowledge.
//       * An unscoped task (no company) reads/writes only company_id IS NULL / 0
//         entries and never leaks any SRC company's findings, coverage, briefs,
//         or credentials.
//       * A multi-company task reads the union of its explicitly attached
//         companies and attributes writes only when an asset/surface resolves
//         unambiguously to a single company.

const (
	MaxWorkstreamFieldRunes = 1500
	MaxWorkstreamTotalRunes = 6000
	DefaultCoverageStaleDay = 90
)

const companyKnowledgeDDL = `
ALTER TABLE findings ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_findings_company ON findings(company_id, created_at DESC);

ALTER TABLE coverage_ledger ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE SET NULL;
ALTER TABLE coverage_ledger ADD COLUMN IF NOT EXISTS revisit_after TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_coverage_ledger_company ON coverage_ledger(company_id, risk_area, surface, updated_at DESC);

ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_task_credentials_company ON task_credentials(company_id, domain, updated_at DESC);

CREATE TABLE IF NOT EXISTS workstream_briefs (
    company_id           BIGINT NOT NULL DEFAULT 0,
    category_id          BIGINT NOT NULL DEFAULT 0,
    summary              TEXT NOT NULL DEFAULT '',
    hypotheses           TEXT NOT NULL DEFAULT '',
    negative_conclusions TEXT NOT NULL DEFAULT '',
    open_questions       TEXT NOT NULL DEFAULT '',
    next_steps           TEXT NOT NULL DEFAULT '',
    updated_by           TEXT NOT NULL DEFAULT '',
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (company_id, category_id)
);
CREATE INDEX IF NOT EXISTS idx_workstream_briefs_company ON workstream_briefs(company_id, updated_at DESC);
`

func ensureCompanyKnowledgeSchema(ctx context.Context, execer schemaExecer) error {
	_, err := execer.ExecContext(ctx, companyKnowledgeDDL)
	return err
}

// BackfillCompanyKnowledge populates company_id on existing findings,
// coverage_ledger, and task_credentials rows where company_id IS NULL.
// Safe and idempotent to call repeatedly (e.g., on startup and after
// rehydrating archived findings).
func (d *DB) BackfillCompanyKnowledge(ctx context.Context) error {
	// 1. Findings: prefer asset attribution (unambiguous single company across linked assets),
	//    then single-company task_scope, then tasks.company_id.
	if _, err := d.ExecContext(ctx, `
UPDATE findings f
SET company_id = sub.company_id
FROM (
    SELECT f2.id, MIN(a.company_id) AS company_id
    FROM findings f2
    CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(f2.asset_ids) = 'array' THEN f2.asset_ids ELSE '[]'::jsonb END
    ) elem(v)
    JOIN assets a ON elem.v ~ '^[0-9]+$' AND a.id = elem.v::bigint AND a.company_id IS NOT NULL
    WHERE f2.company_id IS NULL
    GROUP BY f2.id
    HAVING COUNT(DISTINCT a.company_id) = 1
) sub
WHERE f.id = sub.id AND f.company_id IS NULL`); err != nil {
		return fmt.Errorf("backfill findings.company_id from assets: %w", err)
	}
	if _, err := d.ExecContext(ctx, `
UPDATE findings f
SET company_id = sub.company_id
FROM (
    SELECT ts.task_id, MIN(ts.company_id) AS company_id
    FROM task_scope ts
    WHERE ts.kind = 'company' AND ts.company_id IS NOT NULL
    GROUP BY ts.task_id
    HAVING COUNT(DISTINCT ts.company_id) = 1
) sub
WHERE f.task_id = sub.task_id AND f.company_id IS NULL`); err != nil {
		return fmt.Errorf("backfill findings.company_id from task_scope: %w", err)
	}
	if _, err := d.ExecContext(ctx, `
UPDATE findings f
SET company_id = t.company_id
FROM tasks t
WHERE f.task_id = t.id AND f.company_id IS NULL AND t.company_id IS NOT NULL`); err != nil {
		return fmt.Errorf("backfill findings.company_id from tasks: %w", err)
	}

	// 2. Coverage ledger: first from live single-company task_scope, then tasks.company_id.
	if _, err := d.ExecContext(ctx, `
UPDATE coverage_ledger cl
SET company_id = sub.company_id
FROM (
    SELECT ts.task_id, MIN(ts.company_id) AS company_id
    FROM task_scope ts
    WHERE ts.kind = 'company' AND ts.company_id IS NOT NULL
    GROUP BY ts.task_id
    HAVING COUNT(DISTINCT ts.company_id) = 1
) sub
WHERE cl.task_id = sub.task_id AND cl.company_id IS NULL`); err != nil {
		return fmt.Errorf("backfill coverage_ledger.company_id from task_scope: %w", err)
	}
	if _, err := d.ExecContext(ctx, `
UPDATE coverage_ledger cl
SET company_id = t.company_id
FROM tasks t
WHERE cl.task_id = t.id AND cl.company_id IS NULL AND t.company_id IS NOT NULL`); err != nil {
		return fmt.Errorf("backfill coverage_ledger.company_id from tasks: %w", err)
	}

	// 2b. Coverage ledger rows from archived tasks (whose task_scope was cleared):
	//     resolve hostnames from surface against assets / company_scope.
	if err := d.backfillCoverageHosts(ctx); err != nil {
		return fmt.Errorf("backfill coverage_ledger.company_id from hosts: %w", err)
	}
	// 2c. Propagate unambiguous per-task company_id across sibling coverage rows and findings
	//     (handles relative paths like "/api/login" recorded on archived tasks).
	if _, err := d.ExecContext(ctx, `
UPDATE coverage_ledger cl
SET company_id = sub.company_id
FROM (
    SELECT task_id, MIN(company_id) AS company_id
    FROM (
        SELECT task_id, company_id FROM coverage_ledger WHERE company_id IS NOT NULL
        UNION ALL
        SELECT task_id, company_id FROM findings WHERE task_id IS NOT NULL AND company_id IS NOT NULL
    ) known
    GROUP BY task_id
    HAVING COUNT(DISTINCT company_id) = 1
) sub
WHERE cl.task_id = sub.task_id AND cl.company_id IS NULL`); err != nil {
		return fmt.Errorf("backfill coverage_ledger.company_id from task siblings: %w", err)
	}

	// 3. Task credentials: single-company task_scope, then tasks.company_id, then host match.
	if _, err := d.ExecContext(ctx, `
UPDATE task_credentials tc
SET company_id = sub.company_id
FROM (
    SELECT ts.task_id, MIN(ts.company_id) AS company_id
    FROM task_scope ts
    WHERE ts.kind = 'company' AND ts.company_id IS NOT NULL
    GROUP BY ts.task_id
    HAVING COUNT(DISTINCT ts.company_id) = 1
) sub
WHERE tc.task_id = sub.task_id AND tc.company_id IS NULL`); err != nil {
		return fmt.Errorf("backfill task_credentials.company_id from task_scope: %w", err)
	}
	if _, err := d.ExecContext(ctx, `
UPDATE task_credentials tc
SET company_id = t.company_id
FROM tasks t
WHERE tc.task_id = t.id AND tc.company_id IS NULL AND t.company_id IS NOT NULL`); err != nil {
		return fmt.Errorf("backfill task_credentials.company_id from tasks: %w", err)
	}
	if err := d.backfillCredentialHosts(ctx); err != nil {
		return fmt.Errorf("backfill task_credentials.company_id from hosts: %w", err)
	}
	return nil
}

func extractSurfaceHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip leading HTTP method if present ("GET https://a.b/c" or "POST a.b/c").
	if fields := strings.Fields(s); len(fields) >= 2 {
		switch strings.ToUpper(fields[0]) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			s = fields[1]
		default:
			s = fields[0]
		}
	}
	if strings.HasPrefix(s, "/") {
		return ""
	}
	candidate := s
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return ""
	}
	if net.ParseIP(host) != nil {
		return host
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	return host
}

func resolveHostCompanyID(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, host string) (*int64, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, nil
	}
	rows, err := q.Query(`
SELECT DISTINCT company_id FROM (
    SELECT company_id FROM assets
    WHERE company_id IS NOT NULL
      AND (lower(domain) = $1 OR lower(root_domain) = $1 OR ip = $1)
    UNION
    SELECT company_id FROM company_scope
    WHERE company_id IS NOT NULL AND kind = 'domain' AND domain IS NOT NULL
      AND ($1 = lower(domain) OR $1 LIKE '%.' || lower(domain))
    UNION
    SELECT company_id FROM company_scope
    WHERE company_id IS NOT NULL AND kind IN ('ip','cidr') AND net IS NOT NULL
      AND try_inet($1) IS NOT NULL AND net >>= try_inet($1)
) matched
LIMIT 2`, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Multi-SRC invariant: only attribute when unambiguous (exactly 1 company).
	if len(ids) != 1 {
		return nil, nil
	}
	id := ids[0]
	return &id, nil
}

func (d *DB) backfillCoverageHosts(ctx context.Context) error {
	rows, err := d.QueryContext(ctx, `SELECT id, surface FROM coverage_ledger WHERE company_id IS NULL`)
	if err != nil {
		return err
	}
	type pair struct {
		id      int64
		surface string
	}
	var pending []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.surface); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	cache := map[string]*int64{}
	for _, p := range pending {
		host := extractSurfaceHost(p.surface)
		if host == "" {
			continue
		}
		cid, cached := cache[host]
		if !cached {
			cid, err = resolveHostCompanyID(d, host)
			if err != nil {
				return err
			}
			cache[host] = cid
		}
		if cid != nil && *cid > 0 {
			if _, err := d.ExecContext(ctx, `UPDATE coverage_ledger SET company_id=$2 WHERE id=$1 AND company_id IS NULL`, p.id, *cid); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *DB) backfillCredentialHosts(ctx context.Context) error {
	rows, err := d.QueryContext(ctx, `SELECT id, domain FROM task_credentials WHERE company_id IS NULL`)
	if err != nil {
		return err
	}
	type pair struct {
		id     int64
		domain string
	}
	var pending []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.domain); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	cache := map[string]*int64{}
	for _, p := range pending {
		host := extractSurfaceHost(p.domain)
		if host == "" {
			continue
		}
		cid, cached := cache[host]
		if !cached {
			cid, err = resolveHostCompanyID(d, host)
			if err != nil {
				return err
			}
			cache[host] = cid
		}
		if cid != nil && *cid > 0 {
			if _, err := d.ExecContext(ctx, `UPDATE task_credentials SET company_id=$2 WHERE id=$1 AND company_id IS NULL`, p.id, *cid); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolveTaskCompanyIDs returns the distinct company IDs attached to taskID via
// task_scope(kind='company') or tasks.company_id.
func (d *DB) ResolveTaskCompanyIDs(taskID int64) ([]int64, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT DISTINCT company_id FROM (
    SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL
    UNION
    SELECT company_id FROM tasks WHERE id=$1 AND company_id IS NOT NULL
) c ORDER BY company_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ResolveSingleTaskCompanyIDTx returns the single company ID of taskID, or nil
// when the task has 0 or >1 companies.
func ResolveSingleTaskCompanyIDTx(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID int64) (*int64, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := q.Query(`
SELECT DISTINCT company_id FROM (
    SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL
    UNION
    SELECT company_id FROM tasks WHERE id=$1 AND company_id IS NOT NULL
) c LIMIT 2`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) != 1 {
		return nil, nil
	}
	id := ids[0]
	return &id, nil
}

// ResolveFindingCompanyIDTx infers the owning company for a finding: first from
// its anchored assets (when unambiguous), then from its task's single company scope.
func ResolveFindingCompanyIDTx(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID int64, assetIDs []int64) (*int64, error) {
	if len(assetIDs) > 0 {
		rows, err := q.Query(`SELECT DISTINCT company_id FROM assets WHERE id = ANY($1::bigint[]) AND company_id IS NOT NULL LIMIT 2`, formatBigintArray(assetIDs))
		if err != nil {
			return nil, err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		if len(ids) == 1 {
			id := ids[0]
			return &id, nil
		}
	}
	return ResolveSingleTaskCompanyIDTx(q, taskID)
}

// ResolveSurfaceCompanyIDTx infers the company for a coverage_ledger entry:
// single-company task scope first, then unambiguous hostname lookup on surface.
func ResolveSurfaceCompanyIDTx(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID int64, surface string) (*int64, error) {
	if cid, err := ResolveSingleTaskCompanyIDTx(q, taskID); err != nil || cid != nil {
		return cid, err
	}
	host := extractSurfaceHost(surface)
	if host == "" {
		return nil, nil
	}
	return resolveHostCompanyID(q, host)
}

// --- Read/Write Models for Company Knowledge & Workstream Briefs ---

type CompanyKnowledgeFinding struct {
	ID                 int64     `json:"id"`
	TaskID             *int64    `json:"task_id,omitempty"`
	NodeID             *int64    `json:"node_id,omitempty"`
	CompanyID          *int64    `json:"company_id,omitempty"`
	VulnClass          string    `json:"vulnclass"`
	Name               string    `json:"name"`
	Severity           string    `json:"severity"`
	Status             string    `json:"status"`
	ReportState        string    `json:"report_state"`
	VerificationStatus string    `json:"verification_status"`
	Summary            string    `json:"summary"`
	TaskDescription    string    `json:"task_description,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
}

type CompanyCoverageItem struct {
	Surface      string     `json:"surface"`
	RiskArea     string     `json:"risk_area"`
	Actor        string     `json:"actor,omitempty"`
	Outcome      string     `json:"outcome"`
	Evidence     string     `json:"evidence,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	TaskID       int64      `json:"task_id"`
	CompanyID    *int64     `json:"company_id,omitempty"`
	RevisitAfter *time.Time `json:"revisit_after,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
	TestCount    int        `json:"test_count"`
}

type CompanyCoverageGap struct {
	Kind         string     `json:"kind"` // needs_follow_up | stale | untested_asset
	Surface      string     `json:"surface"`
	RiskArea     string     `json:"risk_area,omitempty"`
	Outcome      string     `json:"outcome,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	LastTestedAt *time.Time `json:"last_tested_at,omitempty"`
	StaleDays    int        `json:"stale_days,omitempty"`
	AssetID      int64      `json:"asset_id,omitempty"`
	AssetType    string     `json:"asset_type,omitempty"`
}

type CompanyLessonItem struct {
	ID           int64     `json:"id"`
	Kind         string    `json:"kind"`
	Cue          string    `json:"cue"`
	Action       string    `json:"action"`
	Status       string    `json:"status"`
	SupportCount int       `json:"support_count"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type WorkstreamBrief struct {
	CompanyID           int64     `json:"company_id"`
	CategoryID          int64     `json:"category_id"`
	CategoryName        string    `json:"category_name,omitempty"`
	Summary             string    `json:"summary"`
	Hypotheses          string    `json:"hypotheses"`
	NegativeConclusions string    `json:"negative_conclusions"`
	OpenQuestions       string    `json:"open_questions"`
	NextSteps           string    `json:"next_steps"`
	UpdatedBy           string    `json:"updated_by,omitempty"`
	UpdatedAt           time.Time `json:"updated_at"`
}

type WorkstreamBriefPatch struct {
	Summary             *string
	Hypotheses          *string
	NegativeConclusions *string
	OpenQuestions       *string
	NextSteps           *string
	UpdatedBy           string
}

type CompanyBrief struct {
	CompanyID          int64                     `json:"company_id"`
	CompanyName        string                    `json:"company_name"`
	AssetCounts        map[string]int            `json:"asset_counts"`
	TotalAssets        int                       `json:"total_assets"`
	FindingTotal       int                       `json:"finding_total"`
	FindingsBySeverity map[string]int            `json:"findings_by_severity"`
	FindingsByStatus   map[string]int            `json:"findings_by_status"`
	CoverageTotal      int                       `json:"coverage_total"`
	CoverageByOutcome  map[string]int            `json:"coverage_by_outcome"`
	FollowUpCount      int                       `json:"follow_up_count"`
	StaleCount         int                       `json:"stale_count"`
	LiveTaskCounts     map[string]int            `json:"live_task_counts"`
	ArchivedTaskCount  int                       `json:"archived_task_count"`
	Workstreams        []WorkstreamBrief         `json:"workstreams"`
	RecentFindings     []CompanyKnowledgeFinding `json:"recent_findings"`
}

type TaskBriefMeta struct {
	TaskID      int64
	Name        string
	Description string
	Goal        string
	CategoryID  int64
	CompanyIDs  []int64
}

func (d *DB) TaskBriefMeta(taskID int64) (*TaskBriefMeta, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var m TaskBriefMeta
	m.TaskID = taskID
	var catID sql.NullInt64
	err := d.QueryRow(`SELECT COALESCE(name,''), description, goal, category_id FROM tasks WHERE id=$1`, taskID).
		Scan(&m.Name, &m.Description, &m.Goal, &catID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if catID.Valid {
		m.CategoryID = catID.Int64
	}
	m.CompanyIDs, err = d.ResolveTaskCompanyIDs(taskID)
	return &m, err
}

func escapeILIKE(q string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.TrimSpace(q))
}

func truncateKnowledgeRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "..."
}

// SearchCompanyFindings searches hot findings strictly scoped to companyIDs
// (when empty, searches only unscoped findings with company_id IS NULL).
func (d *DB) SearchCompanyFindings(companyIDs []int64, query, severity, vulnclass string, limit int) ([]CompanyKnowledgeFinding, error) {
	if limit <= 0 {
		limit = 15
	}
	if limit > 50 {
		limit = 50
	}
	var conds []string
	var args []any
	if len(companyIDs) == 0 {
		conds = append(conds, "f.company_id IS NULL")
	} else {
		args = append(args, formatBigintArray(companyIDs))
		p := len(args)
		conds = append(conds, fmt.Sprintf(`(
			f.company_id = ANY($%d::bigint[])
			OR EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END) elem(v)
				JOIN assets a ON elem.v ~ '^[0-9]+$' AND a.id = elem.v::bigint
				WHERE a.company_id = ANY($%d::bigint[])
			)
		)`, p, p))
	}
	if sev := strings.ToLower(strings.TrimSpace(severity)); sev != "" {
		args = append(args, sev)
		conds = append(conds, fmt.Sprintf("lower(f.severity) = $%d", len(args)))
	}
	if vc := strings.TrimSpace(vulnclass); vc != "" {
		args = append(args, "%"+escapeILIKE(vc)+"%")
		conds = append(conds, fmt.Sprintf("f.vulnclass ILIKE $%d ESCAPE '\\'", len(args)))
	}
	if q := strings.TrimSpace(query); q != "" {
		args = append(args, "%"+escapeILIKE(q)+"%")
		p := len(args)
		conds = append(conds, fmt.Sprintf(`(
			COALESCE(f.name,'') ILIKE $%d ESCAPE '\' OR
			f.vulnclass ILIKE $%d ESCAPE '\' OR
			f.summary ILIKE $%d ESCAPE '\' OR
			f.evidence ILIKE $%d ESCAPE '\'
		)`, p, p, p, p))
	}
	args = append(args, limit)
	sqlStr := fmt.Sprintf(`
SELECT f.id, f.task_id, f.node_id, f.company_id, f.vulnclass, COALESCE(f.name,''), f.severity,
       COALESCE(f.status,'pending'), COALESCE(f.report_state,'none'), COALESCE(f.verification_status,'unverified'),
       f.summary, COALESCE(NULLIF(t.description,''), ta.task_description, ''), f.created_at
FROM findings f
LEFT JOIN tasks t ON t.id = f.task_id
LEFT JOIN task_archives ta ON ta.task_id = f.task_id
WHERE %s
ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
         f.created_at DESC
LIMIT $%d`, strings.Join(conds, " AND "), len(args))

	rows, err := d.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CompanyKnowledgeFinding{}
	for rows.Next() {
		var item CompanyKnowledgeFinding
		if err := rows.Scan(&item.ID, &item.TaskID, &item.NodeID, &item.CompanyID, &item.VulnClass, &item.Name,
			&item.Severity, &item.Status, &item.ReportState, &item.VerificationStatus, &item.Summary,
			&item.TaskDescription, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Name = cleanFindingDisplayName(item.Name, item.Summary, item.VulnClass)
		item.Summary = truncateKnowledgeRunes(item.Summary, 320)
		item.TaskDescription = truncateKnowledgeRunes(item.TaskDescription, 120)
		out = append(out, item)
	}
	return out, rows.Err()
}

func cleanFindingDisplayName(name, summary, vulnclass string) string {
	if s := strings.Join(strings.Fields(name), " "); s != "" {
		return s
	}
	for _, line := range strings.Split(summary, "\n") {
		if s := strings.Join(strings.Fields(line), " "); s != "" {
			return truncateKnowledgeRunes(s, 120)
		}
	}
	return strings.Join(strings.Fields(vulnclass), " ")
}

// SearchCompanyCoverage queries the deduplicated latest-per-(surface, risk_area)
// view of coverage_ledger strictly scoped to companyIDs.
func (d *DB) SearchCompanyCoverage(companyIDs []int64, query, riskArea, outcome string, limit int) ([]CompanyCoverageItem, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 60 {
		limit = 60
	}
	var baseConds []string
	var args []any
	if len(companyIDs) == 0 {
		baseConds = append(baseConds, "company_id IS NULL")
	} else {
		args = append(args, formatBigintArray(companyIDs))
		baseConds = append(baseConds, fmt.Sprintf("company_id = ANY($%d::bigint[])", len(args)))
	}
	var outerConds []string
	if ra := strings.ToLower(strings.TrimSpace(riskArea)); ra != "" {
		args = append(args, "%"+escapeILIKE(ra)+"%")
		outerConds = append(outerConds, fmt.Sprintf("risk_area ILIKE $%d ESCAPE '\\'", len(args)))
	}
	if oc := strings.ToLower(strings.TrimSpace(outcome)); oc != "" {
		args = append(args, oc)
		outerConds = append(outerConds, fmt.Sprintf("outcome = $%d", len(args)))
	}
	if q := strings.TrimSpace(query); q != "" {
		args = append(args, "%"+escapeILIKE(q)+"%")
		p := len(args)
		outerConds = append(outerConds, fmt.Sprintf(`(
			surface ILIKE $%d ESCAPE '\' OR
			risk_area ILIKE $%d ESCAPE '\' OR
			evidence ILIKE $%d ESCAPE '\' OR
			reason ILIKE $%d ESCAPE '\'
		)`, p, p, p, p))
	}
	outerWhere := ""
	if len(outerConds) > 0 {
		outerWhere = "WHERE " + strings.Join(outerConds, " AND ")
	}
	args = append(args, limit)
	sqlStr := fmt.Sprintf(`
WITH scoped AS (
    SELECT surface, risk_area, COALESCE(actor,'') AS actor, outcome, evidence, reason,
           task_id, company_id, revisit_after, updated_at,
           COUNT(*) OVER (PARTITION BY surface, risk_area) AS test_count,
           ROW_NUMBER() OVER (PARTITION BY surface, risk_area ORDER BY updated_at DESC, id DESC) AS rn
    FROM coverage_ledger
    WHERE %s
), latest AS (
    SELECT surface, risk_area, actor, outcome, evidence, reason, task_id, company_id, revisit_after, updated_at, test_count
    FROM scoped WHERE rn = 1
)
SELECT surface, risk_area, actor, outcome, evidence, reason, task_id, company_id, revisit_after, updated_at, test_count
FROM latest
%s
ORDER BY updated_at DESC
LIMIT $%d`, strings.Join(baseConds, " AND "), outerWhere, len(args))

	rows, err := d.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CompanyCoverageItem{}
	for rows.Next() {
		var item CompanyCoverageItem
		if err := rows.Scan(&item.Surface, &item.RiskArea, &item.Actor, &item.Outcome,
			&item.Evidence, &item.Reason, &item.TaskID, &item.CompanyID,
			&item.RevisitAfter, &item.UpdatedAt, &item.TestCount); err != nil {
			return nil, err
		}
		item.Evidence = truncateKnowledgeRunes(item.Evidence, 220)
		item.Reason = truncateKnowledgeRunes(item.Reason, 220)
		out = append(out, item)
	}
	return out, rows.Err()
}

// SearchCompanyLessons queries non-retired rsi_lessons scoped to companyIDs.
func (d *DB) SearchCompanyLessons(companyIDs []int64, query string, limit int) ([]CompanyLessonItem, error) {
	if limit <= 0 {
		limit = 15
	}
	if limit > 40 {
		limit = 40
	}
	var conds []string
	var args []any
	conds = append(conds, "l.status <> 'retired'")
	if len(companyIDs) == 0 {
		conds = append(conds, "l.company_id IS NULL")
	} else {
		args = append(args, formatBigintArray(companyIDs))
		conds = append(conds, fmt.Sprintf("l.company_id = ANY($%d::bigint[])", len(args)))
	}
	if q := strings.TrimSpace(query); q != "" {
		args = append(args, "%"+escapeILIKE(q)+"%")
		p := len(args)
		conds = append(conds, fmt.Sprintf("(l.cue ILIKE $%d ESCAPE '\\' OR l.action ILIKE $%d ESCAPE '\\')", p, p))
	}
	args = append(args, limit)
	sqlStr := fmt.Sprintf(`
SELECT l.id, l.kind, l.cue, l.action, l.status,
       (SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id = l.id AND e.withdrawn_at IS NULL) AS support_count,
       l.updated_at
FROM rsi_lessons l
WHERE %s
ORDER BY CASE l.kind WHEN 'positive' THEN 1 WHEN 'negative' THEN 2 ELSE 3 END, support_count DESC, l.updated_at DESC
LIMIT $%d`, strings.Join(conds, " AND "), len(args))

	rows, err := d.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CompanyLessonItem{}
	for rows.Next() {
		var item CompanyLessonItem
		if err := rows.Scan(&item.ID, &item.Kind, &item.Cue, &item.Action, &item.Status, &item.SupportCount, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListCompanyCoverageGaps returns prioritized coverage gaps for companyIDs:
// 1) needs_follow_up ledger items, 2) stale / revisit-due ledger items,
// 3) untested company assets (when companyIDs is non-empty).
func (d *DB) ListCompanyCoverageGaps(companyIDs []int64, surfacePrefix, riskArea string, staleDays, limit int) ([]CompanyCoverageGap, error) {
	if staleDays <= 0 {
		staleDays = DefaultCoverageStaleDay
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	out := []CompanyCoverageGap{}

	var baseConds []string
	var args []any
	if len(companyIDs) == 0 {
		baseConds = append(baseConds, "company_id IS NULL")
	} else {
		args = append(args, formatBigintArray(companyIDs))
		baseConds = append(baseConds, fmt.Sprintf("company_id = ANY($%d::bigint[])", len(args)))
	}
	var filterConds []string
	if sp := strings.TrimSpace(surfacePrefix); sp != "" {
		args = append(args, "%"+escapeILIKE(sp)+"%")
		filterConds = append(filterConds, fmt.Sprintf("surface ILIKE $%d ESCAPE '\\'", len(args)))
	}
	if ra := strings.ToLower(strings.TrimSpace(riskArea)); ra != "" {
		args = append(args, "%"+escapeILIKE(ra)+"%")
		filterConds = append(filterConds, fmt.Sprintf("risk_area ILIKE $%d ESCAPE '\\'", len(args)))
	}
	args = append(args, staleDays)
	staleArg := len(args)
	args = append(args, limit)
	limitArg := len(args)
	extraFilter := ""
	if len(filterConds) > 0 {
		extraFilter = " AND " + strings.Join(filterConds, " AND ")
	}
	sqlLedger := fmt.Sprintf(`
WITH latest AS (
    SELECT DISTINCT ON (surface, risk_area)
           surface, risk_area, outcome, reason, revisit_after, updated_at
    FROM coverage_ledger
    WHERE %s
    ORDER BY surface, risk_area, updated_at DESC, id DESC
)
SELECT CASE WHEN outcome = 'needs_follow_up' THEN 'needs_follow_up' ELSE 'stale' END AS kind,
       surface, risk_area, outcome, reason, updated_at,
       GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - updated_at)) / 86400))::int AS age_days
FROM latest
WHERE (
    outcome = 'needs_follow_up'
    OR (revisit_after IS NOT NULL AND revisit_after <= now())
    OR updated_at < now() - make_interval(days => $%d)
)%s
ORDER BY CASE WHEN outcome = 'needs_follow_up' THEN 0 ELSE 1 END, updated_at ASC
LIMIT $%d`, strings.Join(baseConds, " AND "), staleArg, extraFilter, limitArg)

	rows, err := d.Query(sqlLedger, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var g CompanyCoverageGap
		var ts time.Time
		if err := rows.Scan(&g.Kind, &g.Surface, &g.RiskArea, &g.Outcome, &g.Reason, &ts, &g.StaleDays); err != nil {
			rows.Close()
			return nil, err
		}
		g.LastTestedAt = &ts
		g.Reason = truncateKnowledgeRunes(g.Reason, 180)
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Fill remaining slots with untested company assets (only when company-scoped and riskArea not narrowing strictly to ledger).
	remaining := limit - len(out)
	if remaining > 0 && len(companyIDs) > 0 {
		aArgs := []any{formatBigintArray(companyIDs)}
		aConds := []string{
			"a.company_id = ANY($1::bigint[])",
			"a.type IN ('endpoint','service','subdomain','app','ip')",
			`NOT EXISTS (
				SELECT 1 FROM coverage_ledger cl
				WHERE cl.company_id = a.company_id
				  AND (
				      (COALESCE(a.url,'') <> '' AND strpos(lower(cl.surface), lower(a.url)) > 0)
				      OR (COALESCE(a.domain,'') <> '' AND strpos(lower(cl.surface), lower(a.domain)) > 0)
				      OR (COALESCE(a.ip,'') <> '' AND strpos(lower(cl.surface), lower(a.ip)) > 0)
				  )
			)`,
			`NOT EXISTS (
				SELECT 1 FROM exploration_anchors ea
				JOIN exploration_nodes en ON en.id = ea.node_id AND en.kind = 'fact'
				WHERE ea.asset_id = a.id
			)`,
		}
		if sp := strings.TrimSpace(surfacePrefix); sp != "" {
			aArgs = append(aArgs, "%"+escapeILIKE(sp)+"%")
			p := len(aArgs)
			aConds = append(aConds, fmt.Sprintf("(COALESCE(a.url,'') ILIKE $%d ESCAPE '\\' OR COALESCE(a.domain,'') ILIKE $%d ESCAPE '\\' OR COALESCE(a.ip,'') ILIKE $%d ESCAPE '\\')", p, p, p))
		}
		aArgs = append(aArgs, remaining)
		sqlAssets := fmt.Sprintf(`
SELECT a.id, a.type, COALESCE(NULLIF(a.url,''), NULLIF(a.domain,''), NULLIF(a.ip,''), NULLIF(a.app_name,''), a.root_domain, '') AS label
FROM assets a
WHERE %s
ORDER BY CASE a.type WHEN 'endpoint' THEN 1 WHEN 'service' THEN 2 WHEN 'app' THEN 3 WHEN 'subdomain' THEN 4 ELSE 5 END, a.id DESC
LIMIT $%d`, strings.Join(aConds, " AND "), len(aArgs))
		aRows, err := d.Query(sqlAssets, aArgs...)
		if err != nil {
			return nil, err
		}
		for aRows.Next() {
			var g CompanyCoverageGap
			g.Kind = "untested_asset"
			if err := aRows.Scan(&g.AssetID, &g.AssetType, &g.Surface); err != nil {
				aRows.Close()
				return nil, err
			}
			if g.Surface != "" {
				out = append(out, g)
			}
		}
		if err := aRows.Err(); err != nil {
			aRows.Close()
			return nil, err
		}
		aRows.Close()
	}

	return out, nil
}

// GetWorkstreamBrief fetches one workstream brief for (companyID, categoryID).
// Returns nil, nil if none has been written yet.
func (d *DB) GetWorkstreamBrief(companyID, categoryID int64) (*WorkstreamBrief, error) {
	if companyID < 0 {
		companyID = 0
	}
	if categoryID < 0 {
		categoryID = 0
	}
	var b WorkstreamBrief
	err := d.QueryRow(`
SELECT wb.company_id, wb.category_id, COALESCE(tc.name, ''), wb.summary, wb.hypotheses,
       wb.negative_conclusions, wb.open_questions, wb.next_steps, wb.updated_by, wb.updated_at
FROM workstream_briefs wb
LEFT JOIN task_categories tc ON tc.id = wb.category_id
WHERE wb.company_id = $1 AND wb.category_id = $2`, companyID, categoryID).
		Scan(&b.CompanyID, &b.CategoryID, &b.CategoryName, &b.Summary, &b.Hypotheses,
			&b.NegativeConclusions, &b.OpenQuestions, &b.NextSteps, &b.UpdatedBy, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// ListWorkstreamBriefs lists all workstream briefs belonging strictly to companyID.
func (d *DB) ListWorkstreamBriefs(companyID int64) ([]WorkstreamBrief, error) {
	if companyID < 0 {
		companyID = 0
	}
	rows, err := d.Query(`
SELECT wb.company_id, wb.category_id, COALESCE(tc.name, ''), wb.summary, wb.hypotheses,
       wb.negative_conclusions, wb.open_questions, wb.next_steps, wb.updated_by, wb.updated_at
FROM workstream_briefs wb
LEFT JOIN task_categories tc ON tc.id = wb.category_id
WHERE wb.company_id = $1
ORDER BY wb.category_id = 0 DESC, wb.updated_at DESC`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WorkstreamBrief{}
	for rows.Next() {
		var b WorkstreamBrief
		if err := rows.Scan(&b.CompanyID, &b.CategoryID, &b.CategoryName, &b.Summary, &b.Hypotheses,
			&b.NegativeConclusions, &b.OpenQuestions, &b.NextSteps, &b.UpdatedBy, &b.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// UpsertWorkstreamBrief updates one (companyID, categoryID) workstream brief.
// Only non-nil patch fields are modified; total size is bounded so prompts never bloat.
func (d *DB) UpsertWorkstreamBrief(companyID, categoryID int64, patch WorkstreamBriefPatch) (*WorkstreamBrief, error) {
	if companyID < 0 || categoryID < 0 {
		return nil, errors.New("company_id and category_id must be non-negative")
	}
	cur, err := d.GetWorkstreamBrief(companyID, categoryID)
	if err != nil {
		return nil, err
	}
	next := WorkstreamBrief{CompanyID: companyID, CategoryID: categoryID}
	if cur != nil {
		next = *cur
	}
	apply := func(dst *string, src *string, name string) error {
		if src == nil {
			return nil
		}
		v := strings.TrimSpace(*src)
		if utf8.RuneCountInString(v) > MaxWorkstreamFieldRunes {
			return fmt.Errorf("%s too long (max %d chars)", name, MaxWorkstreamFieldRunes)
		}
		*dst = v
		return nil
	}
	if err := apply(&next.Summary, patch.Summary, "summary"); err != nil {
		return nil, err
	}
	if err := apply(&next.Hypotheses, patch.Hypotheses, "hypotheses"); err != nil {
		return nil, err
	}
	if err := apply(&next.NegativeConclusions, patch.NegativeConclusions, "negative_conclusions"); err != nil {
		return nil, err
	}
	if err := apply(&next.OpenQuestions, patch.OpenQuestions, "open_questions"); err != nil {
		return nil, err
	}
	if err := apply(&next.NextSteps, patch.NextSteps, "next_steps"); err != nil {
		return nil, err
	}
	totalRunes := utf8.RuneCountInString(next.Summary) +
		utf8.RuneCountInString(next.Hypotheses) +
		utf8.RuneCountInString(next.NegativeConclusions) +
		utf8.RuneCountInString(next.OpenQuestions) +
		utf8.RuneCountInString(next.NextSteps)
	if totalRunes > MaxWorkstreamTotalRunes {
		return nil, fmt.Errorf("workstream brief total length %d exceeds max %d chars; keep it concise", totalRunes, MaxWorkstreamTotalRunes)
	}
	next.UpdatedBy = strings.TrimSpace(patch.UpdatedBy)
	if err := d.QueryRow(`
INSERT INTO workstream_briefs(company_id, category_id, summary, hypotheses, negative_conclusions, open_questions, next_steps, updated_by, updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())
ON CONFLICT(company_id, category_id) DO UPDATE SET
    summary = EXCLUDED.summary,
    hypotheses = EXCLUDED.hypotheses,
    negative_conclusions = EXCLUDED.negative_conclusions,
    open_questions = EXCLUDED.open_questions,
    next_steps = EXCLUDED.next_steps,
    updated_by = EXCLUDED.updated_by,
    updated_at = now()
RETURNING updated_at`,
		next.CompanyID, next.CategoryID, next.Summary, next.Hypotheses,
		next.NegativeConclusions, next.OpenQuestions, next.NextSteps, next.UpdatedBy).
		Scan(&next.UpdatedAt); err != nil {
		return nil, err
	}
	if categoryID > 0 {
		_ = d.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, categoryID).Scan(&next.CategoryName)
	}
	return &next, nil
}

// GetCompanyBrief computes a compact, bounded executive summary for one SRC company.
func (d *DB) GetCompanyBrief(companyID int64, recentFindingLimit int) (*CompanyBrief, error) {
	if companyID <= 0 {
		return nil, errors.New("company_id must be positive")
	}
	if recentFindingLimit <= 0 {
		recentFindingLimit = 10
	}
	if recentFindingLimit > 25 {
		recentFindingLimit = 25
	}
	brief := &CompanyBrief{
		CompanyID:          companyID,
		AssetCounts:        map[string]int{},
		FindingsBySeverity: map[string]int{},
		FindingsByStatus:   map[string]int{},
		CoverageByOutcome:  map[string]int{},
		LiveTaskCounts:     map[string]int{},
		Workstreams:        []WorkstreamBrief{},
		RecentFindings:     []CompanyKnowledgeFinding{},
	}
	if err := d.QueryRow(`SELECT name FROM companies WHERE id=$1`, companyID).Scan(&brief.CompanyName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("company %d not found", companyID)
		}
		return nil, err
	}

	// Assets by type
	if rows, err := d.Query(`SELECT type, COUNT(*) FROM assets WHERE company_id=$1 GROUP BY type`, companyID); err == nil {
		for rows.Next() {
			var typ string
			var cnt int
			if rows.Scan(&typ, &cnt) == nil {
				brief.AssetCounts[typ] = cnt
				brief.TotalAssets += cnt
			}
		}
		rows.Close()
	}

	// Hot findings counts for this company
	if rows, err := d.Query(`
SELECT lower(COALESCE(NULLIF(f.severity,''),'unknown')), COALESCE(NULLIF(f.status,''),'pending'), COUNT(*)
FROM findings f
WHERE f.company_id = $1
   OR EXISTS (
       SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END) elem(v)
       JOIN assets a ON elem.v ~ '^[0-9]+$' AND a.id = elem.v::bigint
       WHERE a.company_id = $1
   )
GROUP BY 1, 2`, companyID); err == nil {
		for rows.Next() {
			var sev, st string
			var cnt int
			if rows.Scan(&sev, &st, &cnt) == nil {
				brief.FindingTotal += cnt
				brief.FindingsBySeverity[sev] += cnt
				brief.FindingsByStatus[st] += cnt
			}
		}
		rows.Close()
	}

	// Deduplicated coverage ledger summary
	if rows, err := d.Query(`
WITH latest AS (
    SELECT DISTINCT ON (surface, risk_area) outcome, revisit_after, updated_at
    FROM coverage_ledger
    WHERE company_id = $1
    ORDER BY surface, risk_area, updated_at DESC, id DESC
)
SELECT outcome, COUNT(*),
       COUNT(*) FILTER (WHERE (revisit_after IS NOT NULL AND revisit_after <= now()) OR updated_at < now() - make_interval(days => $2))
FROM latest
GROUP BY outcome`, companyID, DefaultCoverageStaleDay); err == nil {
		for rows.Next() {
			var outcome string
			var cnt, stale int
			if rows.Scan(&outcome, &cnt, &stale) == nil {
				brief.CoverageTotal += cnt
				brief.CoverageByOutcome[outcome] = cnt
				if outcome == OutcomeNeedsFollowUp {
					brief.FollowUpCount += cnt
				}
				brief.StaleCount += stale
			}
		}
		rows.Close()
	}

	// Live tasks scoped to this company
	if rows, err := d.Query(`
SELECT t.status || CASE WHEN t.paused THEN '(paused)' ELSE '' END, COUNT(DISTINCT t.id)
FROM tasks t
LEFT JOIN task_scope ts ON ts.task_id = t.id AND ts.kind = 'company'
WHERE t.deleted_at IS NULL AND (t.company_id = $1 OR ts.company_id = $1)
GROUP BY 1`, companyID); err == nil {
		for rows.Next() {
			var st string
			var cnt int
			if rows.Scan(&st, &cnt) == nil {
				brief.LiveTaskCounts[st] = cnt
			}
		}
		rows.Close()
	}

	// Approximate archived tasks tied to this company (via findings or coverage_ledger)
	_ = d.QueryRow(`
SELECT COUNT(DISTINCT task_id) FROM (
    SELECT f.task_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.company_id=$1 AND t.archived_at IS NOT NULL
    UNION
    SELECT cl.task_id FROM coverage_ledger cl JOIN tasks t ON t.id=cl.task_id WHERE cl.company_id=$1 AND t.archived_at IS NOT NULL
) arch`, companyID).Scan(&brief.ArchivedTaskCount)

	brief.Workstreams, _ = d.ListWorkstreamBriefs(companyID)
	brief.RecentFindings, _ = d.SearchCompanyFindings([]int64{companyID}, "", "", "", recentFindingLimit)
	return brief, nil
}

// Thin wrappers on ExplorationStore & AssetStore for ToolSet ergonomics.

func (s *ExplorationStore) ResolveTaskCompanyIDs(taskID int64) ([]int64, error) {
	return s.db.ResolveTaskCompanyIDs(taskID)
}

func (s *ExplorationStore) TaskBriefMeta(taskID int64) (*TaskBriefMeta, error) {
	return s.db.TaskBriefMeta(taskID)
}

func (s *ExplorationStore) SearchCompanyFindings(companyIDs []int64, query, severity, vulnclass string, limit int) ([]CompanyKnowledgeFinding, error) {
	return s.db.SearchCompanyFindings(companyIDs, query, severity, vulnclass, limit)
}

func (s *ExplorationStore) SearchCompanyCoverage(companyIDs []int64, query, riskArea, outcome string, limit int) ([]CompanyCoverageItem, error) {
	return s.db.SearchCompanyCoverage(companyIDs, query, riskArea, outcome, limit)
}

func (s *ExplorationStore) SearchCompanyLessons(companyIDs []int64, query string, limit int) ([]CompanyLessonItem, error) {
	return s.db.SearchCompanyLessons(companyIDs, query, limit)
}

func (s *ExplorationStore) ListCompanyCoverageGaps(companyIDs []int64, surfacePrefix, riskArea string, staleDays, limit int) ([]CompanyCoverageGap, error) {
	return s.db.ListCompanyCoverageGaps(companyIDs, surfacePrefix, riskArea, staleDays, limit)
}

func (s *ExplorationStore) GetWorkstreamBrief(companyID, categoryID int64) (*WorkstreamBrief, error) {
	return s.db.GetWorkstreamBrief(companyID, categoryID)
}

func (s *ExplorationStore) ListWorkstreamBriefs(companyID int64) ([]WorkstreamBrief, error) {
	return s.db.ListWorkstreamBriefs(companyID)
}

func (s *ExplorationStore) UpsertWorkstreamBrief(companyID, categoryID int64, patch WorkstreamBriefPatch) (*WorkstreamBrief, error) {
	return s.db.UpsertWorkstreamBrief(companyID, categoryID, patch)
}

func (s *ExplorationStore) GetCompanyBrief(companyID int64, recentFindingLimit int) (*CompanyBrief, error) {
	return s.db.GetCompanyBrief(companyID, recentFindingLimit)
}

func (s *ExplorationStore) DB() *DB { return s.db }

func (s *AssetStore) DB() *DB { return s.db }

// FormatSortedMapCounts formats map[string]int deterministically for compact prompt lines.
func FormatSortedMapCounts(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "none"
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
