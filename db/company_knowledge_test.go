package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func openCompanyTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestArchiveKeepsFindingsHotNoDoubleCountAndRestoreRelinks(t *testing.T) {
	d := openCompanyTestDB(t)
	ctx := context.Background()

	// Create a company and a task scoped to it.
	compID, err := d.Companies().UpsertByName("SRC-ArchiveHot-" + fmt.Sprint(time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive hot finding test", "verify finding survives archive", TaskCreateOptions{
		CompanyIDs: []int64{compID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	// Record a finding and a coverage ledger entry.
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID:    task.ID,
		VulnClass: "idor",
		Name:      "Archived Task Hot IDOR",
		Severity:  SeverityHigh,
		Summary:   "GET /api/v1/orders/123 leaks another user order",
		Evidence:  "HTTP 200 with victim email",
		Worker:    "worker-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().RecordCoverage(task.ID, CoverageEntry{
		Surface:  "https://api.example-hot.test/v1/orders",
		RiskArea: "idor",
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact #1",
		Worker:   "worker-1",
	}); err != nil {
		t.Fatal(err)
	}

	// Queue + Snapshot + Complete Archive.
	arch, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(arch.ID, snap, "/tmp/test.tar.zst", "deadbeef", 100, 50); err != nil {
		t.Fatal(err)
	}

	// 1. Finding MUST still be hot in findings table with node_id=NULL and company_id preserved.
	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f == nil {
		t.Fatalf("expected archived task finding #%d to stay hot, got %v err=%v", rec.FindingID, f, err)
	}
	if f.NodeID != nil {
		t.Fatalf("expected node_id=NULL after archive, got %v", *f.NodeID)
	}
	if f.TaskDescription != "archive hot finding test" {
		t.Fatalf("expected archived task_description fallback, got %q", f.TaskDescription)
	}

	// 2. Company filter must still see the archived finding.
	compFindings, err := d.SearchCompanyFindings([]int64{compID}, "", "", "", 20)
	if err != nil || len(compFindings) != 1 || compFindings[0].ID != rec.FindingID {
		t.Fatalf("expected 1 company finding after archive, got %+v err=%v", compFindings, err)
	}

	// 3. Global FindingStats must NOT double-count the kept-hot finding.
	beforeStats, err := d.FindingStatsForCompany(fmt.Sprint(compID))
	if err != nil {
		t.Fatal(err)
	}
	if beforeStats.Total != 1 {
		t.Fatalf("expected company FindingStats.Total=1, got %d", beforeStats.Total)
	}
	coldAggs, err := d.ArchivedColdFindingStats()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range coldAggs {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if kept, _ := m["findings_kept_hot"].(bool); kept {
			t.Fatalf("ArchivedColdFindingStats must exclude findings_kept_hot archives")
		}
	}

	// 4. Cross-task dedup on a brand-new task under the same company MUST see the archived finding.
	task2, err := d.CreateTaskWithOptions("new run", "check dedup", TaskCreateOptions{
		CompanyIDs: []int64{compID},
	})
	if err != nil {
		t.Fatal(err)
	}
	dedupPool, err := d.Exploration(task2.ExplorationID).FindingsForCompanies([]int64{compID}, task2.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(dedupPool) != 1 || dedupPool[0].FindingID != rec.FindingID || dedupPool[0].ID != 0 {
		t.Fatalf("expected archived finding in FindingsForCompanies pool, got %+v", dedupPool)
	}

	// 5. Mutate finding status while archived, then Restore the archive:
	//    Restore must re-link node_id WITHOUT clobbering the newer status!
	if _, err := d.SetFindingStatus(rec.FindingID, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(arch.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(arch.ID, snap, 0); err != nil {
		t.Fatalf("RestoreTaskArchive failed with hot finding present: %v", err)
	}
	restored, err := d.GetFinding(rec.FindingID)
	if err != nil || restored == nil {
		t.Fatalf("GetFinding after restore failed: %v", err)
	}
	if restored.Status != FindingConfirmed {
		t.Fatalf("Restore overwrote finding status! got %q want %q", restored.Status, FindingConfirmed)
	}
	if restored.NodeID == nil || *restored.NodeID != rec.NodeID {
		t.Fatalf("Restore did not re-link node_id: got %v want %d", restored.NodeID, rec.NodeID)
	}
}

func TestMultiSRCIsolationWorkstreamsAndCoverage(t *testing.T) {
	d := openCompanyTestDB(t)
	suffix := fmt.Sprint(time.Now().UnixNano())
	compAID, err := d.Companies().UpsertByName("SRC-Alpha-" + suffix)
	if err != nil {
		t.Fatal(err)
	}
	compBID, err := d.Companies().UpsertByName("SRC-Beta-" + suffix)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := d.CreateTaskCategory("Auth-2FA-" + suffix)
	if err != nil {
		t.Fatal(err)
	}

	// Write workstream briefs for the SAME category under Company A and Company B.
	if _, err := d.UpsertWorkstreamBrief(compAID, cat.ID, WorkstreamBriefPatch{
		Summary:   strPtr("Alpha 2FA summary"),
		NextSteps: strPtr("Check Alpha SMS rate limit"),
		UpdatedBy: "planner",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertWorkstreamBrief(compBID, cat.ID, WorkstreamBriefPatch{
		Summary:   strPtr("Beta 2FA summary"),
		UpdatedBy: "planner",
	}); err != nil {
		t.Fatal(err)
	}

	bA, err := d.GetWorkstreamBrief(compAID, cat.ID)
	if err != nil || bA == nil || bA.Summary != "Alpha 2FA summary" {
		t.Fatalf("unexpected Alpha brief: %+v err=%v", bA, err)
	}
	bB, err := d.GetWorkstreamBrief(compBID, cat.ID)
	if err != nil || bB == nil || bB.Summary != "Beta 2FA summary" {
		t.Fatalf("unexpected Beta brief: %+v err=%v", bB, err)
	}

	// Coverage deduplication + isolation across tasks under Company A vs Company B.
	tA1, err := d.CreateTaskWithOptions("A1", "goal A1", TaskCreateOptions{CompanyIDs: []int64{compAID}})
	if err != nil {
		t.Fatal(err)
	}
	tA2, err := d.CreateTaskWithOptions("A2", "goal A2", TaskCreateOptions{CompanyIDs: []int64{compAID}})
	if err != nil {
		t.Fatal(err)
	}
	tB1, err := d.CreateTaskWithOptions("B1", "goal B1", TaskCreateOptions{CompanyIDs: []int64{compBID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().RecordCoverage(tA1.ID, CoverageEntry{
		Surface: "https://alpha.example/login", RiskArea: "authn_authz", Outcome: OutcomeNeedsFollowUp, Reason: "first pass",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().RecordCoverage(tA2.ID, CoverageEntry{
		Surface: "https://alpha.example/login", RiskArea: "authn_authz", Outcome: OutcomeNoIssueFound, Evidence: "verified hardened",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().RecordCoverage(tB1.ID, CoverageEntry{
		Surface: "https://beta.example/login", RiskArea: "authn_authz", Outcome: OutcomeNeedsFollowUp, Reason: "beta pending",
	}); err != nil {
		t.Fatal(err)
	}

	covA, err := d.SearchCompanyCoverage([]int64{compAID}, "", "", "", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(covA) != 1 || covA[0].Outcome != OutcomeNoIssueFound || covA[0].TestCount != 2 {
		t.Fatalf("expected 1 deduplicated latest coverage row with test_count=2 for Alpha, got %+v", covA)
	}
	covB, err := d.SearchCompanyCoverage([]int64{compBID}, "", "", "", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(covB) != 1 || covB[0].Surface != "https://beta.example/login" {
		t.Fatalf("expected isolated Beta coverage row, got %+v", covB)
	}
}

func TestPlanningWaitExponentialBackoff(t *testing.T) {
	d := openCompanyTestDB(t)
	ctx := context.Background()
	task, err := d.CreateTask("wait backoff test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	snap, err := es.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Cycle 1: ~10m
	n1 := time.Now().Add(10 * time.Minute)
	if err := es.SavePlanningProgress(ctx, snap, "waiting", "blocked", &n1); err != nil {
		t.Fatal(err)
	}
	p1, _ := es.PlanningProgress(ctx)
	if p1.Failures != 1 || p1.NextCheck == nil || time.Until(*p1.NextCheck) > 12*time.Minute {
		t.Fatalf("cycle 1 expected ~10m wait, got failures=%d next=%v", p1.Failures, p1.NextCheck)
	}

	// Cycle 2 on unchanged fingerprint: backs off to ~30m
	n2 := time.Now().Add(10 * time.Minute)
	if err := es.SavePlanningProgress(ctx, snap, "waiting", "still blocked", &n2); err != nil {
		t.Fatal(err)
	}
	p2, _ := es.PlanningProgress(ctx)
	if p2.Failures != 2 || p2.NextCheck == nil || time.Until(*p2.NextCheck) < 25*time.Minute {
		t.Fatalf("cycle 2 expected ~30m backoff, got failures=%d next=%v", p2.Failures, p2.NextCheck)
	}

	// Cycle 3 on unchanged fingerprint: backs off to ~2h
	n3 := time.Now().Add(10 * time.Minute)
	if err := es.SavePlanningProgress(ctx, snap, "waiting", "still blocked", &n3); err != nil {
		t.Fatal(err)
	}
	p3, _ := es.PlanningProgress(ctx)
	if p3.Failures != 3 || p3.NextCheck == nil || time.Until(*p3.NextCheck) < 110*time.Minute {
		t.Fatalf("cycle 3 expected ~2h backoff, got failures=%d next=%v", p3.Failures, p3.NextCheck)
	}
}

func strPtr(s string) *string { return &s }
