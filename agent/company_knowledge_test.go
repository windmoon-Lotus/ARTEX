package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCompanyKnowledgeToolMultiSRCIsolationAndDedup(t *testing.T) {
	pg := testDB(t)
	t.Cleanup(func() { _ = pg.Close() })
	ctx := context.Background()
	suffix := fmt.Sprint(time.Now().UnixNano())

	compAID, err := pg.Companies().UpsertByName("Agent-SRC-A-" + suffix)
	if err != nil {
		t.Fatal(err)
	}
	compBID, err := pg.Companies().UpsertByName("Agent-SRC-B-" + suffix)
	if err != nil {
		t.Fatal(err)
	}
	tA1, err := pg.CreateTaskWithOptions("A1", "find bugs on A", db.TaskCreateOptions{CompanyIDs: []int64{compAID}})
	if err != nil {
		t.Fatal(err)
	}
	tA2, err := pg.CreateTaskWithOptions("A2", "follow-up on A", db.TaskCreateOptions{CompanyIDs: []int64{compAID}})
	if err != nil {
		t.Fatal(err)
	}
	tB1, err := pg.CreateTaskWithOptions("B1", "find bugs on B", db.TaskCreateOptions{CompanyIDs: []int64{compBID}})
	if err != nil {
		t.Fatal(err)
	}

	// Add a finding on Company A with task_id=NULL (simulating floating finding) and verify Company A dedup catches it.
	fid, err := pg.AddFinding(tA1.ID, 0, "sqli", "Order SQLi", "high", "SQLi on https://a.example/api/order?id=1", "poc", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}

	tsA2 := NewToolSet(pg.Exploration(tA2.ExplorationID), "planner")
	tsA2.SetAssetStore(pg.Assets(), pg.Companies())
	tsA2.SetTaskID(tA2.ID)

	// Deterministic fingerprint dedup must catch the floating Company A finding on fresh task tA2.
	dup, ok := tsA2.fingerprintDuplicate(db.RecordFindingInput{
		TaskID:    tA2.ID,
		VulnClass: "sqli",
		Name:      "Order SQLi duplicate",
		Summary:   "SQLi on https://a.example/api/order?id=99",
		Evidence:  "different poc",
	})
	if !ok || dup.FindingID != fid {
		t.Fatalf("expected fingerprint dedup to match floating finding #%d, got ok=%v dup=%+v", fid, ok, dup)
	}

	// Company B task MUST NOT be able to query Company A via search_company_knowledge!
	tsB1 := NewToolSet(pg.Exploration(tB1.ExplorationID), "planner")
	tsB1.SetAssetStore(pg.Assets(), pg.Companies())
	tsB1.SetTaskID(tB1.ID)

	inCross, _ := json.Marshal(map[string]any{"company_id": compAID})
	res, err := tsB1.searchCompanyKnowledge().Call(ctx, inCross, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "outside this task's company scope") {
		t.Fatalf("expected multi-SRC isolation refusal, got isError=%v content=%q", res.IsError, res.Flatten())
	}

	// Company B task querying its own scope must NOT see Company A's finding.
	resOwn, err := tsB1.searchCompanyKnowledge().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resOwn.Flatten(), "Order SQLi") {
		t.Fatalf("Company B leaked Company A finding: %s", resOwn.Flatten())
	}

	// Company A Planner brief block must include Company A's finding cleanly framed.
	briefBlock := tsA2.companyKnowledgeBriefBlock(newDataEnvelope())
	if !strings.Contains(briefBlock, "Order SQLi") {
		t.Fatalf("expected Planner companyKnowledgeBriefBlock to include Company A finding, got: %s", briefBlock)
	}
}
