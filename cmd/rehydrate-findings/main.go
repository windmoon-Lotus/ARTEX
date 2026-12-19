// Command rehydrate-findings extracts findings (and traffic evidence snapshots)
// from existing local ready .tar.zst task archives into the hot PostgreSQL
// findings table without restoring the full cold tasks. It also backfills
// company_id on findings, coverage_ledger, and task_credentials.
package main

import (
	"archive/tar"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

func main() {
	dryRun := flag.Bool("dry-run", false, "inspect archives and report counts without writing to PostgreSQL")
	dataDir := flag.String("data", "", "optional data directory override to locate relative archive paths")
	keyDir := flag.String("key-dir", "", "optional secret key directory override (defaults to ARTEX_JWT_KEY_DIR / config.KeyDir())")
	flag.Parse()

	dsn, src, err := db.DSN()
	if err != nil {
		log.Fatalf("resolve PG DSN: %v", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		log.Fatalf("open PG (%s): %v", src, err)
	}
	defer pg.Close()

	kd := strings.TrimSpace(*keyDir)
	if kd == "" {
		kd = config.KeyDir()
	}
	if err := pg.InitSecrets(kd); err != nil {
		log.Fatalf("init secrets (%s): %v", kd, err)
	}

	ctx := context.Background()
	rows, err := pg.QueryContext(ctx, `SELECT id, task_id, COALESCE(archive_path,'') FROM task_archives WHERE state='ready' ORDER BY id`)
	if err != nil {
		log.Fatalf("list ready archives: %v", err)
	}
	type archRow struct {
		id     int64
		taskID int64
		path   string
	}
	var archives []archRow
	for rows.Next() {
		var a archRow
		if err := rows.Scan(&a.id, &a.taskID, &a.path); err != nil {
			rows.Close()
			log.Fatalf("scan archive row: %v", err)
		}
		archives = append(archives, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		log.Fatalf("iterate archives: %v", err)
	}
	rows.Close()

	var totalArchives, totalInPack, totalInserted, totalSkipped, totalTraffic, totalCov int
	for _, a := range archives {
		if a.path == "" || strings.HasPrefix(a.path, "s3://") {
			log.Printf("[skip] archive #%d (task #%d): unsupported path %q", a.id, a.taskID, a.path)
			continue
		}
		path := resolveArchivePath(a.path, *dataDir)
		snap, err := readManifestFromTarZst(path)
		if err != nil {
			log.Printf("[warn] archive #%d (task #%d) %s: %v", a.id, a.taskID, path, err)
			continue
		}
		res, err := pg.RehydrateArchivedFindings(ctx, a.id, snap, *dryRun)
		if err != nil {
			log.Fatalf("rehydrate archive #%d (task #%d): %v", a.id, a.taskID, err)
		}
		totalArchives++
		totalInPack += res.FindingsInPack
		totalInserted += res.FindingsInserted
		totalSkipped += res.FindingsSkipped
		totalTraffic += res.TrafficBound
		totalCov += res.CoverageUpdated
		if res.FindingsInPack > 0 || res.CoverageUpdated > 0 {
			cidStr := "none"
			if res.CompanyID != nil {
				cidStr = fmt.Sprintf("%d", *res.CompanyID)
			}
			log.Printf("[archive #%d task #%d company=%s] findings=%d (inserted=%d skipped=%d) traffic_bindings=%d coverage_attributed=%d",
				a.id, a.taskID, cidStr, res.FindingsInPack, res.FindingsInserted, res.FindingsSkipped, res.TrafficBound, res.CoverageUpdated)
		}
	}

	if !*dryRun {
		if err := pg.BackfillCompanyKnowledge(ctx); err != nil {
			log.Fatalf("final BackfillCompanyKnowledge: %v", err)
		}
	}

	mode := "APPLIED"
	if *dryRun {
		mode = "DRY-RUN"
	}
	fmt.Printf("\n[%s] archives_processed=%d/%d findings_in_archives=%d inserted=%d already_present=%d traffic_bindings=%d coverage_attributed=%d\n",
		mode, totalArchives, len(archives), totalInPack, totalInserted, totalSkipped, totalTraffic, totalCov)
}

func resolveArchivePath(storedPath, dataDir string) string {
	if _, err := os.Stat(storedPath); err == nil {
		return storedPath
	}
	if dataDir != "" {
		cand := filepath.Join(dataDir, "archives", "tasks", filepath.Base(storedPath))
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return storedPath
}

func readManifestFromTarZst(path string) (*db.TaskArchiveSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("zstd open: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("manifest.json not found in %s", path)
		}
		if err != nil {
			return nil, fmt.Errorf("tar next: %w", err)
		}
		name := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		if name != "manifest.json" {
			continue
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read manifest.json: %w", err)
		}
		var snap db.TaskArchiveSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return nil, fmt.Errorf("decode manifest.json: %w", err)
		}
		return &snap, nil
	}
}
