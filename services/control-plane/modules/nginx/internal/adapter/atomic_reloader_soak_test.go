package adapter

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAtomicFileNginxReloaderDiskFaultInjectionSoak(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock nginx and symlink tests run in Linux/Docker")
	}

	baseDir := t.TempDir()
	confDir := filepath.Join(baseDir, "conf.d")
	tmpDir := filepath.Join(baseDir, "tmp")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmpDir)

	failReloadFlag := filepath.Join(baseDir, "fail-reload.flag")
	mockBin := filepath.Join(baseDir, "mock-nginx")
	script := `#!/bin/sh
if [ "$1" = "-t" ] && [ "$2" = "-c" ] && [ -n "$3" ]; then
  if grep -q "INVALID_DIRECTIVE" "$3"; then
    echo "nginx: [emerg] unknown directive in $3" >&2
    exit 1
  fi
  echo "nginx: configuration file $3 test is successful" >&2
  exit 0
fi
if [ "$1" = "-s" ] && [ "$2" = "reload" ]; then
  if [ -f "` + failReloadFlag + `" ]; then
    echo "nginx: [emerg] reload signal rejected" >&2
    exit 1
  fi
  echo "signal process started" >&2
  exit 0
fi
echo "unexpected argv: $*" >&2
exit 2
`
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir:  confDir,
		BinPath:    mockBin,
		ReloadMode: NginxReloadModeSignal,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAtomicFileNginxReloader failed: %v", err)
	}

	assertNoStrayTempFiles := func(label, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("[%s] read dir %s: %v", label, dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".intermind-nginx-") || strings.HasPrefix(name, "intermind-nginx-") {
				t.Fatalf("[%s] stray temp file left behind in %s: %s", label, dir, name)
			}
		}
	}

	ctx := context.Background()

	// 1. Reject path-traversal ConfigDir and symlink ConfigDir cleanly.
	if _, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir: filepath.Join(baseDir, "..", "escape"),
		BinPath:   mockBin,
	}); err == nil {
		t.Fatal("expected traversal ConfigDir to be rejected")
	}
	symConfDir := filepath.Join(baseDir, "sym-conf.d")
	if err := os.Symlink(confDir, symConfDir); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir: symConfDir,
		BinPath:   mockBin,
	}); err == nil {
		t.Fatal("expected symlink ConfigDir to be rejected")
	}

	// 2. Path-traversal site names (../) are confined strictly inside confDir (never escape).
	traversalURNs := []string{
		"../../../etc/passwd",
		"urn:nginx:../../evil/site",
		"..\\..\\windows\\system32\\evil",
	}
	for _, urn := range traversalURNs {
		target, err := reloader.ConfigPathForUpstream(urn)
		if err != nil {
			t.Fatalf("ConfigPathForUpstream(%q) failed: %v", urn, err)
		}
		rel, err := filepath.Rel(confDir, target)
		if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsRune(rel, filepath.Separator) {
			t.Fatalf("path traversal URN %q escaped confDir %q -> %q (rel=%q)", urn, confDir, target, rel)
		}
	}

	// 3. Reject symlink target planted at the destination .conf path without touching victim bytes.
	victimFile := filepath.Join(baseDir, "victim-outside.conf")
	victimBytes := []byte("ORIGINAL_VICTIM_CONTENT_DO_NOT_TOUCH\n")
	if err := os.WriteFile(victimFile, victimBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	symURN := "urn:nginx:prod/symlink-target"
	symTarget, err := reloader.ConfigPathForUpstream(symURN)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimFile, symTarget); err != nil {
		t.Fatal(err)
	}
	if _, err := reloader.ApplyAndReload(ctx, symURN, "upstream safe { server 10.0.0.1:8080; }\n"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink target rejection, got %v", err)
	}
	gotVictim, err := os.ReadFile(victimFile)
	if err != nil || !bytes.Equal(gotVictim, victimBytes) {
		t.Fatalf("victim file altered through symlink: got=%q err=%v", string(gotVictim), err)
	}
	assertNoStrayTempFiles("symlink_target", confDir)
	assertNoStrayTempFiles("symlink_target_tmp", tmpDir)

	// 4. Seed baseline .conf with exact bytes (including binary-distinct marker & trailing newline).
	urn := "urn:nginx:prod/edge-soak"
	targetPath, err := reloader.ConfigPathForUpstream(urn)
	if err != nil {
		t.Fatal(err)
	}
	baseline := fmt.Sprintf("upstream edge_soak {\n  server 10.10.0.1:8080;\n  # padding %s\n}\n", strings.Repeat("A", 2048))
	if _, err := reloader.ApplyAndReload(ctx, urn, baseline); err != nil {
		t.Fatalf("seed ApplyAndReload failed: %v", err)
	}
	onDisk, err := os.ReadFile(targetPath)
	if err != nil || string(onDisk) != baseline {
		t.Fatalf("baseline write mismatch: err=%v len=%d want=%d", err, len(onDisk), len(baseline))
	}

	// 5. Failed nginx -t pre-validation leaves existing .conf BYTE-FOR-BYTE unchanged and 0 stray temp files.
	badSnippet := "upstream edge_soak { INVALID_DIRECTIVE 123; }\n"
	if _, err := reloader.ApplyAndReload(ctx, urn, badSnippet); err == nil || !strings.Contains(err.Error(), "pre-validation failed") {
		t.Fatalf("expected pre-validation failure, got %v", err)
	}
	afterBadTest, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(afterBadTest, []byte(baseline)) {
		t.Fatalf("failed nginx -t altered existing .conf on disk (len=%d want=%d)", len(afterBadTest), len(baseline))
	}
	assertNoStrayTempFiles("failed_nginx_t_conf", confDir)
	assertNoStrayTempFiles("failed_nginx_t_tmp", tmpDir)

	// 6. Post-swap reload signal failure triggers automatic BYTE-FOR-BYTE restoration of previous .conf.
	if err := os.WriteFile(failReloadFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidate := fmt.Sprintf("upstream edge_soak {\n  server 10.10.0.99:9090;\n  # candidate %s\n}\n", strings.Repeat("B", 4096))
	if _, err := reloader.ApplyAndReload(ctx, urn, candidate); err == nil || !strings.Contains(err.Error(), "reload") {
		t.Fatalf("expected post-swap reload failure, got %v", err)
	}
	afterReloadFail, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(afterReloadFail, []byte(baseline)) {
		t.Fatalf("post-swap reload failure did not restore baseline byte-for-byte (len=%d want=%d)", len(afterReloadFail), len(baseline))
	}
	assertNoStrayTempFiles("failed_reload_conf", confDir)
	assertNoStrayTempFiles("failed_reload_tmp", tmpDir)
	if err := os.Remove(failReloadFlag); err != nil {
		t.Fatal(err)
	}

	// 7. Concurrent reloads + snapshot rollbacks + unlocked disk reader under -race:
	//    NEVER observe truncated, partial, or corrupted .conf bytes on disk.
	snapshots := make(map[string]struct{}, 6)
	validConfigs := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		// Large multi-KB distinct payloads increase chance of catching non-atomic writes if any existed.
		cfg := fmt.Sprintf(
			"upstream edge_soak {\n  # version-%02d\n  server 10.20.%d.10:8080;\n  # payload %s\n  # end-version-%02d\n}\n",
			i, i, strings.Repeat(fmt.Sprintf("%x", i), 4096), i,
		)
		validConfigs = append(validConfigs, cfg)
		snapshots[cfg] = struct{}{}
	}
	if _, err := reloader.ApplyAndReload(ctx, urn, validConfigs[0]); err != nil {
		t.Fatalf("seed validConfigs[0] failed: %v", err)
	}

	var (
		readerErrs  atomic.Int64
		readerReads atomic.Int64
		reloadOK    atomic.Int64
		rollbackOK  atomic.Int64
		rejectOK    atomic.Int64
		firstBadMsg atomic.Value
		stopReader  = make(chan struct{})
		readerWG    sync.WaitGroup
	)
	firstBadMsg.Store("")
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-stopReader:
				return
			default:
			}
			raw, err := os.ReadFile(targetPath)
			if err != nil {
				readerErrs.Add(1)
				firstBadMsg.Store(fmt.Sprintf("unlocked read error: %v", err))
				return
			}
			readerReads.Add(1)
			if _, ok := snapshots[string(raw)]; !ok {
				readerErrs.Add(1)
				firstBadMsg.Store(fmt.Sprintf("observed torn/corrupted .conf on disk (len=%d)", len(raw)))
				return
			}
		}
	}()

	const (
		workers = 8
		iters   = 8
	)
	errCh := make(chan error, workers*iters)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			<-start
			for i := 0; i < iters; i++ {
				switch (workerID + i) % 4 {
				case 0:
					// Pre-validation failure must be rejected cleanly.
					if _, err := reloader.ApplyAndReload(ctx, urn, "INVALID_DIRECTIVE\n"); err == nil {
						errCh <- fmt.Errorf("worker %d iter %d: INVALID_DIRECTIVE unexpectedly succeeded", workerID, i)
						continue
					}
					rejectOK.Add(1)
				case 1:
					// Snapshot rollback: read currently active config and re-apply it.
					active, exists, err := reloader.ReadActiveConfig(urn)
					if err != nil || !exists {
						errCh <- fmt.Errorf("worker %d iter %d: ReadActiveConfig failed: exists=%v err=%v", workerID, i, exists, err)
						continue
					}
					if _, ok := snapshots[active]; !ok {
						errCh <- fmt.Errorf("worker %d iter %d: ReadActiveConfig returned corrupted config (len=%d)", workerID, i, len(active))
						continue
					}
					if _, err := reloader.ApplyAndReload(ctx, urn, active); err != nil {
						errCh <- fmt.Errorf("worker %d iter %d: snapshot rollback ApplyAndReload failed: %v", workerID, i, err)
						continue
					}
					rollbackOK.Add(1)
				default:
					cfg := validConfigs[(workerID+i)%len(validConfigs)]
					if _, err := reloader.ApplyAndReload(ctx, urn, cfg); err != nil {
						errCh <- fmt.Errorf("worker %d iter %d: ApplyAndReload failed: %v", workerID, i, err)
						continue
					}
					reloadOK.Add(1)
				}
			}
		}(w)
	}

	close(start)
	wg.Wait()
	close(stopReader)
	readerWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent soak error: %v", err)
	}
	if readerErrs.Load() > 0 {
		t.Fatalf("unlocked disk reader saw corruption: %s", firstBadMsg.Load().(string))
	}

	// Final active file must match one exact snapshot byte-for-byte with 0 stray temp files.
	finalRaw, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read final .conf: %v", err)
	}
	if _, ok := snapshots[string(finalRaw)]; !ok {
		t.Fatalf("final .conf does not match any valid snapshot (len=%d)", len(finalRaw))
	}
	assertNoStrayTempFiles("post_soak_conf", confDir)
	assertNoStrayTempFiles("post_soak_tmp", tmpDir)

	t.Logf("Nginx atomic disk soak metrics: workers=%d reloads=%d rollbacks=%d rejected=%d unlocked_disk_reads=%d corruptions=0 stray_tmp=0",
		workers, reloadOK.Load(), rollbackOK.Load(), rejectOK.Load(), readerReads.Load())
}
