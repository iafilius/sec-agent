package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"secure_secrets/internal/store"
)

func TestBackupStatusDocumentHistoryAndMarkdown(t *testing.T) {
	manifest := store.BackupManifest{
		Name:         "nightly-archive",
		Transport:    store.BackupTransportSSH,
		SSHTarget:    "backup-nas",
		LocalBase:    "/Users/backupuser",
		RemoteBase:   "/Volumes/BackupDisk/Archives",
		ModifyWindow: 2,
		PartialDir:   ".rsync-partial",
		Timeout:      180,
	}
	folder := store.BackupFolderSpec{
		Source:   "Documents",
		Excludes: []string{"Archive/", "$RECYCLE.BIN", "System Volume Information", "Thumbs.db"},
	}

	var prior *BackupStatusDocument
	baseTime := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	// Run 1..6 succeed, Run 7 fails -> recent_runs must cap at 5 newest-first and preserve last_success = Run 6
	for i := 1; i <= 7; i++ {
		succeeded := i != 7
		status := "ok"
		exitCode := 0
		errSummary := ""
		if !succeeded {
			status = "failed(suspected-stall)"
			exitCode = 124
			errSummary = "watchdog abort after 15m0s"
		}
		start := baseTime.Add(time.Duration(i) * time.Hour)
		finish := start.Add(45 * time.Second)
		doc := buildBackupStatusDocument(prior, backupStatusInput{
			Manifest:          manifest,
			Folder:            folder,
			FolderAlias:       "documents",
			SourceHost:        "workstation-a",
			SourcePath:        "/Users/backupuser/Documents",
			SourceFSType:      "smbfs",
			DestHost:          "192.0.2.50",
			DestPath:          "/Volumes/BackupDisk/Archives/Documents/",
			HistoryDir:        "/Volumes/BackupDisk/Archives/Documents-History/2026-12-20",
			HistoryDirPattern: "/Volumes/BackupDisk/Archives/Documents-History/<YYYY-MM-DD>",
			LogFile:           "/Volumes/BackupDisk/Archives/rsync_documents_2026-12-20_1000.log",
			NoProgressTimeout: 15 * time.Minute,
			StartedAt:         start,
			FinishedAt:        finish,
			Status:            status,
			Succeeded:         succeeded,
			ExitCode:          exitCode,
			Attempts:          1,
			Transferred:       i * 10,
			SkippedNonRegular: 2,
			ErrorSummary:      errSummary,
		})
		cp := doc
		prior = &cp
	}

	if prior == nil {
		t.Fatal("expected non-nil status document")
	}
	if prior.SchemaVersion != 1 {
		t.Errorf("expected schema_version=1, got %d", prior.SchemaVersion)
	}
	if len(prior.RecentRuns) != 5 {
		t.Fatalf("expected rolling recent_runs capped at 5, got %d", len(prior.RecentRuns))
	}
	// Newest first: index 0 is Run 7 (failed), index 1 is Run 6 (ok), index 4 is Run 3
	if prior.RecentRuns[0].Status != "failed(suspected-stall)" || prior.RecentRuns[0].ExitCode != 124 {
		t.Errorf("expected recent_runs[0] to be failed Run 7, got %+v", prior.RecentRuns[0])
	}
	if prior.RecentRuns[1].TransferredFiles != 60 {
		t.Errorf("expected recent_runs[1] to be Run 6 (60 files), got %+v", prior.RecentRuns[1])
	}
	if prior.RecentRuns[4].TransferredFiles != 30 {
		t.Errorf("expected recent_runs[4] to be Run 3 (30 files), got %+v", prior.RecentRuns[4])
	}
	// LastSuccess must remain preserved from Run 6
	if prior.LastSuccess == nil || prior.LastSuccess.TransferredFiles != 60 || prior.LastSuccess.Status != "ok" {
		t.Fatalf("expected LastSuccess preserved as Run 6, got %+v", prior.LastSuccess)
	}
	// Includes must serialize as [] (not null) and Excludes must contain merged defaults + folder + SMB excludes
	rawJSON, err := json.MarshalIndent(prior, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent failed: %v", err)
	}
	jsonStr := string(rawJSON)
	for _, mustContain := range []string{
		`"includes": []`,
		`".DS_Store"`,
		`"._*"`,
		`"Archive/"`,
		`"$RECYCLE.BIN"`,
		`"System Volume Information"`,
		`"Thumbs.db"`,
		`"delete": false`,
		`"when_newer_or_changed":`,
		`"when_deleted_at_source":`,
		`"reconstruct_command":`,
	} {
		if !strings.Contains(jsonStr, mustContain) {
			t.Errorf("expected JSON to contain %s, got:\n%s", mustContain, jsonStr)
		}
	}
	// Reconstruct command must not contain stealth placeholders or credentials
	if strings.Contains(prior.ReconstructCommand, "s:t") || strings.Contains(prior.ReconstructCommand, "/dev/fd/3") {
		t.Errorf("reconstruct_command must not contain stealth placeholders: %s", prior.ReconstructCommand)
	}
	if !strings.Contains(prior.ReconstructCommand, "--backup-dir=") || !strings.Contains(prior.ReconstructCommand, "--exclude='Archive/'") {
		t.Errorf("reconstruct_command missing expected flags/excludes: %s", prior.ReconstructCommand)
	}
	if !strings.Contains(prior.ReconstructCommand, "192.0.2.50:/Volumes/BackupDisk/Archives/Documents/") {
		t.Errorf("reconstruct_command missing destination endpoint: %s", prior.ReconstructCommand)
	}

	// Markdown rendering parity
	md := renderBackupStatusMarkdown(*prior)
	for _, want := range []string{
		"# Backup Status: nightly-archive / documents",
		"workstation-a:/Users/backupuser/Documents",
		"(`smbfs`)",
		"## File Handling Policy",
		"## Rsync Parameters",
		"## Reconstruct Command",
		"## Recent Runs (Last 5)",
		"failed(suspected-stall)",
		"Archive/",
		"$RECYCLE.BIN",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("expected Markdown to contain %q, got:\n%s", want, md)
		}
	}
}

func TestBackupStatusCorruptPriorJSONRecoveryAndNonFatalErrors(t *testing.T) {
	destBase := t.TempDir()
	manifest := store.BackupManifest{
		Name:       "local-job",
		Transport:  store.BackupTransportLocal,
		LocalBase:  t.TempDir(),
		RemoteBase: destBase,
	}
	folder := store.BackupFolderSpec{Source: "Docs"}
	jsonPath := folder.DeriveStatusJSONPath(destBase)
	mdPath := folder.DeriveStatusMarkdownPath(destBase)

	// Plant corrupt prior JSON
	if err := os.WriteFile(jsonPath, []byte("{corrupt-json!!!"), 0o640); err != nil {
		t.Fatal(err)
	}

	var errBuf bytes.Buffer
	now := time.Now()
	persistBackupStatusFiles(backupStatusInput{
		Manifest:    manifest,
		Folder:      folder,
		FolderAlias: "docs",
		SourceHost:  "workstation-a",
		SourcePath:  filepath.Join(manifest.LocalBase, "Docs"),
		DestPath:    folder.DeriveRemoteDest(destBase),
		HistoryDir:  folder.DeriveHistoryDir(destBase, now.Format("2006-01-02")),
		LogFile:     folder.DeriveRemoteLogPath(destBase, now.Format("2006-01-02_1504")),
		StartedAt:   now.Add(-5 * time.Second),
		FinishedAt:  now,
		Status:      "ok",
		Succeeded:   true,
		ExitCode:    0,
		Attempts:    1,
		Transferred: 3,
	}, nil, &errBuf, false)

	// Should emit non-fatal warning on prior corrupt JSON AND still write clean new JSON + MD
	if !strings.Contains(errBuf.String(), "Warning: failed to read prior destination status files") {
		t.Errorf("expected warning about corrupt prior JSON, got: %s", errBuf.String())
	}
	doc, err := readLocalBackupStatusJSON(jsonPath)
	if err != nil || doc == nil {
		t.Fatalf("expected recovered valid JSON after corrupt prior file, err=%v", err)
	}
	if len(doc.RecentRuns) != 1 || doc.LastRun.TransferredFiles != 3 {
		t.Errorf("unexpected recovered doc: %+v", doc)
	}
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("expected Markdown status file to be written: %v", err)
	}

	// Non-fatal error when SSH client is nil on ssh transport, and raw path redacted when verbose=false
	errBuf.Reset()
	sshManifest := manifest
	sshManifest.Transport = store.BackupTransportSSH
	sshManifest.RemoteBase = "/Volumes/SecretVolumeName/PrivateBackups"
	persistBackupStatusFiles(backupStatusInput{
		Manifest:    sshManifest,
		Folder:      folder,
		FolderAlias: "docs",
		SourceHost:  "workstation-a",
		SourcePath:  "/Users/secretuser/Docs",
		DestPath:    folder.DeriveRemoteDest(sshManifest.RemoteBase),
		HistoryDir:  folder.DeriveHistoryDir(sshManifest.RemoteBase, now.Format("2006-01-02")),
		LogFile:     folder.DeriveRemoteLogPath(sshManifest.RemoteBase, now.Format("2006-01-02_1504")),
		StartedAt:   now,
		FinishedAt:  now,
		Status:      "ok",
		Succeeded:   true,
		ExitCode:    0,
		Attempts:    1,
	}, nil, &errBuf, false)
	if !strings.Contains(errBuf.String(), "Warning: failed to write destination status files") {
		t.Errorf("expected non-fatal write warning for nil sshClient, got: %s", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "SecretVolumeName") || strings.Contains(errBuf.String(), "secretuser") {
		t.Errorf("LEAK: non-verbose warning exposed raw paths: %s", errBuf.String())
	}
}

func TestBackupStatusLocalDryRunAndOptOutE2E(t *testing.T) {
	if _, err := exec.LookPath("rsync"); err != nil {
		t.Skip("rsync binary not available in PATH")
	}

	tmpCfgDir, err := os.MkdirTemp("/tmp", "sec-statloc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpCfgDir) })

	localBase := t.TempDir()
	destBase := t.TempDir()
	if err := os.MkdirAll(filepath.Join(localBase, "personal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localBase, "personal", "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(t.TempDir(), "sec-agent-status-test")
	if out, err := exec.Command("go", "build", "-o", binPath, ".").CombinedOutput(); err != nil {
		t.Fatalf("failed building binary: %v\n%s", err, string(out))
	}

	baseEnv := func() []string {
		var env []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "SEC_PROFILE=") || strings.HasPrefix(kv, "SEC_SESSION_TOKEN=") {
				continue
			}
			env = append(env, kv)
		}
		return append(env, "SEC_CONFIG_DIR="+tmpCfgDir, "SEC_TEST_MODE=1", "SEC_NO_SOUND=1")
	}

	var token string
	runCLI := func(args ...string) (string, error) {
		c := exec.Command(binPath, args...)
		env := baseEnv()
		if token != "" {
			env = append(env, "SEC_SESSION_TOKEN="+token)
		}
		c.Env = env
		out, err := c.CombinedOutput()
		return string(out), err
	}

	const testProfile = "status-e2e-prof"
	openOut, err := runCLI("--profile", testProfile, "open")
	if err != nil {
		t.Fatalf("open failed: %v\n%s", err, openOut)
	}
	for _, line := range strings.Split(openOut, "\n") {
		if strings.HasPrefix(line, "export SEC_SESSION_TOKEN=") {
			token = strings.Trim(strings.TrimPrefix(line, "export SEC_SESSION_TOKEN="), `"' `)
		}
	}
	t.Cleanup(func() { _, _ = runCLI("--profile", testProfile, "lock") })

	if out, err := runCLI("--profile", testProfile, "backup", "init", "local-status-job",
		"--local", "--local-base", localBase, "--dest-base", destBase, "--folder", "personal"); err != nil {
		t.Fatalf("backup init failed: %v\n%s", err, out)
	}
	if showOut, err := runCLI("--profile", testProfile, "backup", "show", "local-status-job"); err != nil {
		t.Fatalf("backup show failed: %v\n%s", err, showOut)
	} else if !strings.Contains(showOut, "Status Files:   enabled") {
		t.Errorf("expected 'Status Files:   enabled' in backup show output, got:\n%s", showOut)
	}

	jsonStatusPath := filepath.Join(destBase, "backup_status_personal.json")
	mdStatusPath := filepath.Join(destBase, "backup_status_personal.md")

	// 1. --dry-run must NOT create status files
	if out, err := runCLI("--profile", testProfile, "backup", "run", "local-status-job", "--dry-run"); err != nil {
		t.Fatalf("dry-run failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(jsonStatusPath); !os.IsNotExist(err) {
		t.Fatalf("expected no JSON status file after --dry-run")
	}
	if _, err := os.Stat(mdStatusPath); !os.IsNotExist(err) {
		t.Fatalf("expected no MD status file after --dry-run")
	}

	// 2. Real run #1 writes paired JSON + MD at sibling level, NOT inside personal/
	if out, err := runCLI("--profile", testProfile, "backup", "run", "local-status-job"); err != nil {
		t.Fatalf("run #1 failed: %v\n%s", err, out)
	}
	doc1, err := readLocalBackupStatusJSON(jsonStatusPath)
	if err != nil || doc1 == nil {
		t.Fatalf("expected valid JSON status file after run #1, err=%v", err)
	}
	if len(doc1.RecentRuns) != 1 || doc1.LastRun.Status != "ok" || doc1.LastSuccess == nil {
		t.Fatalf("unexpected doc1: %+v", doc1)
	}
	if doc1.Transport != "local" || doc1.JobName != "local-status-job" {
		t.Errorf("unexpected metadata in doc1: %+v", doc1)
	}
	mdRaw, err := os.ReadFile(mdStatusPath)
	if err != nil {
		t.Fatalf("expected MD status file after run #1: %v", err)
	}
	if strings.Contains(string(mdRaw), testProfile) {
		t.Errorf("LEAK: MD status file exposed sec-agent profile name %q", testProfile)
	}
	if _, err := os.Stat(filepath.Join(destBase, "personal", "backup_status_personal.json")); !os.IsNotExist(err) {
		t.Errorf("status file must NOT be written inside mirrored destination folder")
	}

	// 3. Real run #2 appends to rolling recent_runs (count = 2)
	if out, err := runCLI("--profile", testProfile, "backup", "run", "local-status-job"); err != nil {
		t.Fatalf("run #2 failed: %v\n%s", err, out)
	}
	doc2, err := readLocalBackupStatusJSON(jsonStatusPath)
	if err != nil || doc2 == nil || len(doc2.RecentRuns) != 2 {
		t.Fatalf("expected 2 recent_runs after run #2, got %+v (err=%v)", doc2, err)
	}

	// 4. Real run #3 with --no-status-file leaves recent_runs unchanged at 2
	if out, err := runCLI("--profile", testProfile, "backup", "run", "local-status-job", "--no-status-file"); err != nil {
		t.Fatalf("run #3 (--no-status-file) failed: %v\n%s", err, out)
	}
	doc3, err := readLocalBackupStatusJSON(jsonStatusPath)
	if err != nil || doc3 == nil || len(doc3.RecentRuns) != 2 {
		t.Fatalf("expected recent_runs unchanged at 2 after --no-status-file, got %+v (err=%v)", doc3, err)
	}
}

func TestBackupStatusSSHRemoteAtomicRoundTripOverGoSSH(t *testing.T) {
	// Spin up an in-process Go SSH server to verify remote atomic read/write over in-memory Go ssh.Client
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := &ssh.ServerConfig{NoClientAuth: true}
	serverCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, hErr := ssh.NewServerConn(c, serverCfg)
				if hErr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, chErr := newChan.Accept()
					if chErr != nil {
						continue
					}
					go func(channel ssh.Channel, in <-chan *ssh.Request) {
						defer channel.Close()
						for req := range in {
							if req.Type == "exec" && len(req.Payload) >= 4 {
								cmdLen := int(req.Payload[0])<<24 | int(req.Payload[1])<<16 | int(req.Payload[2])<<8 | int(req.Payload[3])
								cmdStr := string(req.Payload[4 : 4+cmdLen])
								_ = req.Reply(true, nil)

								shCmd := exec.Command("/bin/sh", "-c", cmdStr)
								inPipe, _ := shCmd.StdinPipe()
								shCmd.Stdout = channel
								shCmd.Stderr = channel.Stderr()
								if sErr := shCmd.Start(); sErr != nil {
									_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 1})
									return
								}
								go func() {
									_, _ = io.Copy(inPipe, channel)
									_ = inPipe.Close()
								}()
								exitCode := uint32(0)
								if wErr := shCmd.Wait(); wErr != nil {
									exitCode = 1
								}
								_, _ = channel.SendRequest("exit-status", false, []byte{
									byte(exitCode >> 24), byte(exitCode >> 16), byte(exitCode >> 8), byte(exitCode),
								})
								return
							}
						}
					}(ch, chReqs)
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	client, err := ssh.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(portNum)), &ssh.ClientConfig{
		User:            "backupuser",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial failed: %v", err)
	}
	defer client.Close()

	remoteBase := t.TempDir()
	manifest := store.BackupManifest{
		Name:       "ssh-push-job",
		Transport:  store.BackupTransportSSH,
		SSHTarget:  "nas-box",
		LocalBase:  "/Users/backupuser",
		RemoteBase: remoteBase,
	}
	folder := store.BackupFolderSpec{Source: "Projects"}
	var errBuf bytes.Buffer
	now := time.Now()

	// Write #1 (success) over Go SSH
	persistBackupStatusFiles(backupStatusInput{
		Manifest:    manifest,
		Folder:      folder,
		FolderAlias: "projects",
		SourceHost:  "laptop-a",
		SourcePath:  "/Users/backupuser/Projects",
		DestHost:    "192.0.2.50",
		DestPath:    folder.DeriveRemoteDest(remoteBase),
		HistoryDir:  folder.DeriveHistoryDir(remoteBase, "2026-12-20"),
		LogFile:     folder.DeriveRemoteLogPath(remoteBase, "2026-12-20_1800"),
		StartedAt:   now.Add(-2 * time.Minute),
		FinishedAt:  now.Add(-1 * time.Minute),
		Status:      "ok",
		Succeeded:   true,
		ExitCode:    0,
		Attempts:    1,
		Transferred: 12,
	}, client, &errBuf, false)

	// Write #2 (failure) over Go SSH -> must read prior remote JSON, preserve LastSuccess, prepend failure
	persistBackupStatusFiles(backupStatusInput{
		Manifest:     manifest,
		Folder:       folder,
		FolderAlias:  "projects",
		SourceHost:   "laptop-a",
		SourcePath:   "/Users/backupuser/Projects",
		DestHost:     "192.0.2.50",
		DestPath:     folder.DeriveRemoteDest(remoteBase),
		HistoryDir:   folder.DeriveHistoryDir(remoteBase, "2026-12-20"),
		LogFile:      folder.DeriveRemoteLogPath(remoteBase, "2026-12-20_1900"),
		StartedAt:    now.Add(-10 * time.Second),
		FinishedAt:   now,
		Status:       "failed",
		Succeeded:    false,
		ExitCode:     23,
		Attempts:     1,
		ErrorSummary: "rsync exit 23",
	}, client, &errBuf, false)

	if errBuf.Len() > 0 {
		t.Fatalf("unexpected warnings during remote SSH status writes: %s", errBuf.String())
	}

	jsonPath := folder.DeriveStatusJSONPath(remoteBase)
	mdPath := folder.DeriveStatusMarkdownPath(remoteBase)
	doc, err := readLocalBackupStatusJSON(jsonPath)
	if err != nil || doc == nil {
		t.Fatalf("failed reading remote-written JSON: %v", err)
	}
	if len(doc.RecentRuns) != 2 {
		t.Fatalf("expected 2 rolling runs on remote disk, got %d", len(doc.RecentRuns))
	}
	if doc.LastRun.Status != "failed" || doc.LastRun.ExitCode != 23 {
		t.Errorf("expected LastRun=failed(23), got %+v", doc.LastRun)
	}
	if doc.LastSuccess == nil || doc.LastSuccess.Status != "ok" || doc.LastSuccess.TransferredFiles != 12 {
		t.Errorf("expected LastSuccess preserved from run #1, got %+v", doc.LastSuccess)
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil || !strings.Contains(string(mdBytes), "# Backup Status: ssh-push-job / projects") {
		t.Fatalf("expected remote-written Markdown file, err=%v", err)
	}
}
