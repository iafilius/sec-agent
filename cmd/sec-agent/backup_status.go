package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"secure_secrets/internal/store"
)

const (
	backupStatusSchemaVersion = 1
	maxRecentBackupRuns       = 5
	remoteStatusIOTimeout     = 10 * time.Second
	maxPriorStatusJSONBytes   = 256 * 1024
)

// BackupStatusDocument is the canonical machine-readable status and reconstruction
// manifest written at `<dest_base>/backup_status_<slug>.json` (paired with `.md`).
// It intentionally contains zero credentials, private keys, vault paths, or profile names.
type BackupStatusDocument struct {
	SchemaVersion      int                      `json:"schema_version"`
	SecAgentVersion    string                   `json:"sec_agent_version"`
	JobName            string                   `json:"job_name"`
	FolderAlias        string                   `json:"folder_alias"`
	Transport          string                   `json:"transport"`
	Source             BackupStatusSource       `json:"source"`
	Destination        BackupStatusDestination  `json:"destination"`
	Rsync              BackupStatusRsync        `json:"rsync"`
	FileHandling       BackupStatusFileHandling `json:"file_handling"`
	ReconstructCommand string                   `json:"reconstruct_command"`
	LastRun            BackupRunRecord          `json:"last_run"`
	LastSuccess        *BackupRunRecord         `json:"last_success,omitempty"`
	RecentRuns         []BackupRunRecord        `json:"recent_runs"`
}

// BackupStatusSource identifies the backup source host, path, and filesystem type.
type BackupStatusSource struct {
	Host   string `json:"host"`
	Path   string `json:"path"`
	FSType string `json:"fs_type,omitempty"`
}

// BackupStatusDestination identifies the backup target path, history pattern, and latest log.
type BackupStatusDestination struct {
	Path              string `json:"path"`
	HistoryDirPattern string `json:"history_dir_pattern"`
	LatestHistoryDir  string `json:"latest_history_dir"`
	LatestLogFile     string `json:"latest_log_file"`
}

// BackupStatusRsync records the effective rsync parameters applied for this folder.
type BackupStatusRsync struct {
	Flags             []string `json:"flags"`
	Includes          []string `json:"includes"`
	Excludes          []string `json:"excludes"`
	ModifyWindow      int      `json:"modify_window"`
	PartialDir        string   `json:"partial_dir"`
	Sparse            bool     `json:"sparse"`
	Delete            bool     `json:"delete"`
	TimeoutSec        int      `json:"timeout_sec"`
	NoProgressTimeout string   `json:"no_progress_timeout,omitempty"`
	RemoteRsyncBin    string   `json:"remote_rsync_bin,omitempty"`
}

// BackupStatusFileHandling documents overwrite, deletion, and timestamp semantics on the receiving end.
type BackupStatusFileHandling struct {
	WhenNewerOrChanged  string `json:"when_newer_or_changed"`
	WhenDeletedAtSource string `json:"when_deleted_at_source"`
	Timestamps          string `json:"timestamps"`
}

// BackupRunRecord captures a single folder backup run outcome for rolling history tracking.
type BackupRunRecord struct {
	StartedAt         string `json:"started_at"`
	FinishedAt        string `json:"finished_at"`
	DurationSec       int64  `json:"duration_sec"`
	Status            string `json:"status"`
	ExitCode          int    `json:"exit_code"`
	Attempts          int    `json:"attempts"`
	TransferredFiles  int    `json:"transferred_files"`
	SkippedNonRegular int    `json:"skipped_non_regular"`
	HistoryDir        string `json:"history_dir"`
	LogFile           string `json:"log_file"`
	Error             string `json:"error,omitempty"`
}

type backupStatusInput struct {
	Manifest          store.BackupManifest
	Folder            store.BackupFolderSpec
	FolderAlias       string
	SourceHost        string
	SourcePath        string
	SourceFSType      string
	DestHost          string
	DestPath          string
	HistoryDir        string
	HistoryDirPattern string
	LogFile           string
	NoProgressTimeout time.Duration
	StartedAt         time.Time
	FinishedAt        time.Time
	Status            string
	Succeeded         bool
	ExitCode          int
	Attempts          int
	Transferred       int
	SkippedNonRegular int
	ErrorSummary      string
}

func buildEffectiveRsyncFlags(manifest store.BackupManifest, folder store.BackupFolderSpec, historyDir string) []string {
	manifest.ApplyDefaults()
	shortFlag := "-rt"
	if folder.Sparse {
		shortFlag = "-rtS"
	}
	flags := []string{shortFlag, "--partial"}
	if strings.TrimSpace(manifest.PartialDir) != "" {
		flags = append(flags, "--partial-dir="+manifest.PartialDir)
	}
	flags = append(flags, fmt.Sprintf("--modify-window=%d", manifest.ModifyWindow))
	if strings.TrimSpace(historyDir) != "" {
		flags = append(flags, "-b", "--backup-dir="+historyDir)
	}
	if effTimeout := folder.EffectiveTimeout(manifest.Timeout); effTimeout > 0 {
		flags = append(flags, fmt.Sprintf("--timeout=%d", effTimeout))
	}
	return flags
}

// buildReconstructRsyncCommand constructs a clean, copy-pasteable rsync command
// reproducing the effective transfer without stealth placeholders or credentials.
func buildReconstructRsyncCommand(
	transport store.BackupTransport,
	flags []string,
	excludes []string,
	sourceHost string,
	sourcePath string,
	destHost string,
	destPath string,
) string {
	parts := make([]string, 0, len(flags)+len(excludes)+4)
	parts = append(parts, "rsync")
	for _, f := range flags {
		if strings.HasPrefix(f, "--backup-dir=") {
			val := strings.TrimPrefix(f, "--backup-dir=")
			parts = append(parts, "--backup-dir="+shellQuotePOSIX(val))
		} else if strings.HasPrefix(f, "--partial-dir=") {
			val := strings.TrimPrefix(f, "--partial-dir=")
			parts = append(parts, "--partial-dir="+shellQuotePOSIX(val))
		} else {
			parts = append(parts, f)
		}
	}
	for _, ex := range excludes {
		parts = append(parts, "--exclude="+shellQuotePOSIX(ex))
	}

	normSrc := strings.TrimRight(strings.TrimSpace(sourcePath), "/") + "/"
	normDst := strings.TrimRight(strings.TrimSpace(destPath), "/") + "/"

	switch transport {
	case store.BackupTransportSSH:
		dstSpec := normDst
		if h := strings.TrimSpace(destHost); h != "" {
			dstSpec = h + ":" + normDst
		}
		parts = append(parts, shellQuotePOSIX(normSrc), shellQuotePOSIX(dstSpec))
	case store.BackupTransportSSHPull:
		srcSpec := normSrc
		if h := strings.TrimSpace(sourceHost); h != "" {
			srcSpec = h + ":" + normSrc
		}
		parts = append(parts, shellQuotePOSIX(srcSpec), shellQuotePOSIX(normDst))
	default:
		parts = append(parts, shellQuotePOSIX(normSrc), shellQuotePOSIX(normDst))
	}
	return strings.Join(parts, " ")
}

func mergeBackupStatusHistory(prior *BackupStatusDocument, current BackupRunRecord, succeeded bool) (*BackupRunRecord, []BackupRunRecord) {
	var lastSuccess *BackupRunRecord
	if succeeded {
		cp := current
		lastSuccess = &cp
	} else if prior != nil && prior.LastSuccess != nil {
		cp := *prior.LastSuccess
		lastSuccess = &cp
	}

	recent := make([]BackupRunRecord, 0, maxRecentBackupRuns)
	recent = append(recent, current)
	if prior != nil {
		for _, prev := range prior.RecentRuns {
			if len(recent) >= maxRecentBackupRuns {
				break
			}
			recent = append(recent, prev)
		}
	}
	return lastSuccess, recent
}

func buildBackupStatusDocument(prior *BackupStatusDocument, in backupStatusInput) BackupStatusDocument {
	manifest := in.Manifest
	manifest.ApplyDefaults()
	transport := manifest.EffectiveTransport()
	excludes := in.Folder.EffectiveExcludes(manifest.Excludes)
	if excludes == nil {
		excludes = []string{}
	}
	flags := buildEffectiveRsyncFlags(manifest, in.Folder, in.HistoryDir)

	durationSec := int64(in.FinishedAt.Sub(in.StartedAt).Round(time.Second) / time.Second)
	if durationSec < 0 {
		durationSec = 0
	}

	runRecord := BackupRunRecord{
		StartedAt:         in.StartedAt.Format(time.RFC3339),
		FinishedAt:        in.FinishedAt.Format(time.RFC3339),
		DurationSec:       durationSec,
		Status:            in.Status,
		ExitCode:          in.ExitCode,
		Attempts:          in.Attempts,
		TransferredFiles:  in.Transferred,
		SkippedNonRegular: in.SkippedNonRegular,
		HistoryDir:        in.HistoryDir,
		LogFile:           in.LogFile,
		Error:             strings.TrimSpace(in.ErrorSummary),
	}

	lastSuccess, recentRuns := mergeBackupStatusHistory(prior, runRecord, in.Succeeded)

	npStr := ""
	if in.NoProgressTimeout > 0 {
		npStr = in.NoProgressTimeout.String()
	}

	remoteBin := ""
	if transport != store.BackupTransportLocal {
		remoteBin = manifest.RemoteRsyncBin
	}

	historyPattern := in.HistoryDirPattern
	if strings.TrimSpace(historyPattern) == "" {
		historyPattern = in.Folder.DeriveHistoryDir(manifest.RemoteBase, "<YYYY-MM-DD>")
	}

	return BackupStatusDocument{
		SchemaVersion:   backupStatusSchemaVersion,
		SecAgentVersion: Version,
		JobName:         manifest.Name.String(),
		FolderAlias:     in.FolderAlias,
		Transport:       string(transport),
		Source: BackupStatusSource{
			Host:   in.SourceHost,
			Path:   in.SourcePath,
			FSType: in.SourceFSType,
		},
		Destination: BackupStatusDestination{
			Path:              in.DestPath,
			HistoryDirPattern: historyPattern,
			LatestHistoryDir:  in.HistoryDir,
			LatestLogFile:     in.LogFile,
		},
		Rsync: BackupStatusRsync{
			Flags:             flags,
			Includes:          []string{},
			Excludes:          excludes,
			ModifyWindow:      manifest.ModifyWindow,
			PartialDir:        manifest.PartialDir,
			Sparse:            in.Folder.Sparse,
			Delete:            false,
			TimeoutSec:        in.Folder.EffectiveTimeout(manifest.Timeout),
			NoProgressTimeout: npStr,
			RemoteRsyncBin:    remoteBin,
		},
		FileHandling: BackupStatusFileHandling{
			WhenNewerOrChanged:  "Overwrite destination file; move previous destination version into history_dir before replacing (-b --backup-dir).",
			WhenDeletedAtSource: "Retain existing file on destination (--delete is not enabled).",
			Timestamps:          fmt.Sprintf("Preserve modification time (mtime, -t) with --modify-window=%d; creation time (birthtime) is not preserved.", manifest.ModifyWindow),
		},
		ReconstructCommand: buildReconstructRsyncCommand(
			transport,
			flags,
			excludes,
			in.SourceHost,
			in.SourcePath,
			in.DestHost,
			in.DestPath,
		),
		LastRun:     runRecord,
		LastSuccess: lastSuccess,
		RecentRuns:  recentRuns,
	}
}

func renderBackupStatusMarkdown(doc BackupStatusDocument) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Backup Status: %s / %s\n\n", doc.JobName, doc.FolderAlias)
	fmt.Fprintf(&b, "> Generated by `sec-agent` %s (`schema_version: %d`). Contains zero credentials or vault metadata.\n\n", doc.SecAgentVersion, doc.SchemaVersion)

	b.WriteString("## Overview\n\n")
	b.WriteString("| Field | Value |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(&b, "| **Job / Folder** | `%s` / `%s` |\n", doc.JobName, doc.FolderAlias)
	fmt.Fprintf(&b, "| **Transport** | `%s` |\n", doc.Transport)
	srcLabel := fmt.Sprintf("`%s:%s`", doc.Source.Host, doc.Source.Path)
	if doc.Source.FSType != "" {
		srcLabel += fmt.Sprintf(" (`%s`)", doc.Source.FSType)
	}
	fmt.Fprintf(&b, "| **Source** | %s |\n", srcLabel)
	fmt.Fprintf(&b, "| **Destination** | `%s` |\n", doc.Destination.Path)
	fmt.Fprintf(&b, "| **History Pattern** | `%s` |\n", doc.Destination.HistoryDirPattern)
	fmt.Fprintf(&b, "| **Latest History Dir** | `%s` |\n", doc.Destination.LatestHistoryDir)
	fmt.Fprintf(&b, "| **Latest Log File** | `%s` |\n", doc.Destination.LatestLogFile)
	fmt.Fprintf(&b, "| **Last Run** | `%s` — **%s** (exit `%d`, transferred `%d`, attempts `%d`) |\n",
		doc.LastRun.FinishedAt, doc.LastRun.Status, doc.LastRun.ExitCode, doc.LastRun.TransferredFiles, doc.LastRun.Attempts)
	if doc.LastSuccess != nil {
		fmt.Fprintf(&b, "| **Last Success** | `%s` (transferred `%d`, log `%s`) |\n",
			doc.LastSuccess.FinishedAt, doc.LastSuccess.TransferredFiles, doc.LastSuccess.LogFile)
	} else {
		b.WriteString("| **Last Success** | *(none recorded yet)* |\n")
	}

	b.WriteString("\n## File Handling Policy\n\n")
	fmt.Fprintf(&b, "- **Newer or changed file at source**: %s\n", doc.FileHandling.WhenNewerOrChanged)
	fmt.Fprintf(&b, "- **Deleted file at source**: %s\n", doc.FileHandling.WhenDeletedAtSource)
	fmt.Fprintf(&b, "- **Timestamps**: %s\n", doc.FileHandling.Timestamps)

	b.WriteString("\n## Rsync Parameters\n\n")
	fmt.Fprintf(&b, "- **Flags**: `%s`\n", strings.Join(doc.Rsync.Flags, " "))
	fmt.Fprintf(&b, "- **Modify Window**: `%ds`\n", doc.Rsync.ModifyWindow)
	fmt.Fprintf(&b, "- **Partial Dir**: `%s`\n", doc.Rsync.PartialDir)
	fmt.Fprintf(&b, "- **Sparse**: `%t`\n", doc.Rsync.Sparse)
	fmt.Fprintf(&b, "- **Delete**: `%t`\n", doc.Rsync.Delete)
	if doc.Rsync.TimeoutSec > 0 {
		fmt.Fprintf(&b, "- **Rsync Timeout**: `%ds`\n", doc.Rsync.TimeoutSec)
	}
	if doc.Rsync.NoProgressTimeout != "" {
		fmt.Fprintf(&b, "- **No-Progress Watchdog**: `%s`\n", doc.Rsync.NoProgressTimeout)
	}
	if doc.Rsync.RemoteRsyncBin != "" {
		fmt.Fprintf(&b, "- **Remote Rsync Bin**: `%s`\n", doc.Rsync.RemoteRsyncBin)
	}
	if len(doc.Rsync.Includes) == 0 {
		b.WriteString("- **Includes**: *(none)*\n")
	} else {
		b.WriteString("- **Includes**:\n")
		for _, inc := range doc.Rsync.Includes {
			fmt.Fprintf(&b, "  - `%s`\n", inc)
		}
	}
	if len(doc.Rsync.Excludes) == 0 {
		b.WriteString("- **Excludes**: *(none)*\n")
	} else {
		b.WriteString("- **Excludes**:\n")
		for _, ex := range doc.Rsync.Excludes {
			fmt.Fprintf(&b, "  - `%s`\n", ex)
		}
	}

	b.WriteString("\n## Reconstruct Command\n\n")
	b.WriteString("```sh\n")
	b.WriteString(doc.ReconstructCommand)
	b.WriteString("\n```\n")

	b.WriteString("\n## Recent Runs (Last 5)\n\n")
	b.WriteString("| Finished At | Duration | Status | Exit | Attempts | Transferred | Skipped | Log File |\n")
	b.WriteString("| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |\n")
	for _, r := range doc.RecentRuns {
		fmt.Fprintf(&b, "| `%s` | %ds | `%s` | %d | %d | %d | %d | `%s` |\n",
			r.FinishedAt, r.DurationSec, r.Status, r.ExitCode, r.Attempts, r.TransferredFiles, r.SkippedNonRegular, filepath.Base(r.LogFile))
	}

	return b.String()
}

func parsePriorBackupStatusJSON(data []byte) (*BackupStatusDocument, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var doc BackupStatusDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func readLocalBackupStatusJSON(path string) (*BackupStatusDocument, error) {
	// #nosec G304 G703
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if len(data) > maxPriorStatusJSONBytes {
		return nil, fmt.Errorf("prior status JSON exceeds %d bytes", maxPriorStatusJSONBytes)
	}
	return parsePriorBackupStatusJSON(data)
}

func writeFileAtomically(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	// #nosec G301 G703
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".backup_status_*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleaned := false
	cleanup := func() {
		if !cleaned {
			cleaned = true
			_ = os.Remove(tmpName)
		}
	}
	defer cleanup()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleaned = true
	return nil
}

func runBoundedSSHSession(client *ssh.Client, remoteCmd string, stdin io.Reader, timeout time.Duration) ([]byte, error) {
	if client == nil {
		return nil, errors.New("SSH client is not connected")
	}
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()

	if stdin != nil {
		session.Stdin = stdin
	}
	var outBuf bytes.Buffer
	var errBuf bytes.Buffer
	session.Stdout = &limitedBufferWriter{buf: &outBuf, limit: maxPriorStatusJSONBytes}
	session.Stderr = &limitedBufferWriter{buf: &errBuf, limit: 8192}

	if err := session.Start(remoteCmd); err != nil {
		return nil, err
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- session.Wait()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case waitErr := <-waitCh:
		if waitErr != nil {
			errMsg := strings.TrimSpace(errBuf.String())
			if errMsg != "" {
				return outBuf.Bytes(), fmt.Errorf("%w: %s", waitErr, errMsg)
			}
			return outBuf.Bytes(), waitErr
		}
		return outBuf.Bytes(), nil
	case <-timer.C:
		_ = session.Close()
		return nil, fmt.Errorf("remote status operation timed out after %s", timeout)
	}
}

type limitedBufferWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *limitedBufferWriter) Write(p []byte) (int, error) {
	remaining := w.limit - w.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = w.buf.Write(p[:remaining])
		} else {
			_, _ = w.buf.Write(p)
		}
	}
	return len(p), nil
}

func readRemoteBackupStatusJSON(client *ssh.Client, remotePath string) (*BackupStatusDocument, error) {
	cmd := fmt.Sprintf("if [ -f %s ]; then cat %s; fi", shellQuotePOSIX(remotePath), shellQuotePOSIX(remotePath))
	out, err := runBoundedSSHSession(client, cmd, nil, remoteStatusIOTimeout)
	if err != nil {
		return nil, err
	}
	return parsePriorBackupStatusJSON(out)
}

func writeRemoteFileAtomically(client *ssh.Client, remotePath string, data []byte) error {
	remoteDir := filepath.Dir(remotePath)
	tmpPath := fmt.Sprintf("%s/.backup_status_%d.tmp", strings.TrimRight(remoteDir, "/"), time.Now().UnixNano())
	cmd := fmt.Sprintf("mkdir -p %s && tmp=%s && (cat > \"$tmp\" && mv -f \"$tmp\" %s) || { rm -f \"$tmp\"; exit 1; }",
		shellQuotePOSIX(remoteDir),
		shellQuotePOSIX(tmpPath),
		shellQuotePOSIX(remotePath),
	)
	_, err := runBoundedSSHSession(client, cmd, bytes.NewReader(data), remoteStatusIOTimeout)
	return err
}

func persistBackupStatusFiles(in backupStatusInput, sshClient *ssh.Client, errWriter io.Writer, verbose bool) {
	if errWriter == nil {
		errWriter = os.Stderr
	}
	jsonPath := in.Folder.DeriveStatusJSONPath(in.Manifest.RemoteBase)
	mdPath := in.Folder.DeriveStatusMarkdownPath(in.Manifest.RemoteBase)
	isRemoteDest := in.Manifest.EffectiveTransport() == store.BackupTransportSSH

	warn := func(action string, err error) {
		msg := err.Error()
		if !verbose {
			msg = redactBackupOutputLine(msg)
		}
		fmt.Fprintf(errWriter, "[!] Warning: failed to %s destination status files for alias=%s: %s\n", action, in.FolderAlias, msg)
	}

	var prior *BackupStatusDocument
	var readErr error
	if isRemoteDest {
		prior, readErr = readRemoteBackupStatusJSON(sshClient, jsonPath)
	} else {
		prior, readErr = readLocalBackupStatusJSON(jsonPath)
	}
	if readErr != nil {
		warn("read prior", readErr)
		prior = nil
	}

	doc := buildBackupStatusDocument(prior, in)
	jsonBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		warn("encode", err)
		return
	}
	jsonBytes = append(jsonBytes, '\n')
	mdBytes := []byte(renderBackupStatusMarkdown(doc))

	if isRemoteDest {
		if wErr := writeRemoteFileAtomically(sshClient, jsonPath, jsonBytes); wErr != nil {
			warn("write", wErr)
			return
		}
		if wErr := writeRemoteFileAtomically(sshClient, mdPath, mdBytes); wErr != nil {
			warn("write", wErr)
			return
		}
		return
	}

	if wErr := writeFileAtomically(jsonPath, jsonBytes, 0o640); wErr != nil {
		warn("write", wErr)
		return
	}
	if wErr := writeFileAtomically(mdPath, mdBytes, 0o640); wErr != nil {
		warn("write", wErr)
		return
	}
}
