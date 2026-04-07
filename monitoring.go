package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type statusSnapshot struct {
	NodeName               string   `json:"node_name"`
	StartedAt              string   `json:"started_at,omitempty"`
	MetricsAddr            string   `json:"metrics_addr,omitempty"`
	RingMember             bool     `json:"ring_member"`
	RingCreator            bool     `json:"ring_creator"`
	JoinTarget             string   `json:"join_target,omitempty"`
	Locked                 bool     `json:"locked"`
	RootInstalled          bool     `json:"root_installed"`
	LDevIDInstalled        bool     `json:"ldevid_installed"`
	LDevIDValid            bool     `json:"ldevid_valid"`
	KeygenStarted          bool     `json:"keygen_started"`
	ActiveCommittee        bool     `json:"active_committee"`
	IsCoordinator          bool     `json:"is_coordinator"`
	CurrentEpochID         string   `json:"current_epoch_id,omitempty"`
	CurrentCoordinator     string   `json:"current_coordinator,omitempty"`
	Participants           []string `json:"participants,omitempty"`
	ParticipantCount       int      `json:"participant_count"`
	Threshold              int      `json:"threshold"`
	RequiredSigners        int      `json:"required_signers"`
	CurrentMembershipCount int      `json:"current_membership_count"`
	CurrentSuccessor       string   `json:"current_successor,omitempty"`
	RootHashShort          string   `json:"root_hash_short"`
	LDevIDHashShort        string   `json:"ldevid_hash_short"`
	KeyshareHashShort      string   `json:"keyshare_hash_short"`
	PendingAdmissions      int      `json:"pending_admissions"`
	PendingReshare         bool     `json:"pending_reshare"`
	StagedReshares         int      `json:"staged_reshares"`
	ActiveReshareActors    int      `json:"active_reshare_actors"`
	IssuedCertificates     int      `json:"issued_certificates"`
	Phase                  string   `json:"phase"`
	LastRingJoinAt         string   `json:"last_ring_join_at,omitempty"`
	LastKeygenStartAt      string   `json:"last_keygen_start_at,omitempty"`
	LastDkgCompleteAt      string   `json:"last_dkg_complete_at,omitempty"`
	LastRootInstallAt      string   `json:"last_root_install_at,omitempty"`
	LastLDevIDAt           string   `json:"last_ldevid_install_at,omitempty"`
	LastLockAt             string   `json:"last_lock_at,omitempty"`
	LastAdmissionAt        string   `json:"last_admission_approved_at,omitempty"`
	LastReshareAt          string   `json:"last_reshare_start_at,omitempty"`
	LastActivationAt       string   `json:"last_reshare_activation_at,omitempty"`
}

func StartMonitoringServer(addr string, tssServer *TssServer) (*http.Server, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		snapshot := tssServer.snapshotStatus()
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snapshot)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		snapshot := tssServer.snapshotStatus()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(renderMetrics(snapshot)))
	})

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			tssServer.logError("monitoring", "server_failed", F("addr", addr), F("error", err.Error()))
		}
	}()
	tssServer.logInfo("monitoring", "server_started", F("addr", addr))
	return server, nil
}

func (s *TssServer) setMetricsAddress(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metricsAddr = addr
}

func (s *TssServer) noteRingCreated() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ringMember = true
	s.ringCreator = true
	s.joinTarget = ""
	s.lastRingJoinAt = time.Now()
}

func (s *TssServer) noteJoinSucceeded(joinTarget string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ringMember = true
	s.joinTarget = joinTarget
	s.lastRingJoinAt = time.Now()
}

func (s *TssServer) noteAdmissionApproved() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAdmissionAt = time.Now()
}

func (s *TssServer) snapshotStatus() statusSnapshot {
	s.mu.RLock()
	rootDER := append([]byte(nil), s.rootCertDER...)
	localCertDER := append([]byte(nil), s.localCertDER...)
	var keyshareBytes []byte
	if s.saveData != nil && s.saveData.Xi != nil {
		keyshareBytes = append(keyshareBytes, s.saveData.Xi.Bytes()...)
	}
	snapshot := statusSnapshot{
		NodeName:               s.nodeName,
		StartedAt:              formatTimestamp(s.startedAt),
		MetricsAddr:            s.metricsAddr,
		RingMember:             s.ringMember,
		RingCreator:            s.ringCreator,
		JoinTarget:             s.joinTarget,
		Locked:                 s.locked,
		RootInstalled:          len(s.rootCertDER) > 0 && s.rootCert != nil,
		LDevIDInstalled:        len(s.localCertDER) > 0,
		KeygenStarted:          s.keygenStarted,
		ActiveCommittee:        s.activeCommittee != nil,
		IsCoordinator:          s.currentCoordinator != "" && s.currentCoordinator == s.nodeName,
		CurrentEpochID:         s.currentEpochID,
		CurrentCoordinator:     s.currentCoordinator,
		Participants:           append([]string(nil), s.participants...),
		ParticipantCount:       len(s.participants),
		Threshold:              s.threshold,
		RequiredSigners:        s.threshold + 1,
		CurrentMembershipCount: len(s.currentMembership),
		RootHashShort:          shortHashOrNA(rootDER),
		LDevIDHashShort:        shortHashOrNA(localCertDER),
		KeyshareHashShort:      shortHashOrNA(keyshareBytes),
		StagedReshares:         countInactiveStagedReshares(s.stagedCommittees),
		ActiveReshareActors:    countResharingActors(s.resharingActors),
		LastRingJoinAt:         formatTimestamp(s.lastRingJoinAt),
		LastKeygenStartAt:      formatTimestamp(s.lastKeygenStartAt),
		LastDkgCompleteAt:      formatTimestamp(s.lastDkgCompleteAt),
		LastRootInstallAt:      formatTimestamp(s.lastRootInstallAt),
		LastLDevIDAt:           formatTimestamp(s.lastLDevIDAt),
		LastLockAt:             formatTimestamp(s.lastLockAt),
		LastAdmissionAt:        formatTimestamp(s.lastAdmissionAt),
		LastReshareAt:          formatTimestamp(s.lastReshareAt),
		LastActivationAt:       formatTimestamp(s.lastActivationAt),
	}
	s.mu.RUnlock()

	s.issuedMu.Lock()
	snapshot.IssuedCertificates = len(s.issuedCert)
	s.issuedMu.Unlock()

	s.admissionMu.Lock()
	snapshot.PendingAdmissions = countPendingAdmissions(s.pendingAdmissions)
	s.admissionMu.Unlock()

	s.reshareMu.Lock()
	snapshot.PendingReshare = s.pendingReshare != nil
	s.reshareMu.Unlock()

	snapshot.LDevIDValid = s.hasLocallyValidLDevID()
	snapshot.CurrentSuccessor = s.bestEffortSuccessor()
	snapshot.Phase = inferPhase(snapshot)

	sort.Strings(snapshot.Participants)
	if snapshot.RequiredSigners < 0 {
		snapshot.RequiredSigners = 0
	}
	return snapshot
}

func (s *TssServer) bestEffortSuccessor() string {
	if s.chordNode == nil {
		return ""
	}
	successors := s.chordNode.Successors()
	if len(successors) == 0 {
		return ""
	}
	successor := hostFromAddr(successors[0].Address)
	if successor != "" {
		return successor
	}
	return successors[0].Name
}

func inferPhase(snapshot statusSnapshot) string {
	switch {
	case snapshot.ActiveReshareActors > 0 || snapshot.PendingReshare || snapshot.StagedReshares > 0:
		return "reshare"
	case snapshot.PendingAdmissions > 0:
		return "admission"
	case snapshot.Locked:
		return "locked"
	case snapshot.LDevIDInstalled:
		return "enrolled"
	case snapshot.RootInstalled:
		return "root-installed"
	case snapshot.KeygenStarted || snapshot.ActiveCommittee:
		return "keygen"
	case snapshot.RingMember:
		return "joined"
	default:
		return "starting"
	}
}

func renderMetrics(snapshot statusSnapshot) string {
	var b strings.Builder

	writeMetricHeader(&b, "chord_node_info", "Node identity and current phase information.", "gauge")
	writeMetricLine(&b, "chord_node_info", map[string]string{
		"node":        snapshot.NodeName,
		"phase":       snapshot.Phase,
		"epoch_id":    pillValue(stringOrNA(snapshot.CurrentEpochID)),
		"coordinator": snapshot.CurrentCoordinator,
		"join_target": snapshot.JoinTarget,
		"successor":   snapshot.CurrentSuccessor,
		"locked":      lockedText(snapshot.Locked),
		"root_hash":   pillValue(snapshot.RootHashShort),
		"ldevid_hash": snapshot.LDevIDHashShort,
		"keyshare":    snapshot.KeyshareHashShort,
	}, 1)

	writeMetricHeader(&b, "chord_node_ring_member", "Whether the node is already part of the ring.", "gauge")
	writeMetricLine(&b, "chord_node_ring_member", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.RingMember))
	writeMetricHeader(&b, "chord_node_ring_creator", "Whether the node created the initial ring.", "gauge")
	writeMetricLine(&b, "chord_node_ring_creator", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.RingCreator))
	writeMetricHeader(&b, "chord_node_locked", "Whether the cluster is locked on this node.", "gauge")
	writeMetricLine(&b, "chord_node_locked", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.Locked))
	writeMetricHeader(&b, "chord_node_root_installed", "Whether the distributed root certificate is installed.", "gauge")
	writeMetricLine(&b, "chord_node_root_installed", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.RootInstalled))
	writeMetricHeader(&b, "chord_node_ldevid_installed", "Whether the local LDevID certificate is installed.", "gauge")
	writeMetricLine(&b, "chord_node_ldevid_installed", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.LDevIDInstalled))
	writeMetricHeader(&b, "chord_node_ldevid_valid", "Whether the installed LDevID validates against the local root.", "gauge")
	writeMetricLine(&b, "chord_node_ldevid_valid", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.LDevIDValid))
	writeMetricHeader(&b, "chord_node_keygen_started", "Whether a key generation round has started locally.", "gauge")
	writeMetricLine(&b, "chord_node_keygen_started", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.KeygenStarted))
	writeMetricHeader(&b, "chord_node_active_committee", "Whether the node has an active committee view.", "gauge")
	writeMetricLine(&b, "chord_node_active_committee", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.ActiveCommittee))
	writeMetricHeader(&b, "chord_node_is_coordinator", "Whether the node is the current epoch coordinator.", "gauge")
	writeMetricLine(&b, "chord_node_is_coordinator", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.IsCoordinator))
	writeMetricHeader(&b, "chord_node_participants", "Number of participants in the current committee view.", "gauge")
	writeMetricLine(&b, "chord_node_participants", map[string]string{"node": snapshot.NodeName}, float64(snapshot.ParticipantCount))
	writeMetricHeader(&b, "chord_node_threshold", "Current threshold value.", "gauge")
	writeMetricLine(&b, "chord_node_threshold", map[string]string{"node": snapshot.NodeName}, float64(snapshot.Threshold))
	writeMetricHeader(&b, "chord_node_required_signers", "Current required signer count.", "gauge")
	writeMetricLine(&b, "chord_node_required_signers", map[string]string{"node": snapshot.NodeName}, float64(snapshot.RequiredSigners))
	writeMetricHeader(&b, "chord_node_membership_entries", "Number of entries in the latest membership snapshot.", "gauge")
	writeMetricLine(&b, "chord_node_membership_entries", map[string]string{"node": snapshot.NodeName}, float64(snapshot.CurrentMembershipCount))
	writeMetricHeader(&b, "chord_node_pending_admissions", "Number of local pending admissions.", "gauge")
	writeMetricLine(&b, "chord_node_pending_admissions", map[string]string{"node": snapshot.NodeName}, float64(snapshot.PendingAdmissions))
	writeMetricHeader(&b, "chord_node_pending_reshare", "Whether a resharing session is currently pending.", "gauge")
	writeMetricLine(&b, "chord_node_pending_reshare", map[string]string{"node": snapshot.NodeName}, boolFloat(snapshot.PendingReshare))
	writeMetricHeader(&b, "chord_node_staged_reshares", "Number of staged reshares awaiting activation.", "gauge")
	writeMetricLine(&b, "chord_node_staged_reshares", map[string]string{"node": snapshot.NodeName}, float64(snapshot.StagedReshares))
	writeMetricHeader(&b, "chord_node_active_reshare_actors", "Number of active local resharing actors.", "gauge")
	writeMetricLine(&b, "chord_node_active_reshare_actors", map[string]string{"node": snapshot.NodeName}, float64(snapshot.ActiveReshareActors))
	writeMetricHeader(&b, "chord_node_issued_certificates", "Number of certificates issued in the current round on this node.", "gauge")
	writeMetricLine(&b, "chord_node_issued_certificates", map[string]string{"node": snapshot.NodeName}, float64(snapshot.IssuedCertificates))

	writeMetricHeader(&b, "chord_node_last_ring_join_timestamp_seconds", "Unix timestamp of the last successful ring create/join event.", "gauge")
	writeMetricLine(&b, "chord_node_last_ring_join_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastRingJoinAt))
	writeMetricHeader(&b, "chord_node_last_keygen_start_timestamp_seconds", "Unix timestamp of the last key generation start.", "gauge")
	writeMetricLine(&b, "chord_node_last_keygen_start_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastKeygenStartAt))
	writeMetricHeader(&b, "chord_node_last_dkg_complete_timestamp_seconds", "Unix timestamp of the last DKG completion.", "gauge")
	writeMetricLine(&b, "chord_node_last_dkg_complete_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastDkgCompleteAt))
	writeMetricHeader(&b, "chord_node_last_root_install_timestamp_seconds", "Unix timestamp of the last root certificate installation.", "gauge")
	writeMetricLine(&b, "chord_node_last_root_install_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastRootInstallAt))
	writeMetricHeader(&b, "chord_node_last_ldevid_install_timestamp_seconds", "Unix timestamp of the last LDevID installation.", "gauge")
	writeMetricLine(&b, "chord_node_last_ldevid_install_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastLDevIDAt))
	writeMetricHeader(&b, "chord_node_last_lock_timestamp_seconds", "Unix timestamp of the lock transition.", "gauge")
	writeMetricLine(&b, "chord_node_last_lock_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastLockAt))
	writeMetricHeader(&b, "chord_node_last_admission_approved_timestamp_seconds", "Unix timestamp of the last approved admission on this node.", "gauge")
	writeMetricLine(&b, "chord_node_last_admission_approved_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastAdmissionAt))
	writeMetricHeader(&b, "chord_node_last_reshare_start_timestamp_seconds", "Unix timestamp of the last resharing session start.", "gauge")
	writeMetricLine(&b, "chord_node_last_reshare_start_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastReshareAt))
	writeMetricHeader(&b, "chord_node_last_reshare_activation_timestamp_seconds", "Unix timestamp of the last resharing activation.", "gauge")
	writeMetricLine(&b, "chord_node_last_reshare_activation_timestamp_seconds", map[string]string{"node": snapshot.NodeName}, timestampMetric(snapshot.LastActivationAt))

	return b.String()
}

func writeMetricHeader(b *strings.Builder, name string, help string, metricType string) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s %s\n", name, metricType)
}

func writeMetricLine(b *strings.Builder, name string, labels map[string]string, value float64) {
	b.WriteString(name)
	if len(labels) > 0 {
		keys := make([]string, 0, len(labels))
		for key := range labels {
			if labels[key] == "" {
				continue
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if len(keys) > 0 {
			b.WriteByte('{')
			for i, key := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(b, `%s="%s"`, key, escapeLabelValue(labels[key]))
			}
			b.WriteByte('}')
		}
	}
	b.WriteByte(' ')
	b.WriteString(strconv.FormatFloat(value, 'f', -1, 64))
	b.WriteByte('\n')
}

func escapeLabelValue(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	return replacer.Replace(value)
}

func boolFloat(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func lockedText(value bool) string {
	if value {
		return "locked"
	}
	return "unlocked"
}

func formatTimestamp(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339)
}

func timestampMetric(value string) float64 {
	if value == "" {
		return 0
	}
	ts, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return 0
	}
	return float64(ts.Unix())
}

func countPendingAdmissions(admissions map[string]*pendingAdmission) int {
	count := 0
	for _, pending := range admissions {
		if pending == nil || pending.Completed {
			continue
		}
		count++
	}
	return count
}

func countInactiveStagedReshares(states map[string]*stagedReshareState) int {
	count := 0
	for _, state := range states {
		if state == nil || state.Activated {
			continue
		}
		count++
	}
	return count
}

func countResharingActors(actors map[string]map[resharingActorRole]*resharingActorState) int {
	count := 0
	for _, actorSet := range actors {
		count += len(actorSet)
	}
	return count
}

func shortHashOrNA(data []byte) string {
	if len(data) == 0 {
		return "N/A"
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])[:5]
}

func stringOrNA(value string) string {
	if strings.TrimSpace(value) == "" {
		return "N/A"
	}
	return value
}

func pillValue(value string) string {
	escaped, err := json.Marshal([]string{value})
	if err != nil {
		return value
	}
	return string(escaped)
}
