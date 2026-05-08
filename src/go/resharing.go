package main

import (
	"crypto/x509"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	pb "chord-pki/mpc"
	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
)

// TriggerReshareBroadcast starts a clockwise ring-walk that collects nodes
// with a locally valid LDevID. The resulting control-plane flow performs
// candidate discovery, proof verification, old-committee voting and, after
// approval, starts the role-aware tss-lib resharing runtime.
func (s *TssServer) TriggerReshareBroadcast(reason string) {
	s.mu.RLock()
	if !s.locked {
		s.mu.RUnlock()
		log.Printf("[%s] Ignoring resharing trigger while cluster is not locked", s.nodeName)
		return
	}
	s.mu.RUnlock()

	activeCommittee := s.activeCommitteeSnapshot()
	if activeCommittee == nil || activeCommittee.SaveData == nil || activeCommittee.SaveData.Xi == nil {
		log.Printf("[%s] Ignoring resharing trigger because no local active committee share is available", s.nodeName)
		return
	}

	walkID := fmt.Sprintf("old-shareholder-walk-%s-%d", s.nodeName, time.Now().UnixNano())
	s.markWalkSeen(walkID)

	ctrl := controlMessage{
		WalkID:           walkID,
		Initiator:        s.nodeName,
		Reason:           reason,
		CommitteeReports: []committeeReport{s.localCommitteeReport(activeCommittee)},
	}

	nextHop, err := s.currentSuccessorTarget()
	if err != nil {
		log.Printf("[%s] Could not determine successor for old-shareholder walk: %v", s.nodeName, err)
		return
	}
	if nextHop == "" || nextHop == s.selfParticipant().Address {
		s.finalizeOldShareholderWalk(ctrl)
		return
	}

	log.Printf("[%s] Starting old-shareholder walk %s via successor %s", s.nodeName, walkID, nextHop)
	if err := s.sendControl(nextHop, controlSessionOldShareholderWalk, ctrl); err != nil {
		log.Printf("[%s] Failed to forward old-shareholder walk: %v", s.nodeName, err)
	}
}

func (s *TssServer) handleOldShareholderWalk(msg *pb.WireMessage, ctrl controlMessage) {
	if ctrl.WalkID == "" || ctrl.Initiator == "" {
		return
	}

	if s.nodeName == ctrl.Initiator && msg.FromNode != "" {
		s.finalizeOldShareholderWalk(ctrl)
		return
	}

	if s.markWalkSeen(ctrl.WalkID) {
		return
	}

	if activeCommittee := s.activeCommitteeSnapshot(); activeCommittee != nil && activeCommittee.SaveData != nil && activeCommittee.SaveData.Xi != nil {
		ctrl.CommitteeReports = upsertCommitteeReport(ctrl.CommitteeReports, s.localCommitteeReport(activeCommittee))
	}

	nextHop, err := s.currentSuccessorTarget()
	if err != nil {
		log.Printf("[%s] Old-shareholder walk %s stalled: %v", s.nodeName, ctrl.WalkID, err)
		return
	}
	if nextHop == "" {
		log.Printf("[%s] Old-shareholder walk %s has no successor to forward to", s.nodeName, ctrl.WalkID)
		return
	}
	if err := s.sendControl(nextHop, controlSessionOldShareholderWalk, ctrl); err != nil {
		log.Printf("[%s] Failed forwarding old-shareholder walk %s to %s: %v", s.nodeName, ctrl.WalkID, nextHop, err)
	}
}

func (s *TssServer) finalizeOldShareholderWalk(ctrl controlMessage) {
	reports := normalizeCommitteeReports(ctrl.CommitteeReports)
	if len(reports) == 0 {
		log.Printf("[%s] No old shareholders with an active share responded during old-shareholder walk %s", s.nodeName, ctrl.WalkID)
		return
	}

	localCommittee := s.activeCommitteeSnapshot()
	if localCommittee == nil || localCommittee.SaveData == nil || localCommittee.SaveData.Xi == nil {
		log.Printf("[%s] Cannot continue resharing after old-shareholder walk %s because no local active share is available", s.nodeName, ctrl.WalkID)
		return
	}

	confirmed, deviating, err := confirmOldCommitteeFromReports(reports)
	for _, report := range deviating {
		s.logWarn("reshare", "old_shareholder_report_mismatch",
			F("walk_id", ctrl.WalkID),
			F("reported_by", report.NodeName),
			F("reported_epoch", report.EpochID),
			F("reported_committee_hash", report.CommitteeHash),
			F("local_epoch", confirmed.EpochID),
			F("local_committee_hash", confirmed.CommitteeHash),
		)
	}
	if err != nil {
		log.Printf("[%s] Cannot continue resharing after old-shareholder walk %s: %v", s.nodeName, ctrl.WalkID, err)
		return
	}
	if localCommittee.EpochID != confirmed.EpochID || localCommittee.CommitteeHash != confirmed.CommitteeHash {
		log.Printf("[%s] Cannot continue resharing after old-shareholder walk %s because local active committee (%s/%s) does not match confirmed generation (%s/%s)", s.nodeName, ctrl.WalkID, localCommittee.EpochID, localCommittee.CommitteeHash, confirmed.EpochID, confirmed.CommitteeHash)
		return
	}
	required := confirmed.Threshold + 1
	if len(reports) > required {
		s.logInfo("reshare", "old_shareholder_generation_confirmed",
			F("walk_id", ctrl.WalkID),
			F("epoch_id", confirmed.EpochID),
			F("committee_hash", confirmed.CommitteeHash),
			F("confirmations", len(reports)-len(deviating)),
			F("required", required),
			F("deviations", len(deviating)),
		)
	}

	s.startCandidateReshareWalk(ctrl.Reason, confirmed)
}

func (s *TssServer) startCandidateReshareWalk(reason string, confirmedOld *committeeState) {
	if confirmedOld == nil {
		return
	}

	walkID := fmt.Sprintf("reshare-walk-%s-%d", s.nodeName, time.Now().UnixNano())
	s.markWalkSeen(walkID)
	s.storeResharePreflight(walkID, confirmedOld)

	ctrl := controlMessage{
		WalkID:        walkID,
		Initiator:     s.nodeName,
		Reason:        reason,
		OldEpochID:    confirmedOld.EpochID,
		CommitteeHash: confirmedOld.CommitteeHash,
	}
	if s.hasLocallyValidLDevID() {
		ctrl.Membership = []participantInfo{s.selfParticipant()}
	}

	nextHop, err := s.currentSuccessorTarget()
	if err != nil {
		log.Printf("[%s] Could not determine successor for resharing walk: %v", s.nodeName, err)
		s.clearResharePreflight(walkID)
		return
	}
	if nextHop == "" || nextHop == s.selfParticipant().Address {
		s.finalizeReshareWalk(ctrl)
		return
	}

	log.Printf("[%s] Starting resharing walk %s via successor %s for confirmed old epoch %s", s.nodeName, walkID, nextHop, confirmedOld.EpochID)
	if err := s.sendControl(nextHop, controlSessionReshareWalk, ctrl); err != nil {
		log.Printf("[%s] Failed to forward resharing walk: %v", s.nodeName, err)
		s.clearResharePreflight(walkID)
	}
}

func (s *TssServer) handleReshareWalk(msg *pb.WireMessage, ctrl controlMessage) {
	if ctrl.WalkID == "" || ctrl.Initiator == "" {
		return
	}

	if s.nodeName == ctrl.Initiator && msg.FromNode != "" {
		s.finalizeReshareWalk(ctrl)
		return
	}

	if s.markWalkSeen(ctrl.WalkID) {
		return
	}

	if s.hasLocallyValidLDevID() {
		ctrl.Membership = upsertParticipant(ctrl.Membership, s.selfParticipant())
	} else {
		log.Printf("[%s] Resharing walk %s skipping local candidate entry because no valid LDevID is installed", s.nodeName, ctrl.WalkID)
	}

	nextHop, err := s.currentSuccessorTarget()
	if err != nil {
		log.Printf("[%s] Resharing walk %s stalled: %v", s.nodeName, ctrl.WalkID, err)
		return
	}
	if nextHop == "" {
		log.Printf("[%s] Resharing walk %s has no successor to forward to", s.nodeName, ctrl.WalkID)
		return
	}
	if err := s.sendControl(nextHop, controlSessionReshareWalk, ctrl); err != nil {
		log.Printf("[%s] Failed forwarding resharing walk %s to %s: %v", s.nodeName, ctrl.WalkID, nextHop, err)
	}
}

func (s *TssServer) finalizeReshareWalk(ctrl controlMessage) {
	candidates := normalizeMembership(ctrl.Membership)
	if len(candidates) == 0 {
		log.Printf("[%s] No valid LDevID candidates discovered during resharing walk %s", s.nodeName, ctrl.WalkID)
		return
	}

	activeCommittee, ok := s.loadResharePreflight(ctrl.WalkID)
	if !ok || activeCommittee == nil || len(activeCommittee.Participants) == 0 {
		log.Printf("[%s] Cannot prepare resharing walk %s because no confirmed old committee is known", s.nodeName, ctrl.WalkID)
		return
	}
	defer s.clearResharePreflight(ctrl.WalkID)
	oldParticipants := append([]string(nil), activeCommittee.Participants...)
	oldThreshold := activeCommittee.Threshold

	candidateNames := participantNamesFromMembership(candidates)
	required := requiredSigners(len(candidateNames))
	threshold := required - 1
	reshareID := fmt.Sprintf("reshare-%d", time.Now().UnixNano())
	hash := membershipHash(candidates)

	s.beginReshare(reshareID, hash, ctrl.Initiator, candidates, activeCommittee.EpochID, oldParticipants, oldThreshold, threshold)
	s.recordReshareAck(reshareID, hash, s.nodeName)

	snapshot := controlMessage{
		Initiator:       ctrl.Initiator,
		Coordinator:     s.nodeName,
		EpochID:         reshareID,
		OldEpochID:      activeCommittee.EpochID,
		CommitteeHash:   activeCommittee.CommitteeHash,
		SnapshotHash:    hash,
		Membership:      candidates,
		OldParticipants: append([]string(nil), oldParticipants...),
		OldCommittee:    descriptorsForPartyIDs(activeCommittee.PartyIDs),
		NewCommittee:    newCommitteeDescriptors(reshareID, candidateNames),
		OldThreshold:    oldThreshold,
		Participants:    candidateNames,
		Threshold:       threshold,
		Reason:          ctrl.Reason,
	}

	log.Printf("[%s] Resharing walk %s completed with candidates %v (old shareholders: %v, proposed required signers: %d)", s.nodeName, ctrl.WalkID, candidateNames, oldParticipants, required)
	s.broadcastControlToNodes(uniqueSortedStrings(append(candidateNames, oldParticipants...)), controlSessionPrepareReshare, snapshot)
	s.maybeStartPreparedReshare(reshareID)
}

func (s *TssServer) localCommitteeReport(activeCommittee *committeeState) committeeReport {
	if activeCommittee == nil {
		return committeeReport{}
	}
	self := s.selfParticipant()
	return committeeReport{
		NodeName:        s.nodeName,
		Address:         self.Address,
		EpochID:         activeCommittee.EpochID,
		PreviousEpochID: activeCommittee.PreviousEpochID,
		CommitteeHash:   activeCommittee.CommitteeHash,
		Participants:    append([]string(nil), activeCommittee.Participants...),
		Threshold:       activeCommittee.Threshold,
		HoldsShare:      activeCommittee.SaveData != nil && activeCommittee.SaveData.Xi != nil,
	}
}

func normalizeCommitteeReports(reports []committeeReport) []committeeReport {
	byNode := make(map[string]committeeReport, len(reports))
	for _, report := range reports {
		if report.NodeName == "" || !report.HoldsShare {
			continue
		}
		existing, ok := byNode[report.NodeName]
		if !ok || existing.Address == "" {
			if report.Address == "" {
				report.Address = report.NodeName
			}
			report.Participants = uniqueSortedStrings(report.Participants)
			byNode[report.NodeName] = report
		}
	}
	normalized := make([]committeeReport, 0, len(byNode))
	for _, report := range byNode {
		normalized = append(normalized, report)
	}
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].NodeName < normalized[j].NodeName
	})
	return normalized
}

func upsertCommitteeReport(reports []committeeReport, report committeeReport) []committeeReport {
	for i := range reports {
		if reports[i].NodeName == report.NodeName {
			if reports[i].Address == "" {
				reports[i].Address = report.Address
			}
			reports[i].EpochID = report.EpochID
			reports[i].PreviousEpochID = report.PreviousEpochID
			reports[i].CommitteeHash = report.CommitteeHash
			reports[i].Participants = append([]string(nil), report.Participants...)
			reports[i].Threshold = report.Threshold
			reports[i].HoldsShare = report.HoldsShare
			return reports
		}
	}
	return append(reports, report)
}

func confirmOldCommitteeFromReports(reports []committeeReport) (*committeeState, []committeeReport, error) {
	if len(reports) == 0 {
		return nil, nil, fmt.Errorf("no shareholder reports collected")
	}
	type groupedReports struct {
		reports []committeeReport
	}
	groups := map[string]groupedReports{}
	for _, report := range reports {
		key := report.EpochID + "|" + report.CommitteeHash
		group := groups[key]
		group.reports = append(group.reports, report)
		groups[key] = group
	}

	var winner []committeeReport
	for _, group := range groups {
		if len(group.reports) > len(winner) {
			winner = group.reports
		}
	}
	if len(winner) == 0 {
		return nil, nil, fmt.Errorf("no consistent shareholder generation found")
	}

	confirmed := winner[0]
	required := confirmed.Threshold + 1
	if len(winner) < required {
		return nil, reports, fmt.Errorf("only %d old shareholders confirmed epoch %s but %d are required", len(winner), confirmed.EpochID, required)
	}

	deviating := make([]committeeReport, 0, len(reports)-len(winner))
	winnerNodes := map[string]bool{}
	for _, report := range winner {
		winnerNodes[report.NodeName] = true
	}
	for _, report := range reports {
		if !winnerNodes[report.NodeName] {
			deviating = append(deviating, report)
		}
	}

	partyIDs, _ := buildCommitteePartySet(confirmed.EpochID, confirmed.Participants)
	return newCommitteeState(confirmed.EpochID, confirmed.PreviousEpochID, confirmed.Participants, confirmed.Threshold, partyIDs, nil), deviating, nil
}

func (s *TssServer) storeResharePreflight(walkID string, committee *committeeState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resharePreflight == nil {
		s.resharePreflight = map[string]*committeeState{}
	}
	s.resharePreflight[walkID] = newCommitteeState(committee.EpochID, committee.PreviousEpochID, committee.Participants, committee.Threshold, committee.PartyIDs, committee.SaveData)
}

func (s *TssServer) loadResharePreflight(walkID string) (*committeeState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	committee := s.resharePreflight[walkID]
	if committee == nil {
		return nil, false
	}
	return newCommitteeState(committee.EpochID, committee.PreviousEpochID, committee.Participants, committee.Threshold, committee.PartyIDs, committee.SaveData), true
}

func (s *TssServer) clearResharePreflight(walkID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.resharePreflight, walkID)
}

func (s *TssServer) handleResharePreparation(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.Initiator == "" {
		return
	}

	candidates := normalizeMembership(ctrl.Membership)
	if !membershipContains(candidates, s.nodeName) && !containsString(ctrl.OldParticipants, s.nodeName) {
		log.Printf("[%s] Ignoring resharing %s because local node is neither an old shareholder nor a proposed new candidate", s.nodeName, ctrl.EpochID)
		return
	}

	target := ctrl.Coordinator
	if target == "" {
		target = membershipAddressForNode(candidates, ctrl.Initiator)
	}
	if target == "" {
		target = ctrl.Initiator
	}
	ack := controlMessage{
		EpochID:      ctrl.EpochID,
		SnapshotHash: ctrl.SnapshotHash,
		NodeName:     s.nodeName,
	}
	if err := s.sendControl(target, controlSessionReshareAck, ack); err != nil {
		log.Printf("[%s] Failed to acknowledge resharing %s: %v", s.nodeName, ctrl.EpochID, err)
	}
}

func (s *TssServer) handleReshareAck(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.NodeName == "" {
		return
	}
	if !s.recordReshareAck(ctrl.EpochID, ctrl.SnapshotHash, ctrl.NodeName) {
		return
	}
	s.maybeStartPreparedReshare(ctrl.EpochID)
}

func (s *TssServer) applyStartReshare(ctrl controlMessage) {
	newParticipants := append([]string(nil), ctrl.Participants...)
	oldParticipants := append([]string(nil), ctrl.OldParticipants...)
	s.logDebug("reshare", "prepared",
		F("session", ctrl.EpochID),
		F("old_committee", oldParticipants),
		F("new_committee", newParticipants),
		F("threshold", ctrl.Threshold),
	)
	if containsString(oldParticipants, s.nodeName) && !containsString(newParticipants, s.nodeName) {
		s.logDebug("reshare", "local_role",
			F("session", ctrl.EpochID),
			F("role", "old_only"),
		)
	}
	if !containsString(oldParticipants, s.nodeName) && containsString(newParticipants, s.nodeName) {
		s.logDebug("reshare", "local_role",
			F("session", ctrl.EpochID),
			F("role", "new_only"),
		)
	}
	previousEpochID := ctrl.OldEpochID
	if previousEpochID == "" {
		previousEpochID = s.oldEpochIDForReshare(ctrl.EpochID)
	}
	go s.startResharingParty(ctrl.EpochID, ctrl.EpochID, previousEpochID, ctrl.OldCommittee, oldParticipants, ctrl.OldThreshold, ctrl.NewCommittee, newParticipants, ctrl.Threshold)
}

func (s *TssServer) TriggerReshareActivation(reason string) {
	sessionID, _, err := s.latestActivatableReshare()
	if err != nil {
		log.Printf("[%s] Could not trigger resharing activation: %v", s.nodeName, err)
		return
	}

	if s.isEpochCoordinator() {
		targets, err := s.activateStagedReshare(sessionID)
		if err != nil {
			log.Printf("[%s] Could not activate resharing session %s: %v", s.nodeName, sessionID, err)
			return
		}
		ctrl := controlMessage{
			EpochID: sessionID,
			Reason:  reason,
		}
		s.broadcastControlToNodes(targets, controlSessionActivateReshare, ctrl)
		return
	}

	target := s.currentCoordinatorTarget()
	if target == "" {
		log.Printf("[%s] No epoch coordinator known for resharing activation", s.nodeName)
		return
	}
	if err := s.sendControl(target, controlSessionActivateReshare, controlMessage{EpochID: sessionID, Reason: reason}); err != nil {
		log.Printf("[%s] Failed sending resharing activation request to coordinator %s: %v", s.nodeName, target, err)
	}
}

func (s *TssServer) applyActivateReshare(ctrl controlMessage) {
	sessionID := ctrl.EpochID
	if sessionID == "" {
		var err error
		sessionID, _, err = s.latestActivatableReshare()
		if err != nil {
			log.Printf("[%s] Could not activate resharing session: %v", s.nodeName, err)
			return
		}
	}

	targets, err := s.activateStagedReshare(sessionID)
	if err != nil {
		log.Printf("[%s] Failed activating resharing session %s: %v", s.nodeName, sessionID, err)
		return
	}

	if s.isEpochCoordinator() {
		ctrl.EpochID = sessionID
		s.broadcastControlToNodes(targets, controlSessionActivateReshare, ctrl)
	}
}

func (s *TssServer) latestActivatableReshare() (string, []string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var latest *stagedReshareState
	for _, state := range s.stagedCommittees {
		if state == nil || state.Activated {
			continue
		}
		if latest == nil || state.SessionID > latest.SessionID {
			latest = state
		}
	}
	if latest == nil {
		return "", nil, fmt.Errorf("no staged resharing session is ready for activation")
	}
	targets := uniqueSortedStrings(append(append([]string(nil), latest.OldParticipants...), latest.Participants...))
	return latest.SessionID, targets, nil
}

func (s *TssServer) activateStagedReshare(sessionID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	state := s.stagedCommittees[sessionID]
	if state == nil {
		return nil, fmt.Errorf("no staged resharing state found")
	}
	if state.Activated {
		return uniqueSortedStrings(append(append([]string(nil), state.OldParticipants...), state.Participants...)), nil
	}

	roleState := state.ApprovedRoles[resharingRoleNew]
	if roleState == nil || len(roleState.PartyIDs) == 0 {
		roleState = state.ApprovedRoles[resharingRoleOld]
	}
	if roleState == nil || len(roleState.PartyIDs) == 0 {
		return nil, fmt.Errorf("staged resharing session has no committee metadata")
	}

	newParticipants := append([]string(nil), state.Participants...)
	targets := uniqueSortedStrings(append(append([]string(nil), state.OldParticipants...), newParticipants...))
	selfInNewCommittee := containsString(newParticipants, s.nodeName)
	newRoleState := state.ApprovedRoles[resharingRoleNew]

	if selfInNewCommittee {
		if newRoleState == nil || newRoleState.SaveData == nil || newRoleState.SaveData.Xi == nil {
			return nil, fmt.Errorf("local node is part of the new committee but has no staged share")
		}
	}
	if current := s.activeCommittee; current != nil && state.PreviousEpochID != "" && current.EpochID != state.PreviousEpochID {
		return nil, fmt.Errorf("staged resharing session expects previous epoch %s but local active epoch is %s", state.PreviousEpochID, current.EpochID)
	}

	var promotedSave *eddsakeygen.LocalPartySaveData
	if selfInNewCommittee {
		promotedSave = newRoleState.SaveData
	}
	s.activeCommittee = newCommitteeState(state.EpochID, state.PreviousEpochID, newParticipants, state.Threshold, roleState.PartyIDs, promotedSave)
	s.syncLegacyCommitteeFieldsLocked()
	if s.currentCoordinator == "" || !containsString(newParticipants, s.currentCoordinator) {
		if len(newParticipants) > 0 {
			s.currentCoordinator = newParticipants[0]
		} else {
			s.currentCoordinator = ""
		}
	}
	s.currentMembership = normalizeMembership(filterMembershipByNames(s.currentMembership, newParticipants))
	state.Activated = true
	state.ActivatedAt = time.Now()
	s.lastActivationAt = state.ActivatedAt

	if selfInNewCommittee {
		s.logInfo("reshare", "activated",
			F("session", sessionID),
			F("new_committee", newParticipants),
			F("threshold", state.Threshold),
			F("retired_local_share", false),
		)
	} else {
		s.logInfo("reshare", "activated",
			F("session", sessionID),
			F("new_committee", newParticipants),
			F("threshold", state.Threshold),
			F("retired_local_share", true),
		)
	}

	return targets, nil
}

func (s *TssServer) handleReshareChallenge(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.CandidateNode == "" || len(ctrl.Challenge) == 0 {
		return
	}
	if ctrl.CandidateNode != s.nodeName {
		return
	}
	if !s.hasLocallyValidLDevID() {
		log.Printf("[%s] Ignoring resharing challenge for %s because no valid local LDevID is installed", s.nodeName, ctrl.EpochID)
		return
	}

	s.mu.RLock()
	privKey := s.localPrivKey
	certDER := append([]byte(nil), s.localCertDER...)
	s.mu.RUnlock()
	if privKey == nil || len(certDER) == 0 {
		log.Printf("[%s] Cannot answer resharing challenge for %s because local certificate material is incomplete", s.nodeName, ctrl.EpochID)
		return
	}

	signature, err := signAdmissionChallenge(privKey, ctrl.Challenge)
	if err != nil {
		log.Printf("[%s] Signing resharing challenge failed for %s: %v", s.nodeName, ctrl.EpochID, err)
		return
	}

	response := controlMessage{
		EpochID:            ctrl.EpochID,
		CandidateNode:      s.nodeName,
		CertDER:            certDER,
		Challenge:          append([]byte(nil), ctrl.Challenge...),
		ChallengeSignature: signature,
	}
	target := ctrl.Coordinator
	if target == "" {
		target = ctrl.Initiator
	}
	if err := s.sendControl(target, controlSessionReshareProof, response); err != nil {
		log.Printf("[%s] Failed sending resharing proof for %s to %s: %v", s.nodeName, ctrl.EpochID, target, err)
		return
	}
	s.logDebug("reshare", "proof_returned",
		F("session", ctrl.EpochID),
		F("candidate", s.nodeName),
		F("certificate_valid", true),
	)
}

func (s *TssServer) handleReshareProof(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.CandidateNode == "" {
		return
	}

	approved, reason := s.evaluateReshareCandidateProof(ctrl.CandidateNode, ctrl.CertDER, ctrl.Challenge, ctrl.ChallengeSignature)
	s.logDebug("reshare", "certificate_evaluated",
		F("session", ctrl.EpochID),
		F("candidate", ctrl.CandidateNode),
		F("reviewer", s.nodeName),
		F("certificate_valid", approved),
		F("reason", reason),
	)
	if !approved {
		s.recordReshareProof(ctrl.EpochID, ctrl.CandidateNode, nil)
		s.recordReshareVote(ctrl.EpochID, ctrl.CandidateNode, s.nodeName, false, reason)
		s.maybeFinalizeReshareVotes(ctrl.EpochID)
		return
	}

	proof := &reshareProof{
		CandidateNode: ctrl.CandidateNode,
		CertDER:       append([]byte(nil), ctrl.CertDER...),
		Challenge:     append([]byte(nil), ctrl.Challenge...),
		Signature:     append([]byte(nil), ctrl.ChallengeSignature...),
	}
	s.recordReshareProof(ctrl.EpochID, ctrl.CandidateNode, proof)
	s.recordReshareVote(ctrl.EpochID, ctrl.CandidateNode, s.nodeName, true, "")

	ctrl.Coordinator = s.nodeName
	ctrl.OldParticipants = s.oldParticipantsForReshare(ctrl.EpochID)
	s.broadcastControlToNodes(s.oldParticipantsForReshare(ctrl.EpochID), controlSessionReshareReview, ctrl)
	s.maybeFinalizeReshareVotes(ctrl.EpochID)
}

func (s *TssServer) handleReshareReview(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.CandidateNode == "" {
		return
	}
	oldParticipants := ctrl.OldParticipants
	if len(oldParticipants) == 0 {
		oldParticipants = s.oldParticipantsForReshare(ctrl.EpochID)
	}
	if !containsString(oldParticipants, s.nodeName) {
		return
	}
	approved, reason := s.evaluateReshareCandidateProof(ctrl.CandidateNode, ctrl.CertDER, ctrl.Challenge, ctrl.ChallengeSignature)
	s.logDebug("reshare", "certificate_evaluated",
		F("session", ctrl.EpochID),
		F("candidate", ctrl.CandidateNode),
		F("reviewer", s.nodeName),
		F("certificate_valid", approved),
		F("reason", reason),
	)
	vote := controlMessage{
		EpochID:       ctrl.EpochID,
		CandidateNode: ctrl.CandidateNode,
		NodeName:      s.nodeName,
		Approved:      approved,
		Error:         reason,
	}
	target := ctrl.Coordinator
	if target == "" {
		target = ctrl.Initiator
	}
	if target == "" {
		return
	}
	if err := s.sendControl(target, controlSessionReshareVote, vote); err != nil {
		log.Printf("[%s] Failed sending resharing vote for candidate %s to %s: %v", s.nodeName, ctrl.CandidateNode, target, err)
		return
	}
}

func (s *TssServer) handleReshareVote(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.CandidateNode == "" || ctrl.NodeName == "" {
		return
	}
	s.recordReshareVote(ctrl.EpochID, ctrl.CandidateNode, ctrl.NodeName, ctrl.Approved, ctrl.Error)
	s.maybeFinalizeReshareVotes(ctrl.EpochID)
}

func (s *TssServer) beginReshare(reshareID string, hash string, coordinator string, candidates []participantInfo, oldEpochID string, oldParticipants []string, oldThreshold int, threshold int) {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	s.pendingReshare = &reshareState{
		ID:              reshareID,
		Hash:            hash,
		Coordinator:     coordinator,
		Candidates:      append([]participantInfo(nil), candidates...),
		OldEpochID:      oldEpochID,
		OldParticipants: append([]string(nil), oldParticipants...),
		OldThreshold:    oldThreshold,
		Threshold:       threshold,
		ReviewStarted:   false,
		Acks:            map[string]bool{},
		Challenges:      map[string][]byte{},
		Proofs:          map[string]*reshareProof{},
		Votes:           map[string]map[string]bool{},
	}
	s.mu.Lock()
	s.lastReshareAt = time.Now()
	s.mu.Unlock()
}

func (s *TssServer) recordReshareAck(reshareID string, hash string, nodeName string) bool {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID || s.pendingReshare.Hash != hash {
		return false
	}
	s.pendingReshare.Acks[nodeName] = true
	return true
}

func (s *TssServer) recordReshareProof(reshareID string, candidate string, proof *reshareProof) {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		return
	}
	s.pendingReshare.Proofs[candidate] = proof
}

func (s *TssServer) recordReshareVote(reshareID string, candidate string, voter string, approved bool, reason string) {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		return
	}
	if s.pendingReshare.Votes[candidate] == nil {
		s.pendingReshare.Votes[candidate] = map[string]bool{}
	}
	s.pendingReshare.Votes[candidate][voter] = approved

	approvedCount, rejectedCount := countAdmissionVotes(s.pendingReshare.Votes[candidate])
	required := requiredSigners(len(s.pendingReshare.OldParticipants))
	s.logDebug("reshare", "review_recorded",
		F("session", reshareID),
		F("candidate", candidate),
		F("reviewer", voter),
		F("approved", approved),
		F("certificate_valid", approved),
		F("approvals", approvedCount),
		F("rejections", rejectedCount),
		F("required", required),
		F("reason", reason),
	)
	if approvedCount == required {
		s.logInfo("reshare", "candidate_approved",
			F("session", reshareID),
			F("candidate", candidate),
			F("approvals", approvedCount),
			F("required", required),
		)
	}
	if rejectedCount == len(s.pendingReshare.OldParticipants)-required+1 {
		s.logInfo("reshare", "candidate_rejected",
			F("session", reshareID),
			F("candidate", candidate),
			F("rejections", rejectedCount),
			F("required", required),
			F("reason", reason),
		)
	}
}

func (s *TssServer) maybeStartPreparedReshare(reshareID string) {
	s.reshareMu.Lock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		s.reshareMu.Unlock()
		return
	}

	requiredAcks := uniqueSortedStrings(append(participantNamesFromMembership(s.pendingReshare.Candidates), s.pendingReshare.OldParticipants...))
	allAcked := true
	for _, participant := range requiredAcks {
		if !s.pendingReshare.Acks[participant] {
			allAcked = false
			break
		}
	}
	if !allAcked {
		s.reshareMu.Unlock()
		return
	}
	if s.pendingReshare.ReviewStarted {
		s.reshareMu.Unlock()
		return
	}
	s.pendingReshare.ReviewStarted = true

	candidates := append([]participantInfo(nil), s.pendingReshare.Candidates...)
	coordinator := s.pendingReshare.Coordinator
	reshareIDCopy := s.pendingReshare.ID
	s.reshareMu.Unlock()

	s.logDebug("reshare", "proof_collection_started", F("session", reshareIDCopy))
	for _, candidate := range candidates {
		challenge, err := generateAdmissionChallenge()
		if err != nil {
			log.Printf("[%s] Failed generating resharing challenge for candidate %s: %v", s.nodeName, candidate.NodeName, err)
			continue
		}
		s.storeReshareChallenge(reshareIDCopy, candidate.NodeName, challenge)
		ctrl := controlMessage{
			EpochID:       reshareIDCopy,
			Initiator:     coordinator,
			Coordinator:   s.nodeName,
			CandidateNode: candidate.NodeName,
			Challenge:     challenge,
		}
		target := candidate.Address
		if target == "" {
			target = candidate.NodeName
		}
		if err := s.sendControl(target, controlSessionReshareChallenge, ctrl); err != nil {
			log.Printf("[%s] Failed sending resharing challenge for candidate %s to %s: %v", s.nodeName, candidate.NodeName, target, err)
			s.recordReshareProof(reshareIDCopy, candidate.NodeName, nil)
			s.recordReshareVote(reshareIDCopy, candidate.NodeName, s.nodeName, false, "challenge delivery failed")
		}
	}
	s.maybeFinalizeReshareVotes(reshareIDCopy)
}

func (s *TssServer) maybeFinalizeReshareVotes(reshareID string) {
	s.reshareMu.Lock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		s.reshareMu.Unlock()
		return
	}

	required := requiredSigners(len(s.pendingReshare.OldParticipants))
	candidates := append([]participantInfo(nil), s.pendingReshare.Candidates...)
	oldEpochID := s.pendingReshare.OldEpochID
	oldParticipants := append([]string(nil), s.pendingReshare.OldParticipants...)
	oldThreshold := s.pendingReshare.OldThreshold
	threshold := s.pendingReshare.Threshold
	coordinator := s.pendingReshare.Coordinator

	approvedNames := make([]string, 0, len(candidates))
	pendingDecision := false
	for _, candidate := range candidates {
		votes := s.pendingReshare.Votes[candidate.NodeName]
		approvedCount, rejectedCount := countAdmissionVotes(votes)
		if approvedCount >= required {
			approvedNames = append(approvedNames, candidate.NodeName)
			continue
		}
		if rejectedCount > len(oldParticipants)-required {
			continue
		}
		pendingDecision = true
		break
	}
	if pendingDecision {
		s.reshareMu.Unlock()
		return
	}

	s.pendingReshare = nil
	s.reshareMu.Unlock()

	approvedNames = uniqueSortedStrings(approvedNames)
	ctrl := controlMessage{
		Initiator:       coordinator,
		Coordinator:     s.nodeName,
		EpochID:         reshareID,
		OldEpochID:      oldEpochID,
		CommitteeHash:   committeeHash(oldEpochID, "", oldParticipants, oldThreshold, partyIDsFromDescriptors(s.currentOldCommitteeDescriptors(oldParticipants))),
		OldParticipants: oldParticipants,
		OldCommittee:    s.currentOldCommitteeDescriptors(oldParticipants),
		NewCommittee:    newCommitteeDescriptors(reshareID, approvedNames),
		OldThreshold:    oldThreshold,
		Participants:    approvedNames,
		Threshold:       threshold,
	}

	s.logInfo("reshare", "committee_approved",
		F("session", reshareID),
		F("new_committee", approvedNames),
		F("old_committee", oldParticipants),
		F("threshold", threshold),
	)
	s.applyStartReshare(ctrl)
	s.broadcastControlToNodes(uniqueSortedStrings(append(approvedNames, oldParticipants...)), controlSessionStartReshare, ctrl)
}

func (s *TssServer) currentOldCommitteeDescriptors(oldParticipants []string) []partyDescriptor {
	activeCommittee := s.activeCommitteeSnapshot()
	if activeCommittee == nil {
		return nil
	}
	return descriptorsForPartyIDs(partiesForParticipants(activeCommittee.PartyIDs, oldParticipants))
}

func (s *TssServer) storeReshareChallenge(reshareID string, candidate string, challenge []byte) {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		return
	}
	s.pendingReshare.Challenges[candidate] = append([]byte(nil), challenge...)
}

func (s *TssServer) oldParticipantsForReshare(reshareID string) []string {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		return nil
	}
	return append([]string(nil), s.pendingReshare.OldParticipants...)
}

func (s *TssServer) oldEpochIDForReshare(reshareID string) string {
	s.reshareMu.Lock()
	defer s.reshareMu.Unlock()
	if s.pendingReshare == nil || s.pendingReshare.ID != reshareID {
		return ""
	}
	return s.pendingReshare.OldEpochID
}

func (s *TssServer) evaluateReshareCandidateProof(candidateNode string, certDER []byte, challenge []byte, signature []byte) (bool, string) {
	s.mu.RLock()
	rootCert := s.rootCert
	s.mu.RUnlock()

	if rootCert == nil {
		return false, "current cluster root certificate is not installed"
	}
	if len(certDER) == 0 {
		return false, "candidate certificate is missing"
	}
	if len(challenge) == 0 {
		return false, "candidate challenge is missing"
	}
	if len(signature) == 0 {
		return false, "candidate challenge signature is missing"
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return false, fmt.Sprintf("candidate certificate parsing failed: %v", err)
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false, "candidate certificate is outside its validity window"
	}
	if err := cert.CheckSignatureFrom(rootCert); err != nil {
		return false, fmt.Sprintf("candidate certificate verification failed: %v", err)
	}
	if !candidateIdentityMatchesNode(cert, candidateNode) {
		return false, fmt.Sprintf("candidate certificate identity does not match node %s", candidateNode)
	}
	if err := verifyAdmissionChallengeSignature(cert, challenge, signature); err != nil {
		return false, fmt.Sprintf("candidate proof-of-possession failed: %v", err)
	}
	return true, ""
}

func (s *TssServer) hasLocallyValidLDevID() bool {
	s.mu.RLock()
	certDER := append([]byte(nil), s.localCertDER...)
	rootCert := s.rootCert
	s.mu.RUnlock()

	if rootCert == nil || len(certDER) == 0 {
		return false
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		log.Printf("[%s] Local LDevID parse failed during resharing eligibility check: %v", s.nodeName, err)
		return false
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		log.Printf("[%s] Local LDevID is outside its validity window during resharing eligibility check", s.nodeName)
		return false
	}
	if err := cert.CheckSignatureFrom(rootCert); err != nil {
		log.Printf("[%s] Local LDevID signature validation failed during resharing eligibility check: %v", s.nodeName, err)
		return false
	}
	if !candidateIdentityMatchesNode(cert, s.nodeName) {
		log.Printf("[%s] Local LDevID subject does not match local node name during resharing eligibility check", s.nodeName)
		return false
	}
	return true
}

func (s *TssServer) broadcastControlToNodes(nodes []string, session string, ctrl controlMessage) {
	self := s.selfParticipant()
	for _, node := range uniqueSortedStrings(nodes) {
		if node == "" || node == self.Address || node == self.NodeName {
			continue
		}
		if err := s.sendControl(node, session, ctrl); err != nil {
			log.Printf("[%s] Failed sending %s to %s: %v", s.nodeName, session, node, err)
		}
	}
}

func candidateIdentityMatchesNode(cert *x509.Certificate, nodeName string) bool {
	if cert == nil || nodeName == "" {
		return false
	}
	cn := strings.TrimSpace(cert.Subject.CommonName)
	if cn == nodeName {
		return true
	}
	return strings.HasPrefix(cn, nodeName+".")
}

func containsString(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func uniqueSortedStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return participantNamesFromMembership(func() []participantInfo {
		membership := make([]participantInfo, 0, len(result))
		for _, value := range result {
			membership = append(membership, participantInfo{NodeName: value})
		}
		return membership
	}())
}
