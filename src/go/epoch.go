package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	mrand "math/rand"
	"sort"
	"time"

	pb "chord-pki/mpc"

	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/tss"
)

// TriggerKeygenBroadcast starts a clockwise ring-walk that collects a stable participant snapshot.
func (s *TssServer) TriggerKeygenBroadcast(reason string) {
	s.mu.RLock()
	if s.keygenStarted {
		s.mu.RUnlock()
		s.logDebug("epoch", "start_trigger_ignored", F("reason", "keygen_already_started"))
		return
	}
	s.mu.RUnlock()

	walkID := fmt.Sprintf("walk-%s-%d", s.nodeName, time.Now().UnixNano())
	s.markWalkSeen(walkID)

	ctrl := controlMessage{
		WalkID:     walkID,
		Initiator:  s.nodeName,
		Reason:     reason,
		Membership: []participantInfo{s.selfParticipant()},
	}

	nextHop, err := s.currentSuccessorTarget()
	if err != nil {
		log.Printf("[%s] Could not determine successor for membership walk: %v", s.nodeName, err)
		return
	}
	if nextHop == "" || nextHop == s.selfParticipant().Address {
		s.finalizeMembershipWalk(ctrl)
		return
	}

	s.logInfo("epoch", "membership_walk_started",
		F("walk_id", walkID),
		F("successor", nextHop),
		F("reason", reason),
	)
	if err := s.sendControl(nextHop, controlSessionMembershipWalk, ctrl); err != nil {
		log.Printf("[%s] Failed to forward membership walk: %v", s.nodeName, err)
	}
}

func (s *TssServer) handleMembershipWalk(msg *pb.WireMessage, ctrl controlMessage) {
	if ctrl.WalkID == "" || ctrl.Initiator == "" {
		return
	}

	if s.nodeName == ctrl.Initiator && msg.FromNode != "" {
		s.finalizeMembershipWalk(ctrl)
		return
	}

	if s.markWalkSeen(ctrl.WalkID) {
		return
	}

	ctrl.Membership = upsertParticipant(ctrl.Membership, s.selfParticipant())
	nextHop, err := s.currentSuccessorTarget()
	if err != nil {
		log.Printf("[%s] Membership walk %s stalled: %v", s.nodeName, ctrl.WalkID, err)
		return
	}
	if nextHop == "" {
		log.Printf("[%s] Membership walk %s has no successor to forward to", s.nodeName, ctrl.WalkID)
		return
	}
	if err := s.sendControl(nextHop, controlSessionMembershipWalk, ctrl); err != nil {
		log.Printf("[%s] Failed forwarding membership walk %s to %s: %v", s.nodeName, ctrl.WalkID, nextHop, err)
	}
}

func (s *TssServer) finalizeMembershipWalk(ctrl controlMessage) {
	membership := normalizeMembership(ctrl.Membership)
	if len(membership) < 2 {
		log.Printf("[%s] Not enough nodes discovered during membership walk %s", s.nodeName, ctrl.WalkID)
		return
	}

	participantNames := participantNamesFromMembership(membership)
	required := requiredSigners(len(participantNames))
	threshold := required - 1
	epochID := fmt.Sprintf("epoch-%d", time.Now().UnixNano())
	hash := membershipHash(membership)

	s.beginEpoch(epochID, hash, ctrl.Initiator, membership, threshold)
	s.recordEpochAck(epochID, hash, s.nodeName)

	snapshot := controlMessage{
		Initiator:    ctrl.Initiator,
		EpochID:      epochID,
		SnapshotHash: hash,
		Membership:   membership,
		Participants: participantNames,
		Threshold:    threshold,
		Reason:       ctrl.Reason,
	}

	s.logInfo("epoch", "membership_walk_completed",
		F("walk_id", ctrl.WalkID),
		F("epoch_id", epochID),
		F("participants", participantNames),
		F("required_signers", required),
	)
	s.broadcastControlToMembership(membership, controlSessionPrepareEpoch, snapshot)
	s.maybeStartPreparedEpoch(epochID)
}

func (s *TssServer) handleEpochPreparation(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.Initiator == "" {
		return
	}

	membership := normalizeMembership(ctrl.Membership)
	if !membershipContains(membership, s.nodeName) {
		log.Printf("[%s] Ignoring epoch %s because local node is not part of the snapshot", s.nodeName, ctrl.EpochID)
		return
	}

	coordinator := membershipAddressForNode(membership, ctrl.Initiator)
	if coordinator == "" {
		coordinator = ctrl.Initiator
	}
	ack := controlMessage{
		EpochID:      ctrl.EpochID,
		SnapshotHash: ctrl.SnapshotHash,
		NodeName:     s.nodeName,
	}
	if err := s.sendControl(coordinator, controlSessionEpochAck, ack); err != nil {
		log.Printf("[%s] Failed to acknowledge epoch %s: %v", s.nodeName, ctrl.EpochID, err)
	}
}

func (s *TssServer) handleEpochAck(ctrl controlMessage) {
	if ctrl.EpochID == "" || ctrl.NodeName == "" {
		return
	}
	if !s.recordEpochAck(ctrl.EpochID, ctrl.SnapshotHash, ctrl.NodeName) {
		return
	}
	s.maybeStartPreparedEpoch(ctrl.EpochID)
}

func (s *TssServer) applyStartKeygen(ctrl controlMessage) {
	s.mu.Lock()
	s.participants = append([]string(nil), ctrl.Participants...)
	s.threshold = ctrl.Threshold
	if ctrl.EpochID != "" {
		s.currentEpochID = ctrl.EpochID
	}
	if ctrl.Initiator != "" {
		s.currentCoordinator = ctrl.Initiator
	}
	if len(ctrl.Membership) > 0 {
		s.currentMembership = append([]participantInfo(nil), ctrl.Membership...)
	}
	s.issuedCert = map[string]bool{}
	s.lockBroadcastSent = false
	s.mu.Unlock()
	go s.startKeygen(ctrl.Participants, ctrl.Threshold)
}

func (s *TssServer) startKeygen(participants []string, threshold int) {
	s.mu.Lock()
	if s.saveData != nil || s.keygenStarted {
		s.mu.Unlock()
		s.logDebug("dkg", "start_ignored", F("reason", "already_started"))
		return
	}
	s.participants = append([]string(nil), participants...)
	s.threshold = threshold
	s.keygenStarted = true
	s.lastKeygenStartAt = time.Now()
	s.mu.Unlock()

	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if isBroadcast {
			BroadcastMessage(participants, s.nodeName, wireBytes, "")
		} else {
			SendUnicastMessage(dest, s.nodeName, wireBytes, false, "")
		}
	}

	onDkgFinished := func(data *eddsakeygen.LocalPartySaveData) {
		s.mu.Lock()
		s.saveData = data
		epochID := s.currentEpochID
		participantsCopy := append([]string(nil), s.participants...)
		thresholdCopy := s.threshold
		partiesCopy := append([]*tss.PartyID(nil), s.sortedParties...)
		committee := newCommitteeState(epochID, "", participantsCopy, thresholdCopy, partiesCopy, data)
		s.activeCommittee = committee
		s.lastDkgCompleteAt = time.Now()
		s.mu.Unlock()
		s.logInfo("dkg", "keyshare_stored")

		if s.isEpochCoordinator() {
			go func() {
				time.Sleep(3 * time.Second)
				s.generateAndBroadcastRootCertificate()
			}()
		}
	}

	s.logInfo("dkg", "started",
		F("participants", participants),
		F("threshold", threshold),
	)
	party, sortedParties := InitializeDKG(s.nodeName, s.currentEpochID, participants, threshold, sendMsg, onDkgFinished)

	s.mu.Lock()
	s.party = party
	s.sortedParties = sortedParties
	s.mu.Unlock()
}

func (s *TssServer) beginEpoch(epochID string, hash string, coordinator string, membership []participantInfo, threshold int) {
	s.epochMu.Lock()
	defer s.epochMu.Unlock()
	s.pendingEpoch = &epochState{
		ID:           epochID,
		Hash:         hash,
		Coordinator:  coordinator,
		Participants: append([]participantInfo(nil), membership...),
		Threshold:    threshold,
		Acks:         map[string]bool{},
	}
}

func (s *TssServer) recordEpochAck(epochID string, hash string, nodeName string) bool {
	s.epochMu.Lock()
	defer s.epochMu.Unlock()
	if s.pendingEpoch == nil || s.pendingEpoch.ID != epochID || s.pendingEpoch.Hash != hash {
		return false
	}
	s.pendingEpoch.Acks[nodeName] = true
	return true
}

func (s *TssServer) maybeStartPreparedEpoch(epochID string) {
	s.epochMu.Lock()
	if s.pendingEpoch == nil || s.pendingEpoch.ID != epochID {
		s.epochMu.Unlock()
		return
	}

	allAcked := true
	for _, participant := range s.pendingEpoch.Participants {
		if !s.pendingEpoch.Acks[participant.NodeName] {
			allAcked = false
			break
		}
	}
	if !allAcked {
		s.epochMu.Unlock()
		return
	}

	participants := participantNamesFromMembership(s.pendingEpoch.Participants)
	membership := append([]participantInfo(nil), s.pendingEpoch.Participants...)
	threshold := s.pendingEpoch.Threshold
	coordinator := s.pendingEpoch.Coordinator
	s.pendingEpoch = nil
	s.epochMu.Unlock()

	s.mu.Lock()
	s.currentEpochID = epochID
	s.currentCoordinator = coordinator
	s.currentMembership = append([]participantInfo(nil), membership...)
	s.issuedCert = map[string]bool{}
	s.lockBroadcastSent = false
	s.mu.Unlock()

	ctrl := controlMessage{
		Initiator:    coordinator,
		EpochID:      epochID,
		Membership:   membership,
		Participants: participants,
		Threshold:    threshold,
	}
	s.logInfo("epoch", "keygen_broadcast",
		F("epoch_id", epochID),
		F("participants", participants),
		F("required_signers", threshold+1),
	)
	s.applyStartKeygen(ctrl)
	s.broadcastControlToMembership(membership, controlSessionStartKeygen, ctrl)
}

func (s *TssServer) selfParticipant() participantInfo {
	address := s.nodeName
	if s.chordNode != nil {
		if host := hostFromAddr(s.chordNode.Address()); host != "" {
			address = host
		}
	}
	return participantInfo{
		NodeName: s.nodeName,
		Address:  address,
	}
}

func (s *TssServer) isEpochCoordinator() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.currentCoordinator != "" && s.currentCoordinator == s.nodeName
}

func (s *TssServer) currentCoordinatorTarget() string {
	s.mu.RLock()
	coordinator := s.currentCoordinator
	membership := append([]participantInfo(nil), s.currentMembership...)
	s.mu.RUnlock()
	if coordinator == "" {
		return ""
	}
	return membershipAddressForNode(membership, coordinator)
}

func (s *TssServer) currentSuccessorTarget() (string, error) {
	if s.chordNode == nil {
		return "", fmt.Errorf("chord node is not initialized")
	}
	successors := s.chordNode.Successors()
	if len(successors) == 0 {
		return "", fmt.Errorf("no successor information available yet")
	}
	target := hostFromAddr(successors[0].Address)
	if target == "" {
		target = successors[0].Name
	}
	return target, nil
}

func (s *TssServer) broadcastControlToMembership(membership []participantInfo, session string, ctrl controlMessage) {
	s.broadcastControlToHosts(participantHostsFromMembership(membership), session, ctrl)
}

func (s *TssServer) broadcastControlToHosts(hosts []string, session string, ctrl controlMessage) {
	self := s.selfParticipant()
	for _, host := range hosts {
		if host == "" || host == self.Address || host == self.NodeName {
			continue
		}
		if err := s.sendControl(host, session, ctrl); err != nil {
			log.Printf("[%s] Failed sending %s to %s: %v", s.nodeName, session, host, err)
		}
	}
}

func normalizeMembership(membership []participantInfo) []participantInfo {
	byName := make(map[string]participantInfo, len(membership))
	for _, participant := range membership {
		if participant.NodeName == "" {
			continue
		}
		current := byName[participant.NodeName]
		if current.NodeName == "" || current.Address == "" {
			byName[participant.NodeName] = participant
		}
	}

	normalized := make([]participantInfo, 0, len(byName))
	for _, participant := range byName {
		if participant.Address == "" {
			participant.Address = participant.NodeName
		}
		normalized = append(normalized, participant)
	}
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].NodeName < normalized[j].NodeName
	})
	return normalized
}

func upsertParticipant(membership []participantInfo, participant participantInfo) []participantInfo {
	for i := range membership {
		if membership[i].NodeName == participant.NodeName {
			if membership[i].Address == "" {
				membership[i].Address = participant.Address
			}
			return membership
		}
	}
	return append(membership, participant)
}

func participantNamesFromMembership(membership []participantInfo) []string {
	names := make([]string, 0, len(membership))
	for _, participant := range membership {
		names = append(names, participant.NodeName)
	}
	sort.Strings(names)
	return names
}

func participantHostsFromMembership(membership []participantInfo) []string {
	seen := map[string]bool{}
	hosts := make([]string, 0, len(membership))
	for _, participant := range membership {
		host := participant.Address
		if host == "" {
			host = participant.NodeName
		}
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts
}

func membershipContains(membership []participantInfo, nodeName string) bool {
	for _, participant := range membership {
		if participant.NodeName == nodeName {
			return true
		}
	}
	return false
}

func membershipAddressForNode(membership []participantInfo, nodeName string) string {
	for _, participant := range membership {
		if participant.NodeName == nodeName {
			if participant.Address != "" {
				return participant.Address
			}
			return participant.NodeName
		}
	}
	return ""
}

func filterMembershipByNames(membership []participantInfo, names []string) []participantInfo {
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		if name != "" {
			allowed[name] = true
		}
	}
	filtered := make([]participantInfo, 0, len(names))
	for _, participant := range membership {
		if participant.NodeName != "" && allowed[participant.NodeName] {
			filtered = append(filtered, participant)
			delete(allowed, participant.NodeName)
		}
	}
	for name := range allowed {
		filtered = append(filtered, participantInfo{
			NodeName: name,
			Address:  name,
		})
	}
	return filtered
}

func membershipHash(membership []participantInfo) string {
	payload, err := json.Marshal(normalizeMembership(membership))
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func (s *TssServer) sendControl(target string, session string, ctrl controlMessage) error {
	return SendUnicastMessage(target, s.nodeName, mustJSON(ctrl), false, session)
}

func mustJSON(ctrl controlMessage) []byte {
	data, err := json.Marshal(ctrl)
	if err != nil {
		panic(err)
	}
	return data
}

func requiredSigners(total int) int {
	if total <= 1 {
		return total
	}
	required := (total + 1) / 2
	if required < 2 {
		required = 2
	}
	return required
}

func randomizedEnrollmentDelay() time.Duration {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	return time.Duration(rng.Intn(5)+1) * time.Second
}

func (s *TssServer) markWalkSeen(walkID string) bool {
	s.walkMu.Lock()
	defer s.walkMu.Unlock()
	now := time.Now()
	for id, expiresAt := range s.seenWalks {
		if !expiresAt.After(now) {
			delete(s.seenWalks, id)
		}
	}
	if expiresAt, exists := s.seenWalks[walkID]; exists && expiresAt.After(now) {
		return true
	}
	s.seenWalks[walkID] = now.Add(seenWalkTTL)
	return false
}

func (s *TssServer) cleanupExpiredWalks(now time.Time) {
	s.walkMu.Lock()
	defer s.walkMu.Unlock()

	for walkID, expiresAt := range s.seenWalks {
		if !expiresAt.After(now) {
			delete(s.seenWalks, walkID)
		}
	}
}
