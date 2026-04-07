package main

import (
	"fmt"
	"log"
	"math/big"
	"time"

	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
	eddsaresharing "github.com/bnb-chain/tss-lib/v2/eddsa/resharing"
	"github.com/bnb-chain/tss-lib/v2/tss"
	"google.golang.org/protobuf/proto"
)

func InitializeResharing(localNodeID string, localRole resharingActorRole, oldPartyIDs []*tss.PartyID, newPartyIDs []*tss.PartyID, oldThreshold int, newThreshold int, currentSave *eddsakeygen.LocalPartySaveData, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) (tss.Party, []*tss.PartyID, []*tss.PartyID, chan *eddsakeygen.LocalPartySaveData, error) {
	sortedOldParties, oldPartyMap := clonePartyIDs(oldPartyIDs)
	sortedNewParties, newPartyMap := clonePartyIDs(newPartyIDs)

	var localParty *tss.PartyID
	switch localRole {
	case resharingRoleOld:
		localParty = oldPartyMap[localNodeID]
	case resharingRoleNew:
		localParty = newPartyMap[localNodeID]
	default:
		return nil, nil, nil, nil, fmt.Errorf("unsupported resharing actor role: %s", localRole)
	}
	if localParty == nil {
		return nil, nil, nil, nil, fmt.Errorf("local node %s has no resharing actor for role %s", localNodeID, localRole)
	}

	oldPeerCtx := tss.NewPeerContext(sortedOldParties)
	newPeerCtx := tss.NewPeerContext(sortedNewParties)
	params := tss.NewReSharingParameters(tss.Edwards(), oldPeerCtx, newPeerCtx, localParty, len(sortedOldParties), oldThreshold, len(sortedNewParties), newThreshold)

	var keyData eddsakeygen.LocalPartySaveData
	if localRole == resharingRoleOld && currentSave != nil {
		keyData = *currentSave
	} else {
		keyData = eddsakeygen.NewLocalPartySaveData(len(sortedNewParties))
	}

	outCh := make(chan tss.Message, len(sortedOldParties)+len(sortedNewParties)+2)
	endCh := make(chan *eddsakeygen.LocalPartySaveData, 1)
	party := eddsaresharing.NewLocalParty(params, keyData, outCh, endCh)

	go func() {
		if err := party.Start(); err != nil {
			log.Printf("[%s] Error starting resharing actor %s: %v", localNodeID, localRole, err)
		}
	}()

	go handleResharingMessages(localNodeID, localRole, outCh, sendMsg)

	return party, sortedOldParties, sortedNewParties, endCh, nil
}

func clonePartyIDs(partyIDs []*tss.PartyID) ([]*tss.PartyID, map[string]*tss.PartyID) {
	parties := make(tss.UnSortedPartyIDs, 0, len(partyIDs))
	for _, party := range partyIDs {
		if party == nil {
			continue
		}
		cloned := tss.NewPartyID(party.Id, party.Moniker, new(big.Int).SetBytes(party.Key))
		parties = append(parties, cloned)
	}
	sorted := tss.SortPartyIDs(parties)
	byNode := make(map[string]*tss.PartyID, len(sorted))
	for _, party := range sorted {
		byNode[party.Id] = party
	}
	return sorted, byNode
}

func buildNewResharingPartySet(nodeIDs []string) ([]*tss.PartyID, map[string]*tss.PartyID) {
	parties := make(tss.UnSortedPartyIDs, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		key := new(big.Int).SetBytes([]byte("reshare:new:" + id))
		parties = append(parties, tss.NewPartyID(id, id+"#new", key))
	}
	sorted := tss.SortPartyIDs(parties)
	byNode := make(map[string]*tss.PartyID, len(sorted))
	for _, party := range sorted {
		byNode[party.Id] = party
	}
	return sorted, byNode
}

func descriptorsForPartyIDs(partyIDs []*tss.PartyID) []partyDescriptor {
	descriptors := make([]partyDescriptor, 0, len(partyIDs))
	for _, party := range partyIDs {
		if party == nil {
			continue
		}
		descriptors = append(descriptors, partyDescriptor{
			NodeName: party.Id,
			Moniker:  party.Moniker,
			Key:      append([]byte(nil), party.Key...),
		})
	}
	return descriptors
}

func partyIDsFromDescriptors(descriptors []partyDescriptor) []*tss.PartyID {
	parties := make(tss.UnSortedPartyIDs, 0, len(descriptors))
	for _, descriptor := range descriptors {
		parties = append(parties, tss.NewPartyID(descriptor.NodeName, descriptor.Moniker, new(big.Int).SetBytes(descriptor.Key)))
	}
	return tss.SortPartyIDs(parties)
}

func newCommitteeDescriptors(nodeIDs []string) []partyDescriptor {
	newPartyIDs, _ := buildNewResharingPartySet(nodeIDs)
	return descriptorsForPartyIDs(newPartyIDs)
}

func handleResharingMessages(localNodeID string, localRole resharingActorRole, outCh <-chan tss.Message, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) {
	for msg := range outCh {
		dest := msg.GetTo()
		wrapperBytes, err := proto.Marshal(msg.WireMsg())
		if err != nil {
			log.Printf("[%s] Error serializing resharing message wrapper for role %s: %v", localNodeID, localRole, err)
			continue
		}
		_, routing, err := msg.WireBytes()
		if err != nil {
			log.Printf("[%s] Error serializing resharing message for role %s: %v", localNodeID, localRole, err)
			continue
		}
		if dest == nil || len(dest) == 0 {
			log.Printf("[%s] Unexpected resharing broadcast generated for role %s (%d bytes)", localNodeID, localRole, len(wrapperBytes))
			sendMsg("", wrapperBytes, true)
			continue
		}

		seen := map[string]bool{}
		for _, recipient := range dest {
			if recipient == nil || recipient.Id == "" || seen[recipient.Id] {
				continue
			}
			seen[recipient.Id] = true
			sendMsg(recipient.Id, wrapperBytes, routing.IsBroadcast)
		}
	}
}

func (s *TssServer) setResharingActor(sessionID string, role resharingActorRole, party tss.Party, oldPartyIDs []*tss.PartyID, newPartyIDs []*tss.PartyID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resharingActors == nil {
		s.resharingActors = map[string]map[resharingActorRole]*resharingActorState{}
	}
	if s.resharingActors[sessionID] == nil {
		s.resharingActors[sessionID] = map[resharingActorRole]*resharingActorState{}
	}
	s.resharingActors[sessionID][role] = &resharingActorState{
		SessionID:   sessionID,
		Role:        role,
		Party:       party,
		OldPartyIDs: append([]*tss.PartyID(nil), oldPartyIDs...),
		NewPartyIDs: append([]*tss.PartyID(nil), newPartyIDs...),
	}
}

func (s *TssServer) clearResharingActor(sessionID string, role resharingActorRole) {
	s.mu.Lock()
	defer s.mu.Unlock()
	actors := s.resharingActors[sessionID]
	if actors == nil {
		return
	}
	delete(actors, role)
	if len(actors) == 0 {
		delete(s.resharingActors, sessionID)
	}
}

func (s *TssServer) activeResharingParty(sessionID string) tss.Party {
	s.mu.RLock()
	defer s.mu.RUnlock()
	actors := s.resharingActors[sessionID]
	if len(actors) == 0 {
		return nil
	}
	for _, role := range []resharingActorRole{resharingRoleOld, resharingRoleNew} {
		if actor := actors[role]; actor != nil {
			return actor.Party
		}
	}
	for _, actor := range actors {
		if actor != nil && actor.Party != nil {
			return actor.Party
		}
	}
	return nil
}

func (s *TssServer) stageResharedData(sessionID string, role resharingActorRole, oldParticipants []string, participants []string, threshold int, parties []*tss.PartyID, saveData *eddsakeygen.LocalPartySaveData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stagedReshares == nil {
		s.stagedReshares = map[string]*stagedReshareState{}
	}
	state := s.stagedReshares[sessionID]
	if state == nil {
		state = &stagedReshareState{
			SessionID:     sessionID,
			ApprovedRoles: map[resharingActorRole]*stagedReshareRoleState{},
		}
		s.stagedReshares[sessionID] = state
	}
	state.OldParticipants = append([]string(nil), oldParticipants...)
	state.Participants = append([]string(nil), participants...)
	state.Threshold = threshold
	roleState := &stagedReshareRoleState{
		Role:     role,
		PartyIDs: append([]*tss.PartyID(nil), parties...),
	}
	if saveData != nil {
		copyData := *saveData
		roleState.SaveData = &copyData
	}
	state.ApprovedRoles[role] = roleState
}

func (s *TssServer) startResharingParty(sessionID string, oldCommittee []partyDescriptor, oldParticipants []string, oldThreshold int, newCommittee []partyDescriptor, newParticipants []string, newThreshold int) {
	s.mu.RLock()
	currentSave := s.saveData
	s.mu.RUnlock()

	if !containsString(oldParticipants, s.nodeName) && !containsString(newParticipants, s.nodeName) {
		return
	}
	if oldThreshold < 0 {
		oldThreshold = 0
	}
	if containsString(oldParticipants, s.nodeName) && currentSave == nil {
		log.Printf("[%s] Cannot start resharing session %s without existing key share data", s.nodeName, sessionID)
		return
	}
	if len(oldCommittee) == 0 {
		log.Printf("[%s] Cannot start resharing session %s without old committee descriptors", s.nodeName, sessionID)
		return
	}
	if len(newCommittee) == 0 {
		log.Printf("[%s] Cannot start resharing session %s without new committee descriptors", s.nodeName, sessionID)
		return
	}

	roles := make([]resharingActorRole, 0, 2)
	if containsString(newParticipants, s.nodeName) {
		roles = append(roles, resharingRoleNew)
	}
	if containsString(oldParticipants, s.nodeName) {
		roles = append(roles, resharingRoleOld)
	}
	for _, role := range roles {
		s.startResharingActor(sessionID, role, oldCommittee, oldParticipants, oldThreshold, newCommittee, newParticipants, newThreshold, currentSave)
	}
}

func (s *TssServer) startResharingActor(sessionID string, role resharingActorRole, oldCommittee []partyDescriptor, oldParticipants []string, oldThreshold int, newCommittee []partyDescriptor, newParticipants []string, newThreshold int, currentSave *eddsakeygen.LocalPartySaveData) {
	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if dest == "" {
			return
		}
		SendUnicastMessage(dest, s.nodeName, wireBytes, isBroadcast, sessionID)
	}

	oldPartyIDs := partyIDsFromDescriptors(oldCommittee)
	newPartyIDs := partyIDsFromDescriptors(newCommittee)
	party, oldPartyIDs, newPartyIDs, endCh, err := InitializeResharing(s.nodeName, role, oldPartyIDs, newPartyIDs, oldThreshold, newThreshold, currentSave, sendMsg)
	if err != nil {
		log.Printf("[%s] Failed initializing resharing actor %s for session %s: %v", s.nodeName, role, sessionID, err)
		return
	}
	s.setResharingActor(sessionID, role, party, oldPartyIDs, newPartyIDs)
	s.logDebug("reshare", "actor_started",
		F("session", sessionID),
		F("role", role),
		F("local_party", resharingPartyLabel(party)),
		F("old_committee", oldParticipants),
		F("new_committee", newParticipants),
		F("old_threshold", oldThreshold),
		F("new_threshold", newThreshold),
	)

	go func() {
		defer s.clearResharingActor(sessionID, role)
		select {
		case saveData := <-endCh:
			if saveData != nil && saveData.Xi != nil {
				s.logDebug("reshare", "actor_completed",
					F("session", sessionID),
					F("role", role),
					F("staged_share", true),
				)
			} else {
				s.logDebug("reshare", "actor_completed",
					F("session", sessionID),
					F("role", role),
					F("staged_share", false),
				)
			}
			s.stageResharedData(sessionID, role, oldParticipants, newParticipants, newThreshold, newPartyIDs, saveData)
		case <-time.After(90 * time.Second):
			log.Printf("[%s] Resharing actor %s for session %s timed out waiting_for=%v local_party=%s", s.nodeName, role, sessionID, partyIDSliceLabels(party.WaitingFor()), resharingPartyLabel(party))
		}
	}()
}

func partiesForParticipants(all []*tss.PartyID, participants []string) []*tss.PartyID {
	allowed := make(map[string]bool, len(participants))
	for _, participant := range participants {
		allowed[participant] = true
	}
	selected := make([]*tss.PartyID, 0, len(participants))
	for _, party := range all {
		if party != nil && allowed[party.Id] {
			selected = append(selected, party)
		}
	}
	return selected
}

func resharingPartyLabel(party tss.Party) string {
	if party == nil || party.PartyID() == nil {
		return "<nil>"
	}
	return party.PartyID().String()
}

func partyIDSliceLabels(ids []*tss.PartyID) []string {
	if len(ids) == 0 {
		return nil
	}
	labels := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == nil {
			continue
		}
		labels = append(labels, id.String())
	}
	return labels
}
