package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"

	pb "chord-pki/mpc"

	"github.com/bnb-chain/tss-lib/v2/common"
	"github.com/bnb-chain/tss-lib/v2/tss"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const admissionSigningSessionPrefix = "sign-admission:"

func (s *TssServer) waitForTargetParty(sessionID string, timeout time.Duration) tss.Party {
	deadline := time.Now().Add(timeout)
	for {
		targetParty := s.party
		if sessionID != "" {
			s.mu.RLock()
			if s.signingSession == sessionID {
				targetParty = s.activeSigning
			} else {
				targetParty = nil
			}
			s.mu.RUnlock()
			if targetParty == nil {
				targetParty = s.activeResharingParty(sessionID)
			}
		}

		if targetParty != nil {
			return targetParty
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// StartSigning is invoked on helper nodes before the epoch coordinator starts a threshold signing round.
// Helpers accept at most one active signing session at a time.
func (s *TssServer) StartSigning(ctx context.Context, req *pb.InternalSignRequest) (*pb.Ack, error) {
	s.logDebug("signing", "helper_session_started",
		F("session", req.SessionId),
		F("participants", req.Participants),
	)

	s.mu.RLock()
	saveData := s.saveData
	sortedParties := append([]*tss.PartyID(nil), s.sortedParties...)
	threshold := s.threshold
	s.mu.RUnlock()

	if saveData == nil {
		return nil, fmt.Errorf("keygen has not finished yet")
	}
	if err := s.ensureSigningRequestAuthorized(req.SessionId, req.DataToSign); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "%v", err)
	}
	if !s.tryBeginSigningSession(req.SessionId, nil) {
		return nil, status.Errorf(codes.ResourceExhausted, "node %s is busy with signing session %s", s.nodeName, s.currentSigningSession())
	}

	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if isBroadcast {
			BroadcastMessage(req.Participants, s.nodeName, wireBytes, req.SessionId)
		} else {
			SendUnicastMessage(dest, s.nodeName, wireBytes, false, req.SessionId)
		}
	}

	party, endCh := InitializeSigning(s.nodeName, req.Participants, sortedParties, saveData, threshold, req.DataToSign, sendMsg)
	s.setSigningParty(req.SessionId, party)
	go func(sessionID string, completion <-chan *common.SignatureData) {
		select {
		case <-completion:
		case <-time.After(90 * time.Second):
		}
		s.clearSigningParty(sessionID)
	}(req.SessionId, endCh)

	return &pb.Ack{}, nil
}

func (s *TssServer) RequestSignature(ctx context.Context, req *pb.SignRequest) (*pb.SignResponse, error) {
	if !s.isEpochCoordinator() {
		return nil, status.Errorf(codes.FailedPrecondition, "node %s is not the active epoch coordinator", s.nodeName)
	}

	s.signMu.Lock()
	defer s.signMu.Unlock()

	s.mu.RLock()
	rootCert := s.rootCert
	s.mu.RUnlock()
	if rootCert == nil {
		return nil, fmt.Errorf("root certificate not available yet")
	}

	template, err := s.handleCSR(req.CsrBytes)
	if err != nil {
		return nil, err
	}
	template.Issuer = rootCert.Subject
	template.SignatureAlgorithm = x509.PureEd25519

	tbsBytes, err := s.createTBSBytes(template)
	if err != nil {
		return nil, err
	}

	finalCertDER, err := s.signCertificate(req.RequesterId, tbsBytes)
	if err != nil {
		return nil, err
	}

	s.markCertificateIssued(req.RequesterId)

	return &pb.SignResponse{
		FinalCert: finalCertDER,
	}, nil
}

func (s *TssServer) signCertificate(requester string, tbsBytes []byte) ([]byte, error) {
	sessionID := fmt.Sprintf("sign-%s-%d", requester, time.Now().UnixNano())
	participants := s.selectSigningParticipants()
	return s.signCertificateWithSession(sessionID, requester, participants, tbsBytes)
}

func (s *TssServer) signAdmissionCertificate(admissionID string, requester string, tbsBytes []byte) ([]byte, error) {
	sessionID := fmt.Sprintf("%s%s:%s:%d", admissionSigningSessionPrefix, admissionID, requester, time.Now().UnixNano())
	participants := s.selectAdmissionSigningParticipants(admissionID)
	return s.signCertificateWithSession(sessionID, requester, participants, tbsBytes)
}

func (s *TssServer) signCertificateWithSession(sessionID string, requester string, participants []string, tbsBytes []byte) ([]byte, error) {
	if len(participants) == 0 {
		return nil, fmt.Errorf("no signing participants available")
	}
	s.logDebug("signing", "helper_selected",
		F("session", sessionID),
		F("requester", requester),
		F("participants", participants),
	)

	sigData, err := s.runThresholdSignature(sessionID, participants, tbsBytes)
	if err != nil {
		return nil, err
	}

	return s.assembleFinalCertificate(tbsBytes, sigData.Signature)
}

// runThresholdSignature coordinates one threshold signing round for a single certificate payload.
func (s *TssServer) runThresholdSignature(sessionID string, participants []string, msgBytes []byte) (*common.SignatureData, error) {
	s.mu.RLock()
	saveData := s.saveData
	sortedParties := append([]*tss.PartyID(nil), s.sortedParties...)
	threshold := s.threshold
	s.mu.RUnlock()

	if saveData == nil {
		return nil, fmt.Errorf("keygen has not completed")
	}
	if err := s.ensureSigningRequestAuthorized(sessionID, msgBytes); err != nil {
		return nil, err
	}

	for _, p := range participants {
		if p == s.nodeName {
			continue
		}

		conn, err := grpc.NewClient(p+":8046", grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return nil, fmt.Errorf("failed to connect to node %s for signing: %w", p, err)
		}
		client := pb.NewTssTransportClient(conn)
		_, err = client.StartSigning(context.Background(), &pb.InternalSignRequest{
			SessionId:    sessionID,
			DataToSign:   msgBytes,
			Participants: participants,
		})
		conn.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to trigger node %s for signing: %w", p, err)
		}
	}

	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if isBroadcast {
			BroadcastMessage(participants, s.nodeName, wireBytes, sessionID)
		} else {
			SendUnicastMessage(dest, s.nodeName, wireBytes, false, sessionID)
		}
	}

	party, endCh := InitializeSigning(s.nodeName, participants, sortedParties, saveData, threshold, msgBytes, sendMsg)
	if !s.tryBeginSigningSession(sessionID, party) {
		return nil, fmt.Errorf("node %s is busy with signing session %s", s.nodeName, s.currentSigningSession())
	}
	defer s.clearSigningParty(sessionID)

	select {
	case sigData := <-endCh:
		s.logInfo("signing", "session_completed", F("session", sessionID))
		return sigData, nil
	case <-time.After(60 * time.Second):
		return nil, fmt.Errorf("signing session %s timed out", sessionID)
	}
}

func (s *TssServer) selectSigningParticipants() []string {
	s.mu.RLock()
	participants := append([]string(nil), s.participants...)
	localNode := s.nodeName
	s.mu.RUnlock()

	sort.Strings(participants)
	required := requiredSigners(len(participants))
	if len(participants) <= required {
		return participants
	}

	selected := make([]string, 0, required)
	selected = append(selected, localNode)

	others := make([]string, 0, len(participants)-1)
	for _, participant := range participants {
		if participant != localNode {
			others = append(others, participant)
		}
	}

	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	rng.Shuffle(len(others), func(i, j int) {
		others[i], others[j] = others[j], others[i]
	})

	needed := required - 1
	if needed > len(others) {
		needed = len(others)
	}
	selected = append(selected, others[:needed]...)

	if len(selected) < required {
		for _, participant := range participants {
			if participant == localNode || containsString(selected, participant) {
				continue
			}
			selected = append(selected, participant)
			if len(selected) == required {
				break
			}
		}
	}

	sort.Strings(selected)
	return selected
}

func (s *TssServer) selectAdmissionSigningParticipants(admissionID string) []string {
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[admissionID]
	approvedReviewers := make([]string, 0)
	if pending != nil {
		for reviewer, approved := range pending.Votes {
			if approved {
				approvedReviewers = append(approvedReviewers, reviewer)
			}
		}
	}
	s.admissionMu.Unlock()

	sort.Strings(approvedReviewers)
	required := requiredSigners(len(s.getParticipants()))
	if len(approvedReviewers) < required {
		return nil
	}

	selected := make([]string, 0, required)
	if containsString(approvedReviewers, s.nodeName) {
		selected = append(selected, s.nodeName)
	}

	others := make([]string, 0, len(approvedReviewers))
	for _, reviewer := range approvedReviewers {
		if reviewer != s.nodeName {
			others = append(others, reviewer)
		}
	}

	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	rng.Shuffle(len(others), func(i, j int) {
		others[i], others[j] = others[j], others[i]
	})

	for _, reviewer := range others {
		if len(selected) == required {
			break
		}
		selected = append(selected, reviewer)
	}
	sort.Strings(selected)
	return selected
}

func (s *TssServer) ensureSigningRequestAuthorized(sessionID string, dataToSign []byte) error {
	admissionID, ok := admissionIDFromSigningSession(sessionID)
	if !ok {
		return nil
	}
	if s.hasAdmissionSigningAuthorization(admissionID, dataToSign) {
		return nil
	}
	return fmt.Errorf("admission signing session %s is not locally authorized for these TBS bytes", admissionID)
}

func admissionIDFromSigningSession(sessionID string) (string, bool) {
	if !strings.HasPrefix(sessionID, admissionSigningSessionPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(sessionID, admissionSigningSessionPrefix)
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) == 0 || parts[0] == "" {
		return "", false
	}
	return parts[0], true
}

func (s *TssServer) getParticipants() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.participants...)
}

func (s *TssServer) setSigningParty(sessionID string, party tss.Party) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signingSession == sessionID {
		s.activeSigning = party
	}
}

func (s *TssServer) clearSigningParty(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signingSession == sessionID {
		s.activeSigning = nil
		s.signingSession = ""
	}
}

func (s *TssServer) tryBeginSigningSession(sessionID string, party tss.Party) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signingSession != "" && s.signingSession != sessionID {
		return false
	}
	s.signingSession = sessionID
	s.activeSigning = party
	return true
}

func (s *TssServer) currentSigningSession() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signingSession
}
