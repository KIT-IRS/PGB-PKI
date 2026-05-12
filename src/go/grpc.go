package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	pb "chord-pki/mpc"

	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
	eddsaresharing "github.com/bnb-chain/tss-lib/v2/eddsa/resharing"
	"github.com/bnb-chain/tss-lib/v2/tss"
	"github.com/ollelogdahl/concord"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

const (
	controlSessionMembershipWalk     = "control:membership-walk"
	controlSessionPrepareEpoch       = "control:prepare-epoch"
	controlSessionEpochAck           = "control:epoch-ack"
	controlSessionStartKeygen        = "control:start-keygen"
	controlSessionOldShareholderWalk = "control:old-shareholder-walk"
	controlSessionReshareWalk        = "control:reshare-walk"
	controlSessionPrepareReshare     = "control:prepare-reshare"
	controlSessionReshareAck         = "control:reshare-ack"
	controlSessionReshareChallenge   = "control:reshare-challenge"
	controlSessionReshareProof       = "control:reshare-proof"
	controlSessionReshareReview      = "control:reshare-review"
	controlSessionReshareVote        = "control:reshare-vote"
	controlSessionStartReshare       = "control:start-reshare"
	controlSessionActivateReshare    = "control:activate-reshare"
	controlSessionInstallRoot        = "control:install-root"
	controlSessionLockEpoch          = "control:lock-epoch"
	controlSessionJoinPolicyRequest  = "control:join-policy-request"
	controlSessionJoinPolicyResult   = "control:join-policy-result"
	controlSessionAdmissionOpen      = "control:admission-open"
	controlSessionAdmissionChallenge = "control:admission-challenge"
	controlSessionAdmissionComplete  = "control:admission-complete"
	controlSessionAdmissionResult    = "control:admission-result"
	controlSessionAdmissionReview    = "control:admission-review"
	controlSessionAdmissionVote      = "control:admission-vote"
)

const (
	seenWalkTTL                = 10 * time.Minute
	admissionPendingTTL        = 2 * time.Minute
	admissionCompletedTTL      = 30 * time.Second
	cleanupSweepInterval       = 30 * time.Second
	admissionTimeoutCleanupTTL = 5 * time.Second
)

type participantInfo struct {
	NodeName string `json:"node_name,omitempty"`
	Address  string `json:"address,omitempty"`
}

type partyDescriptor struct {
	NodeName string `json:"node_name,omitempty"`
	Moniker  string `json:"moniker,omitempty"`
	Key      []byte `json:"key,omitempty"`
}

type committeeReport struct {
	NodeName        string   `json:"node_name,omitempty"`
	Address         string   `json:"address,omitempty"`
	EpochID         string   `json:"epoch_id,omitempty"`
	PreviousEpochID string   `json:"previous_epoch_id,omitempty"`
	CommitteeHash   string   `json:"committee_hash,omitempty"`
	Participants    []string `json:"participants,omitempty"`
	Threshold       int      `json:"threshold,omitempty"`
	HoldsShare      bool     `json:"holds_share,omitempty"`
}

type controlMessage struct {
	NodeName           string            `json:"node_name,omitempty"`
	Address            string            `json:"address,omitempty"`
	Coordinator        string            `json:"coordinator,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	OldParticipants    []string          `json:"old_participants,omitempty"`
	Participants       []string          `json:"participants,omitempty"`
	OldCommittee       []partyDescriptor `json:"old_committee,omitempty"`
	NewCommittee       []partyDescriptor `json:"new_committee,omitempty"`
	Threshold          int               `json:"threshold,omitempty"`
	OldThreshold       int               `json:"old_threshold,omitempty"`
	RootCertDER        []byte            `json:"root_cert_der,omitempty"`
	WalkID             string            `json:"walk_id,omitempty"`
	Initiator          string            `json:"initiator,omitempty"`
	EpochID            string            `json:"epoch_id,omitempty"`
	OldEpochID         string            `json:"old_epoch_id,omitempty"`
	CommitteeHash      string            `json:"committee_hash,omitempty"`
	SnapshotHash       string            `json:"snapshot_hash,omitempty"`
	Membership         []participantInfo `json:"membership,omitempty"`
	CommitteeReports   []committeeReport `json:"committee_reports,omitempty"`
	AdmissionID        string            `json:"admission_id,omitempty"`
	CandidateNode      string            `json:"candidate_node,omitempty"`
	EnrollmentCertPEM  []byte            `json:"enrollment_cert_pem,omitempty"`
	CertDER            []byte            `json:"cert_der,omitempty"`
	TBSCertificate     []byte            `json:"tbs_certificate,omitempty"`
	TBSHash            []byte            `json:"tbs_hash,omitempty"`
	Challenge          []byte            `json:"challenge,omitempty"`
	ChallengeSignature []byte            `json:"challenge_signature,omitempty"`
	Identity           string            `json:"identity,omitempty"`
	TokenID            string            `json:"token_id,omitempty"`
	LeafPublicKeyDER   []byte            `json:"leaf_public_key_der,omitempty"`
	LeafSubject        string            `json:"leaf_subject,omitempty"`
	FinalCertDER       []byte            `json:"final_cert_der,omitempty"`
	JoinAllowed        bool              `json:"join_allowed,omitempty"`
	Approved           bool              `json:"approved,omitempty"`
	Error              string            `json:"error,omitempty"`
}

type epochState struct {
	ID           string
	Hash         string
	Coordinator  string
	Participants []participantInfo
	Threshold    int
	Acks         map[string]bool
}

type committeeState struct {
	EpochID         string
	PreviousEpochID string
	CommitteeHash   string
	Participants    []string
	Threshold       int
	PartyIDs        []*tss.PartyID
	SaveData        *eddsakeygen.LocalPartySaveData
}

type reshareState struct {
	ID              string
	Hash            string
	Coordinator     string
	Candidates      []participantInfo
	OldEpochID      string
	OldParticipants []string
	OldThreshold    int
	Threshold       int
	ReviewStarted   bool
	Acks            map[string]bool
	Challenges      map[string][]byte
	Proofs          map[string]*reshareProof
	Votes           map[string]map[string]bool
}

type reshareProof struct {
	CandidateNode string
	CertDER       []byte
	Challenge     []byte
	Signature     []byte
}

type resharingActorRole string

const (
	resharingRoleCombined resharingActorRole = "combined"
	resharingRoleOld      resharingActorRole = "old"
	resharingRoleNew      resharingActorRole = "new"
)

type resharingActorState struct {
	SessionID   string
	Role        resharingActorRole
	Party       tss.Party
	OldPartyIDs []*tss.PartyID
	NewPartyIDs []*tss.PartyID
}

type stagedReshareState struct {
	SessionID       string
	EpochID         string
	PreviousEpochID string
	OldParticipants []string
	Participants    []string
	Threshold       int
	ApprovedRoles   map[resharingActorRole]*stagedReshareRoleState
	Activated       bool
	ActivatedAt     time.Time
}

type stagedReshareRoleState struct {
	Role     resharingActorRole
	PartyIDs []*tss.PartyID
	SaveData *eddsakeygen.LocalPartySaveData
}

type TssServer struct {
	pb.UnimplementedTssTransportServer

	nodeName  string
	chordNode *concord.Concord
	startedAt time.Time

	party            tss.Party
	activeCommittee  *committeeState
	sortedParties    []*tss.PartyID
	saveData         *eddsakeygen.LocalPartySaveData
	activeSigning    tss.Party
	signingSession   string
	resharingActors  map[string]map[resharingActorRole]*resharingActorState
	resharePreflight map[string]*committeeState

	mu                 sync.RWMutex
	participants       []string
	threshold          int
	keygenStarted      bool
	currentEpochID     string
	currentCoordinator string
	currentMembership  []participantInfo
	rootCertDER        []byte
	rootCert           *x509.Certificate
	smartcardRootCert  *x509.Certificate
	smartcardRootPool  *x509.CertPool
	localPrivKey       crypto.PrivateKey
	localCertDER       []byte
	enrollmentStarted  bool
	locked             bool
	stagedCommittees   map[string]*stagedReshareState
	ringMember         bool
	ringCreator        bool
	joinTarget         string
	metricsAddr        string
	lastRingJoinAt     time.Time
	lastKeygenStartAt  time.Time
	lastDkgCompleteAt  time.Time
	lastRootInstallAt  time.Time
	lastLDevIDAt       time.Time
	lastLockAt         time.Time
	lastAdmissionAt    time.Time
	lastReshareAt      time.Time
	lastActivationAt   time.Time

	issuedMu   sync.Mutex
	issuedCert map[string]bool

	lockMu            sync.Mutex
	lockBroadcastSent bool

	signMu sync.Mutex

	walkMu    sync.Mutex
	seenWalks map[string]time.Time

	epochMu      sync.Mutex
	pendingEpoch *epochState

	reshareMu      sync.Mutex
	pendingReshare *reshareState

	admissionMu          sync.Mutex
	pendingAdmissions    map[string]*pendingAdmission
	admissionTokens      map[string]bool
	authorizedSignatures map[string]signingAuthorization
	joinPolicy           bool
}

func StartGrpcServer(port string, nodeName string, chordNode *concord.Concord) (*grpc.Server, *TssServer) {
	lis, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%s", port))
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	s := grpc.NewServer()
	tssServer := &TssServer{
		nodeName:             nodeName,
		chordNode:            chordNode,
		startedAt:            time.Now(),
		issuedCert:           map[string]bool{},
		seenWalks:            map[string]time.Time{},
		pendingAdmissions:    map[string]*pendingAdmission{},
		admissionTokens:      map[string]bool{},
		authorizedSignatures: map[string]signingAuthorization{},
		resharingActors:      map[string]map[resharingActorRole]*resharingActorState{},
		resharePreflight:     map[string]*committeeState{},
		stagedCommittees:     map[string]*stagedReshareState{},
	}

	pb.RegisterTssTransportServer(s, tssServer)

	go func() {
		if err := s.Serve(lis); err != nil {
			log.Fatalf("Failed to serve: %v", err)
		}
	}()

	go tssServer.runCleanupLoop()

	return s, tssServer
}

func (s *TssServer) runCleanupLoop() {
	ticker := time.NewTicker(cleanupSweepInterval)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()
		s.cleanupExpiredWalks(now)
		s.cleanupExpiredAdmissions(now)
	}
}

func BroadcastMessage(allNodes []string, localNode string, payload []byte, sessionID string) {
	for _, node := range allNodes {
		if node == localNode {
			continue
		}
		_ = SendUnicastMessage(node, localNode, payload, true, sessionID)
	}
}

func SendUnicastMessage(targetNode string, localNode string, payload []byte, isBroadcast bool, sessionID string) error {
	addr := fmt.Sprintf("%s:8046", targetNode)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Printf("Error connecting to %s: %v", targetNode, err)
		return err
	}
	defer conn.Close()

	c := pb.NewTssTransportClient(conn)
	_, err = c.SendTssMessage(context.Background(), &pb.WireMessage{
		SessionId:   sessionID,
		RoutingDest: targetNode,
		IsBroadcast: isBroadcast,
		Payload:     payload,
		FromNode:    localNode,
	})
	if err != nil {
		log.Printf("Error sending to %s: %v", targetNode, err)
		return err
	}
	return nil
}

// SendTssMessage routes either control traffic or TSS protocol messages.
// Signing messages are matched against the currently active signing session.
func (s *TssServer) SendTssMessage(ctx context.Context, msg *pb.WireMessage) (*pb.Ack, error) {
	if strings.HasPrefix(msg.SessionId, "control:") {
		return s.handleControlMessage(msg)
	}
	if strings.HasPrefix(msg.SessionId, "reshare-") {
		return s.handleIncomingResharingMessage(msg)
	}

	var fromParty *tss.PartyID
	for _, p := range s.partyIDsForSession(msg.SessionId) {
		if p.Id == msg.FromNode {
			fromParty = p
			break
		}
	}

	if fromParty == nil {
		return nil, fmt.Errorf("unknown sender: %s", msg.FromNode)
	}

	parsedMsg, err := parseSessionWireMessage(msg.SessionId, msg.Payload, fromParty, msg.IsBroadcast)
	if err != nil {
		return nil, err
	}

	targetParty := s.waitForTargetParty(msg.SessionId, 3*time.Second)

	if targetParty == nil {
		return nil, fmt.Errorf("no active party found for session: %s", msg.SessionId)
	}

	go func() {
		if _, err := targetParty.Update(parsedMsg); err != nil {
			log.Printf("Error updating party: %v", err)
		}
	}()

	return &pb.Ack{}, nil
}

func (s *TssServer) handleIncomingResharingMessage(msg *pb.WireMessage) (*pb.Ack, error) {
	deliveries, err := s.prepareResharingDeliveries(msg)
	if err != nil {
		if s.isCompletedResharingSession(msg.SessionId) {
			return &pb.Ack{}, nil
		}
		return nil, err
	}
	if len(deliveries) == 0 {
		if s.isCompletedResharingSession(msg.SessionId) {
			return &pb.Ack{}, nil
		}
		return nil, fmt.Errorf("no local resharing actor matched message for session: %s", msg.SessionId)
	}

	for _, delivery := range deliveries {
		targetParty := delivery.party
		parsedMsg := delivery.msg
		go func() {
			if _, err := targetParty.Update(parsedMsg); err != nil {
				log.Printf("Error updating resharing actor: %v", err)
			}
		}()
	}

	return &pb.Ack{}, nil
}

type resharingDelivery struct {
	party tss.Party
	msg   tss.ParsedMessage
}

func (s *TssServer) prepareResharingDeliveries(msg *pb.WireMessage) ([]resharingDelivery, error) {
	actors := s.waitForResharingActors(msg.SessionId, 3*time.Second)
	if len(actors) == 0 {
		return nil, fmt.Errorf("no active resharing actor found for session: %s", msg.SessionId)
	}

	wire := new(tss.MessageWrapper)
	if err := proto.Unmarshal(msg.Payload, wire); err != nil {
		return nil, err
	}
	if wire.Message == nil {
		return nil, fmt.Errorf("resharing message wrapper has no inner message")
	}
	inner, err := wire.Message.UnmarshalNew()
	if err != nil {
		return nil, err
	}
	content, ok := inner.(tss.MessageContent)
	if !ok {
		return nil, fmt.Errorf("resharing payload contained unknown message content")
	}

	targetRoles := resharingTargetRolesForContent(content, wire)
	senderRole, err := resharingSenderRoleForContent(content)
	if err != nil {
		return nil, err
	}

	deliveries := make([]resharingDelivery, 0, len(targetRoles))
	for _, role := range targetRoles {
		actor := actors[role]
		if actor == nil || actor.Party == nil {
			continue
		}
		fromParty := resharingPartyIDForRole(actor, senderRole, msg.FromNode)
		if fromParty == nil {
			return nil, fmt.Errorf("unknown resharing sender %s for role %s in session %s", msg.FromNode, senderRole, msg.SessionId)
		}
		parsedMsg, err := parseSessionWireMessage(msg.SessionId, msg.Payload, fromParty, msg.IsBroadcast)
		if err != nil {
			return nil, err
		}
		deliveries = append(deliveries, resharingDelivery{
			party: actor.Party,
			msg:   parsedMsg,
		})
	}

	return deliveries, nil
}

func (s *TssServer) isCompletedResharingSession(sessionID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sessionID == "" {
		return false
	}
	if actors := s.resharingActors[sessionID]; len(actors) > 0 {
		return false
	}
	_, ok := s.stagedCommittees[sessionID]
	return ok
}

func resharingTargetRolesForContent(content tss.MessageContent, wire *tss.MessageWrapper) []resharingActorRole {
	if wire != nil && wire.IsToOldAndNewCommittees {
		return []resharingActorRole{resharingRoleOld, resharingRoleNew}
	}
	if wire != nil && wire.IsToOldCommittee {
		return []resharingActorRole{resharingRoleOld}
	}
	return []resharingActorRole{resharingRoleNew}
}

func resharingSenderRoleForContent(content tss.MessageContent) (resharingActorRole, error) {
	switch content.(type) {
	case *eddsaresharing.DGRound1Message:
		return resharingRoleOld, nil
	case *eddsaresharing.DGRound2Message:
		return resharingRoleNew, nil
	case *eddsaresharing.DGRound3Message1:
		return resharingRoleOld, nil
	case *eddsaresharing.DGRound3Message2:
		return resharingRoleOld, nil
	case *eddsaresharing.DGRound4Message:
		return resharingRoleNew, nil
	}
	return "", fmt.Errorf("unsupported resharing message type: %T", content)
}

func resharingPartyIDForRole(actor *resharingActorState, role resharingActorRole, nodeName string) *tss.PartyID {
	var partyIDs []*tss.PartyID
	switch role {
	case resharingRoleOld:
		partyIDs = actor.OldPartyIDs
	case resharingRoleNew:
		partyIDs = actor.NewPartyIDs
	default:
		return nil
	}
	for _, partyID := range partyIDs {
		if partyID != nil && partyID.Id == nodeName {
			return partyID
		}
	}
	return nil
}

func (s *TssServer) waitForResharingActors(sessionID string, timeout time.Duration) map[resharingActorRole]*resharingActorState {
	deadline := time.Now().Add(timeout)
	for {
		s.mu.RLock()
		actors := s.resharingActors[sessionID]
		if len(actors) > 0 {
			copyActors := make(map[resharingActorRole]*resharingActorState, len(actors))
			for role, actor := range actors {
				copyActors[role] = actor
			}
			s.mu.RUnlock()
			return copyActors
		}
		s.mu.RUnlock()
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func parseSessionWireMessage(sessionID string, payload []byte, from *tss.PartyID, isBroadcast bool) (tss.ParsedMessage, error) {
	if strings.HasPrefix(sessionID, "reshare-") {
		wire := new(tss.MessageWrapper)
		if err := proto.Unmarshal(payload, wire); err != nil {
			return nil, err
		}
		wire.From = from.MessageWrapper_PartyID
		if wire.Message == nil {
			return nil, fmt.Errorf("resharing message wrapper has no inner message")
		}
		msg, err := wire.Message.UnmarshalNew()
		if err != nil {
			return nil, err
		}
		content, ok := msg.(tss.MessageContent)
		if !ok {
			return nil, fmt.Errorf("resharing payload contained unknown message content")
		}
		meta := tss.MessageRouting{
			From:                    from,
			IsBroadcast:             wire.IsBroadcast,
			IsToOldCommittee:        wire.IsToOldCommittee,
			IsToOldAndNewCommittees: wire.IsToOldAndNewCommittees,
		}
		if wire.To != nil {
			meta.To = make([]*tss.PartyID, len(wire.To))
			for i, dest := range wire.To {
				meta.To[i] = &tss.PartyID{MessageWrapper_PartyID: dest, Index: -1}
			}
		}
		return tss.NewMessage(meta, content, wire), nil
	}
	return tss.ParseWireMessage(payload, from, isBroadcast)
}

func (s *TssServer) partyIDsForSession(sessionID string) []*tss.PartyID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sessionID != "" {
		if actors := s.resharingActors[sessionID]; len(actors) > 0 {
			return flattenUniquePartyIDs(actors)
		}
	}
	if s.activeCommittee != nil && len(s.activeCommittee.PartyIDs) > 0 {
		return append([]*tss.PartyID(nil), s.activeCommittee.PartyIDs...)
	}
	return append([]*tss.PartyID(nil), s.sortedParties...)
}

func flattenUniquePartyIDs(actors map[resharingActorRole]*resharingActorState) []*tss.PartyID {
	if len(actors) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	combined := make([]*tss.PartyID, 0)
	for _, actor := range actors {
		if actor == nil {
			continue
		}
		for _, partyIDs := range [][]*tss.PartyID{actor.OldPartyIDs, actor.NewPartyIDs} {
			for _, partyID := range partyIDs {
				if partyID == nil || partyID.Id == "" || seen[partyID.Id] {
					continue
				}
				seen[partyID.Id] = true
				combined = append(combined, partyID)
			}
		}
	}
	return combined
}

func (s *TssServer) handleControlMessage(msg *pb.WireMessage) (*pb.Ack, error) {
	var ctrl controlMessage
	if err := json.Unmarshal(msg.Payload, &ctrl); err != nil {
		return nil, fmt.Errorf("failed to decode control message: %w", err)
	}

	switch msg.SessionId {
	case controlSessionMembershipWalk:
		go s.handleMembershipWalk(msg, ctrl)
	case controlSessionPrepareEpoch:
		go s.handleEpochPreparation(ctrl)
	case controlSessionEpochAck:
		go s.handleEpochAck(ctrl)
	case controlSessionStartKeygen:
		go s.applyStartKeygen(ctrl)
	case controlSessionOldShareholderWalk:
		go s.handleOldShareholderWalk(msg, ctrl)
	case controlSessionReshareWalk:
		go s.handleReshareWalk(msg, ctrl)
	case controlSessionPrepareReshare:
		go s.handleResharePreparation(ctrl)
	case controlSessionReshareAck:
		go s.handleReshareAck(ctrl)
	case controlSessionReshareChallenge:
		go s.handleReshareChallenge(ctrl)
	case controlSessionReshareProof:
		go s.handleReshareProof(ctrl)
	case controlSessionReshareReview:
		go s.handleReshareReview(ctrl)
	case controlSessionReshareVote:
		go s.handleReshareVote(ctrl)
	case controlSessionStartReshare:
		go s.applyStartReshare(ctrl)
	case controlSessionActivateReshare:
		go s.applyActivateReshare(ctrl)
	case controlSessionInstallRoot:
		if err := s.installRootCertificate(ctrl.RootCertDER); err != nil {
			return nil, err
		}
		go s.ensureEnrollment()
	case controlSessionLockEpoch:
		if s.isEpochCoordinator() && msg.FromNode != "" {
			go s.TriggerLockBroadcast(ctrl.Reason)
			return &pb.Ack{}, nil
		}
		if s.setLocked() {
			s.logInfo("cluster", "locked",
				F("locked", true),
				F("root_installed", true),
				F("ldevid_installed", true),
			)
		}
	case controlSessionJoinPolicyRequest:
		go s.handleJoinPolicyRequest(ctrl)
	case controlSessionJoinPolicyResult:
		go s.handleJoinPolicyResult(ctrl)
	case controlSessionAdmissionOpen:
		go s.handleAdmissionOpen(ctrl)
	case controlSessionAdmissionChallenge:
		go s.handleAdmissionChallenge(ctrl)
	case controlSessionAdmissionComplete:
		go s.handleAdmissionComplete(ctrl)
	case controlSessionAdmissionResult:
		go s.handleAdmissionResult(ctrl)
	case controlSessionAdmissionReview:
		go s.handleAdmissionReview(ctrl)
	case controlSessionAdmissionVote:
		go s.handleAdmissionVote(ctrl)
	default:
		return nil, fmt.Errorf("unknown control session: %s", msg.SessionId)
	}

	return &pb.Ack{}, nil
}

func (s *TssServer) TriggerLockBroadcast(reason string) {
	s.lockMu.Lock()
	if s.lockBroadcastSent {
		s.lockMu.Unlock()
		return
	}
	s.lockBroadcastSent = true
	s.lockMu.Unlock()

	if s.isEpochCoordinator() {
		ctrl := controlMessage{Reason: reason}
		s.handleControlMessage(&pb.WireMessage{SessionId: controlSessionLockEpoch, Payload: mustJSON(ctrl)})
		BroadcastMessage(s.getParticipants(), s.nodeName, mustJSON(ctrl), controlSessionLockEpoch)
		return
	}

	target := s.currentCoordinatorTarget()
	if target == "" {
		log.Printf("[%s] No epoch coordinator known for lock broadcast", s.nodeName)
		return
	}
	if err := s.sendControl(target, controlSessionLockEpoch, controlMessage{Reason: reason}); err != nil {
		log.Printf("[%s] Failed sending lock request to coordinator %s: %v", s.nodeName, target, err)
	}
}

func (s *TssServer) setLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked {
		return false
	}
	s.locked = true
	s.lastLockAt = time.Now()
	return true
}

func hostFromAddr(addr string) string {
	parts := strings.Split(addr, ":")
	return parts[0]
}
