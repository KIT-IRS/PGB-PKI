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
	"github.com/bnb-chain/tss-lib/v2/tss"
	"github.com/ollelogdahl/concord"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	controlSessionMembershipWalk     = "control:membership-walk"
	controlSessionPrepareEpoch       = "control:prepare-epoch"
	controlSessionEpochAck           = "control:epoch-ack"
	controlSessionStartKeygen        = "control:start-keygen"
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

type controlMessage struct {
	NodeName           string            `json:"node_name,omitempty"`
	Address            string            `json:"address,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	Participants       []string          `json:"participants,omitempty"`
	Threshold          int               `json:"threshold,omitempty"`
	RootCertDER        []byte            `json:"root_cert_der,omitempty"`
	WalkID             string            `json:"walk_id,omitempty"`
	Initiator          string            `json:"initiator,omitempty"`
	EpochID            string            `json:"epoch_id,omitempty"`
	SnapshotHash       string            `json:"snapshot_hash,omitempty"`
	Membership         []participantInfo `json:"membership,omitempty"`
	AdmissionID        string            `json:"admission_id,omitempty"`
	EnrollmentCertPEM  []byte            `json:"enrollment_cert_pem,omitempty"`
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

type TssServer struct {
	pb.UnimplementedTssTransportServer

	nodeName  string
	chordNode *concord.Concord

	party          tss.Party
	sortedParties  []*tss.PartyID
	saveData       *eddsakeygen.LocalPartySaveData
	activeSigning  tss.Party
	signingSession string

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

	issuedMu   sync.Mutex
	issuedCert map[string]bool

	lockMu            sync.Mutex
	lockBroadcastSent bool

	signMu sync.Mutex

	walkMu    sync.Mutex
	seenWalks map[string]time.Time

	epochMu      sync.Mutex
	pendingEpoch *epochState

	admissionMu       sync.Mutex
	pendingAdmissions map[string]*pendingAdmission
	admissionTokens   map[string]bool
	joinPolicy        bool
}

func StartGrpcServer(port string, nodeName string, chordNode *concord.Concord) (*grpc.Server, *TssServer) {
	lis, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%s", port))
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	s := grpc.NewServer()
	tssServer := &TssServer{
		nodeName:          nodeName,
		chordNode:         chordNode,
		issuedCert:        map[string]bool{},
		seenWalks:         map[string]time.Time{},
		pendingAdmissions: map[string]*pendingAdmission{},
		admissionTokens:   map[string]bool{},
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

	var fromParty *tss.PartyID
	for _, p := range s.sortedParties {
		if p.Id == msg.FromNode {
			fromParty = p
			break
		}
	}

	if fromParty == nil {
		return nil, fmt.Errorf("unknown sender: %s", msg.FromNode)
	}

	parsedMsg, err := tss.ParseWireMessage(msg.Payload, fromParty, msg.IsBroadcast)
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
			log.Printf("[%s] Node entered locked mode. Certificates are installed and future transport can use mTLS materials.", s.nodeName)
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
	return true
}

func hostFromAddr(addr string) string {
	parts := strings.Split(addr, ":")
	return parts[0]
}
