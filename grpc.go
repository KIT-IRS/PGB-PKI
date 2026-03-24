package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	mrand "math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	pb "chord-pki/mpc"

	"github.com/agl/ed25519/edwards25519"
	"github.com/bnb-chain/tss-lib/v2/common"
	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/tss"
	"github.com/ollelogdahl/concord"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const (
	controlSessionMembershipWalk = "control:membership-walk"
	controlSessionPrepareEpoch   = "control:prepare-epoch"
	controlSessionEpochAck       = "control:epoch-ack"
	controlSessionStartKeygen    = "control:start-keygen"
	controlSessionInstallRoot    = "control:install-root"
	controlSessionLockBootstrap  = "control:lock-bootstrap"
)

type participantInfo struct {
	NodeName string `json:"node_name,omitempty"`
	Address  string `json:"address,omitempty"`
}

type controlMessage struct {
	NodeName     string            `json:"node_name,omitempty"`
	Address      string            `json:"address,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	Participants []string          `json:"participants,omitempty"`
	Threshold    int               `json:"threshold,omitempty"`
	RootCertDER  []byte            `json:"root_cert_der,omitempty"`
	WalkID       string            `json:"walk_id,omitempty"`
	Initiator    string            `json:"initiator,omitempty"`
	EpochID      string            `json:"epoch_id,omitempty"`
	SnapshotHash string            `json:"snapshot_hash,omitempty"`
	Membership   []participantInfo `json:"membership,omitempty"`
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

	nodeName      string
	bootstrapNode string
	isBootstrap   bool
	chordNode     *concord.Concord

	party          tss.Party
	sortedParties  []*tss.PartyID
	saveData       *eddsakeygen.LocalPartySaveData
	activeSigning  tss.Party
	signingSession string

	mu                sync.RWMutex
	participants      []string
	threshold         int
	keygenStarted     bool
	rootCertDER       []byte
	rootCert          *x509.Certificate
	localPrivKey      crypto.PrivateKey
	localCertDER      []byte
	enrollmentStarted bool
	locked            bool

	issuedMu   sync.Mutex
	issuedCert map[string]bool

	lockMu            sync.Mutex
	lockBroadcastSent bool

	signMu sync.Mutex

	walkMu    sync.Mutex
	seenWalks map[string]bool

	epochMu      sync.Mutex
	pendingEpoch *epochState
}

func StartGrpcServer(port string, nodeName string, bootstrapNode string, chordNode *concord.Concord) (*grpc.Server, *TssServer) {
	lis, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%s", port))
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	s := grpc.NewServer()
	tssServer := &TssServer{
		nodeName:      nodeName,
		bootstrapNode: bootstrapNode,
		isBootstrap:   nodeName == bootstrapNode,
		chordNode:     chordNode,
		issuedCert:    map[string]bool{},
		seenWalks:     map[string]bool{},
	}

	pb.RegisterTssTransportServer(s, tssServer)

	go func() {
		if err := s.Serve(lis); err != nil {
			log.Fatalf("Failed to serve: %v", err)
		}
	}()

	return s, tssServer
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

	if s.party == nil {
		return nil, fmt.Errorf("party not initialized")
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

	targetParty := s.party
	if msg.SessionId != "" {
		targetParty = s.getSigningParty(msg.SessionId)
	}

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
		go s.startKeygen(ctrl.Participants, ctrl.Threshold)
	case controlSessionInstallRoot:
		if err := s.installRootCertificate(ctrl.RootCertDER); err != nil {
			return nil, err
		}
		go s.ensureEnrollment()
	case controlSessionLockBootstrap:
		if s.isBootstrap && msg.FromNode != "" {
			go s.TriggerLockBroadcast(ctrl.Reason)
			return &pb.Ack{}, nil
		}
		if s.setLocked() {
			log.Printf("[%s] Node entered locked mode. Certificates are installed and future transport can use mTLS materials.", s.nodeName)
		}
	default:
		return nil, fmt.Errorf("unknown control session: %s", msg.SessionId)
	}

	return &pb.Ack{}, nil
}

// TriggerKeygenBroadcast starts a clockwise ring-walk that collects a stable participant snapshot.
func (s *TssServer) TriggerKeygenBroadcast(reason string) {
	s.mu.RLock()
	if s.keygenStarted {
		s.mu.RUnlock()
		log.Printf("[%s] DKG already started, ignoring duplicate start trigger", s.nodeName)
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

	log.Printf("[%s] Starting membership walk %s via successor %s", s.nodeName, walkID, nextHop)
	if err := s.sendControl(nextHop, controlSessionMembershipWalk, ctrl); err != nil {
		log.Printf("[%s] Failed to forward membership walk: %v", s.nodeName, err)
	}
}

func (s *TssServer) TriggerLockBroadcast(reason string) {
	s.lockMu.Lock()
	if s.lockBroadcastSent {
		s.lockMu.Unlock()
		return
	}
	s.lockBroadcastSent = true
	s.lockMu.Unlock()

	if s.isBootstrap {
		ctrl := controlMessage{Reason: reason}
		s.handleControlMessage(&pb.WireMessage{SessionId: controlSessionLockBootstrap, Payload: mustJSON(ctrl)})
		BroadcastMessage(s.getParticipants(), s.nodeName, mustJSON(ctrl), controlSessionLockBootstrap)
		return
	}

	s.sendControl(s.bootstrapNode, controlSessionLockBootstrap, controlMessage{Reason: reason})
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

	log.Printf("[%s] Membership walk %s completed with participants %v (required signers: %d)", s.nodeName, ctrl.WalkID, participantNames, required)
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
	s.mu.Unlock()
	go s.startKeygen(ctrl.Participants, ctrl.Threshold)
}

func (s *TssServer) startKeygen(participants []string, threshold int) {
	s.mu.Lock()
	if s.saveData != nil || s.keygenStarted {
		s.mu.Unlock()
		log.Printf("[%s] DKG already started, ignoring duplicate start", s.nodeName)
		return
	}
	s.participants = append([]string(nil), participants...)
	s.threshold = threshold
	s.keygenStarted = true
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
		s.mu.Unlock()
		log.Printf("[%s] Local keyshare stored", s.nodeName)

		if s.isBootstrap {
			go func() {
				time.Sleep(3 * time.Second)
				s.generateAndBroadcastRootCertificate()
			}()
		}
	}

	log.Printf("[%s] Starting threshold keygen with participants %v and threshold %d", s.nodeName, participants, threshold)
	party, sortedParties := InitializeDKG(s.nodeName, participants, threshold, sendMsg, onDkgFinished)

	s.mu.Lock()
	s.party = party
	s.sortedParties = sortedParties
	s.mu.Unlock()
}

// StartSigning is invoked on helper nodes before the bootstrap starts a threshold signing round.
// Helpers accept at most one active signing session at a time.
func (s *TssServer) StartSigning(ctx context.Context, req *pb.InternalSignRequest) (*pb.Ack, error) {
	log.Printf("[%s] Internal start signal received for session %s", s.nodeName, req.SessionId)

	s.mu.RLock()
	saveData := s.saveData
	sortedParties := append([]*tss.PartyID(nil), s.sortedParties...)
	threshold := s.threshold
	s.mu.RUnlock()

	if saveData == nil {
		return nil, fmt.Errorf("keygen has not finished yet")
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
	s.signMu.Lock()
	defer s.signMu.Unlock()

	s.mu.RLock()
	rootCert := s.rootCert
	rootDER := append([]byte(nil), s.rootCertDER...)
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
		FinalCert:  finalCertDER,
		SignatureR: rootDER,
	}, nil
}

func (s *TssServer) signCertificate(requester string, tbsBytes []byte) ([]byte, error) {
	sessionID := fmt.Sprintf("sign-%s-%d", requester, time.Now().UnixNano())
	participants := s.selectSigningParticipants()
	if len(participants) == 0 {
		return nil, fmt.Errorf("no signing participants available")
	}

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
		log.Printf("[%s] Threshold signing finished for session %s", s.nodeName, sessionID)
		return sigData, nil
	case <-time.After(60 * time.Second):
		return nil, fmt.Errorf("signing session %s timed out", sessionID)
	}
}

func (s *TssServer) generateAndBroadcastRootCertificate() {
	for attempt := 1; attempt <= 10; attempt++ {
		s.mu.RLock()
		if s.rootCert != nil {
			s.mu.RUnlock()
			return
		}
		saveData := s.saveData
		s.mu.RUnlock()
		if saveData == nil {
			return
		}

		caPubKey := thresholdEd25519PublicKey(saveData)
		if caPubKey == nil {
			log.Printf("[%s] Threshold public key is not available yet", s.nodeName)
			time.Sleep(2 * time.Second)
			continue
		}

		template := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject: pkix.Name{
				CommonName:         "Distributed Chord-PKI Root CA",
				Organization:       []string{"Chord-PKI Research"},
				OrganizationalUnit: []string{"Distributed Root CA"},
				Country:            []string{"DE"},
			},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.PureEd25519,
			PublicKey:             caPubKey,
		}

		template.Issuer = template.Subject

		tbsBytes, err := s.createTBSBytes(template)
		if err != nil {
			log.Printf("[%s] Failed to create root CA TBS bytes: %v", s.nodeName, err)
			return
		}

		rootDER, err := s.signCertificate("root-ca", tbsBytes)
		if err != nil {
			log.Printf("[%s] Root CA signing attempt %d failed: %v", s.nodeName, attempt, err)
			time.Sleep(2 * time.Second)
			continue
		}

		if err := s.installRootCertificate(rootDER); err != nil {
			log.Printf("[%s] Failed to install root CA locally: %v", s.nodeName, err)
			return
		}

		ctrl := controlMessage{RootCertDER: rootDER}
		BroadcastMessage(s.getParticipants(), s.nodeName, mustJSON(ctrl), controlSessionInstallRoot)
		go s.ensureEnrollment()
		return
	}
}

func (s *TssServer) installRootCertificate(rootDER []byte) error {
	cert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return fmt.Errorf("failed to parse root certificate: %w", err)
	}

	s.mu.Lock()
	s.rootCertDER = append([]byte(nil), rootDER...)
	s.rootCert = cert
	s.mu.Unlock()

	if err := writeCertificatePEM("chord-root-ca.crt", rootDER); err != nil {
		return err
	}

	log.Printf("[%s] Root CA installed at chord-root-ca.crt", s.nodeName)
	return nil
}

func (s *TssServer) ensureEnrollment() {
	s.mu.Lock()
	if s.enrollmentStarted || s.rootCert == nil {
		s.mu.Unlock()
		return
	}
	s.enrollmentStarted = true
	s.mu.Unlock()

	go s.enrollLocalNode()
}

func (s *TssServer) enrollLocalNode() {
	for {
		delay := randomizedEnrollmentDelay()
		log.Printf("[%s] Waiting %s before requesting LDevID", s.nodeName, delay)
		time.Sleep(delay)

		privKey, csrBytes, err := s.buildLocalCSR()
		if err != nil {
			log.Printf("[%s] Failed to build CSR: %v", s.nodeName, err)
			time.Sleep(2 * time.Second)
			continue
		}

		conn, err := grpc.NewClient(s.bootstrapNode+":8046", grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			log.Printf("[%s] Could not connect to bootstrap CA: %v", s.nodeName, err)
			time.Sleep(2 * time.Second)
			continue
		}

		client := pb.NewTssTransportClient(conn)
		resp, err := client.RequestSignature(context.Background(), &pb.SignRequest{
			RequesterId: s.nodeName,
			CsrBytes:    csrBytes,
		})
		conn.Close()
		if err != nil {
			if status.Code(err) == codes.ResourceExhausted {
				log.Printf("[%s] Signer set is busy, waiting before retrying LDevID enrollment: %v", s.nodeName, err)
			} else {
				log.Printf("[%s] Signature request failed: %v", s.nodeName, err)
			}
			time.Sleep(2 * time.Second)
			continue
		}

		if err := s.installLeafCertificate(privKey, resp.FinalCert); err != nil {
			log.Printf("[%s] Failed to install LDevID: %v", s.nodeName, err)
			time.Sleep(2 * time.Second)
			continue
		}

		log.Printf("[%s] LDevID enrollment complete", s.nodeName)
		return
	}
}

func (s *TssServer) buildLocalCSR() (ed25519.PrivateKey, []byte, error) {
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	template := x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         fmt.Sprintf("%s.chord-pki.cluster", s.nodeName),
			Country:            []string{"DE"},
			Province:           []string{"Baden-Wuerttemberg"},
			Locality:           []string{"University-Town"},
			Organization:       []string{"Chord-PKI Research"},
			OrganizationalUnit: []string{"Node-Identity"},
		},
		SignatureAlgorithm: x509.PureEd25519,
	}

	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &template, privKey)
	if err != nil {
		return nil, nil, err
	}

	return privKey, csrBytes, nil
}

func (s *TssServer) installLeafCertificate(privKey ed25519.PrivateKey, certDER []byte) error {
	s.mu.RLock()
	rootCert := s.rootCert
	s.mu.RUnlock()
	if rootCert == nil {
		return fmt.Errorf("root certificate missing")
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}

	if err := cert.CheckSignatureFrom(rootCert); err != nil {
		return fmt.Errorf("certificate verification failed: %w", err)
	}

	if err := writeCertificatePEM(fmt.Sprintf("LDevID-%s.crt", s.nodeName), certDER); err != nil {
		return err
	}
	if err := writePrivateKeyPEM(fmt.Sprintf("LDevID-%s.key", s.nodeName), privKey); err != nil {
		return err
	}

	s.mu.Lock()
	s.localPrivKey = privKey
	s.localCertDER = append([]byte(nil), certDER...)
	s.mu.Unlock()

	log.Printf("[%s] Certificate saved to LDevID-%s.crt", s.nodeName, s.nodeName)
	return nil
}

func (s *TssServer) handleCSR(csrBytes []byte) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %v", err)
	}

	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature invalid: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      csr.Subject,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
		IsCA:                  false,
		PublicKey:             csr.PublicKey,
	}

	return template, nil
}

// createTBSBytes lets Go assemble a temporary certificate and then extracts only the
// TBSCertificate bytes, which are the bytes the threshold CA actually signs.
func (s *TssServer) createTBSBytes(template *x509.Certificate) ([]byte, error) {
	dummyPubKey, dummyCAKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	parent := &x509.Certificate{
		Subject:               template.Issuer,
		PublicKey:             dummyPubKey,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SignatureAlgorithm:    x509.PureEd25519,
	}
	if template.IsCA {
		parent.Subject = template.Subject
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, parent, template.PublicKey, dummyCAKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create dummy certificate: %v", err)
	}

	tempCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, err
	}

	return tempCert.RawTBSCertificate, nil
}

// assembleFinalCertificate rebuilds the final X.509 certificate from the TBS bytes
// and the raw Ed25519 threshold signature returned by tss-lib.
func (s *TssServer) assembleFinalCertificate(tbsBytes []byte, signature []byte) ([]byte, error) {
	type certificate struct {
		Raw                asn1.RawContent
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}

	finalCert := certificate{
		TBSCertificate: asn1.RawValue{FullBytes: tbsBytes},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112},
		},
		SignatureValue: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
	}

	return asn1.Marshal(finalCert)
}

func (s *TssServer) selectSigningParticipants() []string {
	s.mu.RLock()
	participants := append([]string(nil), s.participants...)
	s.mu.RUnlock()

	sort.Strings(participants)
	required := requiredSigners(len(participants))
	if len(participants) > required {
		participants = participants[:required]
	}
	return participants
}

// markCertificateIssued tracks completed leaf issuance on the bootstrap node and
// triggers the global locked state once every participant has a certificate installed.
func (s *TssServer) markCertificateIssued(nodeName string) {
	if !s.isBootstrap {
		return
	}

	s.issuedMu.Lock()
	if s.issuedCert == nil {
		s.issuedCert = map[string]bool{}
	}
	s.issuedCert[nodeName] = true
	snapshot := make(map[string]bool, len(s.issuedCert))
	for k, v := range s.issuedCert {
		snapshot[k] = v
	}
	s.issuedMu.Unlock()

	log.Printf("[%s] Issued certificate for %s", s.nodeName, nodeName)

	s.mu.RLock()
	locked := s.locked
	s.mu.RUnlock()
	if locked {
		return
	}

	allParticipants := s.getParticipants()

	go func() {
		time.Sleep(2 * time.Second)

		allReady := true
		for _, participant := range allParticipants {
			if !snapshot[participant] {
				allReady = false
				break
			}
		}

		s.mu.RLock()
		localReady := len(s.localCertDER) > 0
		s.mu.RUnlock()
		if !localReady {
			allReady = false
		}

		if allReady {
			s.TriggerLockBroadcast("all-certificates-issued")
		}
	}()
}

func (s *TssServer) getParticipants() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.participants...)
}

func (s *TssServer) getSigningParty(sessionID string) tss.Party {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.signingSession != sessionID {
		return nil
	}
	return s.activeSigning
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

func (s *TssServer) markWalkSeen(walkID string) bool {
	s.walkMu.Lock()
	defer s.walkMu.Unlock()
	if s.seenWalks[walkID] {
		return true
	}
	s.seenWalks[walkID] = true
	return false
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
	s.pendingEpoch = nil
	s.epochMu.Unlock()

	ctrl := controlMessage{
		Participants: participants,
		Threshold:    threshold,
	}
	log.Printf("[%s] Broadcasting start keygen for participants %v (required signers: %d)", s.nodeName, participants, threshold+1)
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

func writeCertificatePEM(path string, derBytes []byte) error {
	block := &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o644)
}

func writePrivateKeyPEM(path string, key crypto.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
}

func thresholdEd25519PublicKey(saveData *eddsakeygen.LocalPartySaveData) ed25519.PublicKey {
	if saveData == nil || saveData.EDDSAPub == nil {
		return nil
	}
	return ed25519.PublicKey(edwardsPointToEd25519Bytes(saveData.EDDSAPub.X(), saveData.EDDSAPub.Y()))
}

func edwardsPointToEd25519Bytes(x *big.Int, y *big.Int) []byte {
	out := bigIntToLittleEndian32(y)
	xBytes := bigIntToLittleEndian32(x)

	var xFE edwards25519.FieldElement
	edwards25519.FeFromBytes(&xFE, bytesToArray32(xBytes))
	if edwards25519.FeIsNegative(&xFE) == 1 {
		out[31] |= 1 << 7
	} else {
		out[31] &^= 1 << 7
	}
	return out
}

func bytesToArray32(in []byte) *[32]byte {
	var out [32]byte
	copy(out[:], in)
	return &out
}

func bigIntToLittleEndian32(v *big.Int) []byte {
	out := make([]byte, 32)
	if v == nil {
		return out
	}

	src := v.Bytes()
	if len(src) > 32 {
		src = src[len(src)-32:]
	}
	copy(out[32-len(src):], src)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
