package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"reflect"
	"time"
)

type pendingAdmission struct {
	ID                string
	ApplicantNode     string
	Initiator         string
	EnrollmentCertPEM []byte
	Challenge         []byte
	ChallengeSig      []byte
	Identity          string
	TokenID           string
	LeafPublicKeyDER  []byte
	LeafSubject       string
	TBSCertificate    []byte
	TBSHash           []byte
	FinalCertDER      []byte
	RootCertDER       []byte
	Votes             map[string]bool
	Reasons           map[string]string
	Completed         bool
	Approved          bool
	ResultError       string
	ExpiresAt         time.Time
}

type signingAuthorization struct {
	AdmissionID string
	Applicant   string
	TBSHash     []byte
	ExpiresAt   time.Time
}

func (s *TssServer) cleanupExpiredAdmissions(now time.Time) {
	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()

	for id, pending := range s.pendingAdmissions {
		if pending == nil || pending.ExpiresAt.IsZero() || pending.ExpiresAt.After(now) {
			continue
		}
		delete(s.pendingAdmissions, id)
	}
	for key, auth := range s.authorizedSignatures {
		if auth.ExpiresAt.IsZero() || auth.ExpiresAt.After(now) {
			continue
		}
		delete(s.authorizedSignatures, key)
	}
}

func (s *TssServer) setAdmissionExpiry(admissionID string, ttl time.Duration) {
	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()

	pending := s.pendingAdmissions[admissionID]
	if pending == nil {
		return
	}
	pending.ExpiresAt = time.Now().Add(ttl)
}

func (s *TssServer) allowsOpenJoin() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.locked
}

func (s *TssServer) admissionRequired() bool {
	return !s.allowsOpenJoin()
}

func (s *TssServer) handleJoinPolicyRequest(ctrl controlMessage) {
	result := controlMessage{
		NodeName:    ctrl.NodeName,
		JoinAllowed: s.allowsOpenJoin(),
		Reason:      "cluster join policy response",
	}
	target := ctrl.NodeName
	if target == "" {
		target = ctrl.Address
	}
	if target == "" {
		log.Printf("[%s] Ignoring join policy request without target node", s.nodeName)
		return
	}
	if err := s.sendControl(target, controlSessionJoinPolicyResult, result); err != nil {
		log.Printf("[%s] Failed sending join policy result to %s: %v", s.nodeName, target, err)
	}
}

func (s *TssServer) handleJoinPolicyResult(ctrl controlMessage) {
	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()
	if ctrl.NodeName == "" {
		return
	}
	if s.pendingAdmissions == nil {
		s.pendingAdmissions = map[string]*pendingAdmission{}
	}
	pending := s.pendingAdmissions["join-policy:"+ctrl.NodeName]
	if pending == nil {
		pending = &pendingAdmission{
			ID:        "join-policy:" + ctrl.NodeName,
			Votes:     map[string]bool{},
			Reasons:   map[string]string{},
			ExpiresAt: time.Now().Add(admissionPendingTTL),
		}
		s.pendingAdmissions[pending.ID] = pending
	}
	pending.Completed = true
	pending.Approved = ctrl.JoinAllowed
	pending.ResultError = ctrl.Error
	pending.ExpiresAt = time.Now().Add(admissionCompletedTTL)
}

func generateAdmissionChallenge() ([]byte, error) {
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	return challenge, nil
}

func (s *TssServer) verifyEnrollmentCertificate(certPEM []byte) (*x509.Certificate, error) {
	s.mu.RLock()
	rootPool := s.smartcardRootPool
	s.mu.RUnlock()
	if rootPool == nil {
		return nil, fmt.Errorf("smartcard root CA is not loaded")
	}

	certs, err := parsePEMCertificateChain(certPEM)
	if err != nil {
		return nil, err
	}
	leaf := certs[0]

	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}

	verifyOptions := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if _, err := leaf.Verify(verifyOptions); err != nil {
		return nil, fmt.Errorf("enrollment certificate verification failed: %w", err)
	}

	return leaf, nil
}

func verifyAdmissionChallengeSignature(cert *x509.Certificate, challenge []byte, signature []byte) error {
	if cert == nil {
		return fmt.Errorf("enrollment certificate is required")
	}
	if len(challenge) == 0 {
		return fmt.Errorf("challenge is empty")
	}
	if len(signature) == 0 {
		return fmt.Errorf("challenge signature is empty")
	}

	switch pub := cert.PublicKey.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, challenge, signature) {
			return fmt.Errorf("ed25519 challenge signature invalid")
		}
		return nil
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(challenge)
		if !ecdsa.VerifyASN1(pub, sum[:], signature) {
			return fmt.Errorf("ecdsa challenge signature invalid")
		}
		return nil
	case *rsa.PublicKey:
		sum := sha256.Sum256(challenge)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], signature); err != nil {
			return fmt.Errorf("rsa challenge signature invalid: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported enrollment public key type %T", cert.PublicKey)
	}
}

func (s *TssServer) validateAdmissionProof(certPEM []byte, challenge []byte, signature []byte) (*x509.Certificate, error) {
	cert, err := s.verifyEnrollmentCertificate(certPEM)
	if err != nil {
		return nil, err
	}
	if err := verifyAdmissionChallengeSignature(cert, challenge, signature); err != nil {
		return nil, err
	}
	return cert, nil
}

func hashTBSCertificate(tbsBytes []byte) []byte {
	sum := sha256.Sum256(tbsBytes)
	return sum[:]
}

func (s *TssServer) StartAdmissionReview(applicantNode string, certPEM []byte, challenge []byte, signature []byte, identity string, tokenID string) (string, error) {
	if !s.admissionRequired() {
		return "", fmt.Errorf("admission review is only required after lock")
	}
	if applicantNode == "" {
		return "", fmt.Errorf("applicant node is required")
	}
	if len(challenge) == 0 {
		return "", fmt.Errorf("challenge is required")
	}

	admissionID := fmt.Sprintf("admission-%s-%d", applicantNode, time.Now().UnixNano())
	pending := &pendingAdmission{
		ID:                admissionID,
		ApplicantNode:     applicantNode,
		Initiator:         s.nodeName,
		EnrollmentCertPEM: append([]byte(nil), certPEM...),
		Challenge:         append([]byte(nil), challenge...),
		ChallengeSig:      append([]byte(nil), signature...),
		Identity:          identity,
		TokenID:           tokenID,
		Votes:             map[string]bool{},
		Reasons:           map[string]string{},
		ExpiresAt:         time.Now().Add(admissionPendingTTL),
	}

	s.admissionMu.Lock()
	s.pendingAdmissions[admissionID] = pending
	s.admissionMu.Unlock()

	return admissionID, s.startAdmissionReviewFor(admissionID)
}

func (s *TssServer) handleAdmissionOpen(ctrl controlMessage) {
	if !s.admissionRequired() {
		log.Printf("[%s] Ignoring admission open while cluster is not locked", s.nodeName)
		return
	}
	if len(ctrl.EnrollmentCertPEM) == 0 {
		log.Printf("[%s] Admission open rejected: enrollment certificate missing", s.nodeName)
		return
	}

	cert, err := s.verifyEnrollmentCertificate(ctrl.EnrollmentCertPEM)
	if err != nil {
		log.Printf("[%s] Admission open rejected: %v", s.nodeName, err)
		return
	}
	if ctrl.Identity == "" {
		ctrl.Identity = cert.Subject.CommonName
	}
	if ctrl.NodeName == "" {
		ctrl.NodeName = ctrl.Identity
	}
	if !s.isAdmissionTokenAvailable(ctrl.TokenID) {
		log.Printf("[%s] Admission open rejected for %s: token_id %s is already consumed or pending", s.nodeName, ctrl.NodeName, ctrl.TokenID)
		return
	}

	challenge, err := generateAdmissionChallenge()
	if err != nil {
		log.Printf("[%s] Admission open failed while generating challenge: %v", s.nodeName, err)
		return
	}

	admissionID := ctrl.AdmissionID
	if admissionID == "" {
		admissionID = fmt.Sprintf("admission-%s-%d", ctrl.NodeName, time.Now().UnixNano())
	}
	pending := &pendingAdmission{
		ID:                admissionID,
		ApplicantNode:     ctrl.NodeName,
		Initiator:         s.nodeName,
		EnrollmentCertPEM: append([]byte(nil), ctrl.EnrollmentCertPEM...),
		Challenge:         append([]byte(nil), challenge...),
		Identity:          ctrl.Identity,
		TokenID:           ctrl.TokenID,
		Votes:             map[string]bool{},
		Reasons:           map[string]string{},
		ExpiresAt:         time.Now().Add(admissionPendingTTL),
	}

	s.admissionMu.Lock()
	s.pendingAdmissions[admissionID] = pending
	s.admissionMu.Unlock()

	challengeCtrl := controlMessage{
		AdmissionID: admissionID,
		Challenge:   challenge,
	}
	if err := s.sendControl(ctrl.NodeName, controlSessionAdmissionChallenge, challengeCtrl); err != nil {
		log.Printf("[%s] Failed sending admission challenge %s to %s: %v", s.nodeName, admissionID, ctrl.NodeName, err)
		return
	}

	s.logInfo("admission", "opened",
		F("admission_id", admissionID),
		F("candidate", ctrl.NodeName),
		F("identity", ctrl.Identity),
		F("token_id", ctrl.TokenID),
	)
}

func (s *TssServer) handleAdmissionChallenge(ctrl controlMessage) {
	if ctrl.AdmissionID == "" || len(ctrl.Challenge) == 0 {
		return
	}
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[ctrl.AdmissionID]
	if pending == nil {
		pending = &pendingAdmission{
			ID:        ctrl.AdmissionID,
			Votes:     map[string]bool{},
			Reasons:   map[string]string{},
			Challenge: append([]byte(nil), ctrl.Challenge...),
			ExpiresAt: time.Now().Add(admissionPendingTTL),
		}
		s.pendingAdmissions[ctrl.AdmissionID] = pending
	} else {
		pending.Challenge = append([]byte(nil), ctrl.Challenge...)
		pending.ExpiresAt = time.Now().Add(admissionPendingTTL)
	}
	s.admissionMu.Unlock()
}

func (s *TssServer) handleAdmissionComplete(ctrl controlMessage) {
	if ctrl.AdmissionID == "" {
		log.Printf("[%s] Admission completion rejected: admission_id is required", s.nodeName)
		return
	}
	if len(ctrl.ChallengeSignature) == 0 {
		log.Printf("[%s] Admission completion rejected for %s: challenge signature is required", s.nodeName, ctrl.AdmissionID)
		return
	}

	if _, err := s.completeAdmissionProof(ctrl.AdmissionID, ctrl.ChallengeSignature); err != nil {
		s.logWarn("admission", "proof_rejected",
			F("admission_id", ctrl.AdmissionID),
			F("certificate_valid", false),
			F("reason", err.Error()),
		)
		s.sendAdmissionResult(ctrl.AdmissionID, false, err.Error(), nil, nil)
		return
	}

	s.logInfo("admission", "proof_verified",
		F("admission_id", ctrl.AdmissionID),
		F("certificate_valid", true),
	)

	if err := s.prepareAdmissionSigningMaterial(ctrl.AdmissionID); err != nil {
		log.Printf("[%s] Admission TBS preparation failed for %s: %v", s.nodeName, ctrl.AdmissionID, err)
		s.sendAdmissionResult(ctrl.AdmissionID, false, err.Error(), nil, nil)
		return
	}

	if err := s.startAdmissionReviewFor(ctrl.AdmissionID); err != nil {
		log.Printf("[%s] Authorized LDevID pre-issuance review failed for %s: %v", s.nodeName, ctrl.AdmissionID, err)
		s.sendAdmissionResult(ctrl.AdmissionID, false, err.Error(), nil, nil)
		return
	}

	approved, reason := s.waitForAdmissionDecision(ctrl.AdmissionID, 10*time.Second)
	if !approved {
		s.sendAdmissionResult(ctrl.AdmissionID, false, reason, nil, nil)
		return
	}

	finalCertDER, rootCertDER, err := s.issueAdmissionLDevID(ctrl.AdmissionID)
	if err != nil {
		log.Printf("[%s] Post-lock LDevID issuance failed for %s: %v", s.nodeName, ctrl.AdmissionID, err)
		s.sendAdmissionResult(ctrl.AdmissionID, false, err.Error(), nil, nil)
		return
	}
	s.sendAdmissionResult(ctrl.AdmissionID, true, "", finalCertDER, rootCertDER)
}

func (s *TssServer) startAdmissionReviewFor(admissionID string) error {
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[admissionID]
	s.admissionMu.Unlock()
	if pending == nil {
		return fmt.Errorf("unknown admission_id %s", admissionID)
	}

	ctrl := controlMessage{
		AdmissionID:        pending.ID,
		Initiator:          s.nodeName,
		NodeName:           pending.ApplicantNode,
		EnrollmentCertPEM:  append([]byte(nil), pending.EnrollmentCertPEM...),
		Challenge:          append([]byte(nil), pending.Challenge...),
		ChallengeSignature: append([]byte(nil), pending.ChallengeSig...),
		Identity:           pending.Identity,
		TokenID:            pending.TokenID,
		LeafPublicKeyDER:   append([]byte(nil), pending.LeafPublicKeyDER...),
		LeafSubject:        pending.LeafSubject,
		TBSCertificate:     append([]byte(nil), pending.TBSCertificate...),
		TBSHash:            append([]byte(nil), pending.TBSHash...),
	}

	approved, reason := s.evaluateAdmissionReview(ctrl)
	s.logDebug("admission", "certificate_evaluated",
		F("admission_id", admissionID),
		F("candidate", pending.ApplicantNode),
		F("reviewer", s.nodeName),
		F("certificate_valid", approved),
		F("reason", reason),
	)
	if !approved {
		return fmt.Errorf("local admission review failed: %s", reason)
	}

	s.authorizeAdmissionSignature(admissionID, pending.ApplicantNode, pending.TBSCertificate, admissionPendingTTL)
	s.recordAdmissionVote(admissionID, s.nodeName, approved, reason)
	s.broadcastAdmissionReview(ctrl)
	return nil
}

func (s *TssServer) evaluateAdmissionReview(ctrl controlMessage) (bool, string) {
	cert, err := s.validateAdmissionProof(ctrl.EnrollmentCertPEM, ctrl.Challenge, ctrl.ChallengeSignature)
	if err != nil {
		return false, err.Error()
	}
	if ctrl.Identity != "" && cert.Subject.CommonName != "" && ctrl.Identity != cert.Subject.CommonName {
		return false, fmt.Sprintf("identity mismatch: expected %s, certificate CN is %s", ctrl.Identity, cert.Subject.CommonName)
	}
	if !s.isAdmissionTokenAvailableFor(ctrl.AdmissionID, ctrl.TokenID) {
		return false, fmt.Sprintf("token_id %s is already consumed or not allowed", ctrl.TokenID)
	}
	if len(ctrl.LeafPublicKeyDER) == 0 {
		return false, "leaf public key is missing"
	}
	expectedPubKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return false, fmt.Sprintf("failed to marshal enrollment public key: %v", err)
	}
	if !bytes.Equal(expectedPubKeyDER, ctrl.LeafPublicKeyDER) {
		return false, "leaf public key does not match enrollment certificate public key"
	}
	if ctrl.LeafSubject == "" {
		return false, "leaf subject is missing"
	}
	if cert.Subject.CommonName != "" && ctrl.LeafSubject != cert.Subject.CommonName {
		return false, fmt.Sprintf("leaf subject mismatch: expected %s, certificate CN is %s", ctrl.LeafSubject, cert.Subject.CommonName)
	}
	if approved, reason := s.evaluateAdmissionTBS(ctrl, cert); !approved {
		return false, reason
	}
	return true, ""
}

func (s *TssServer) evaluateAdmissionTBS(ctrl controlMessage, cert *x509.Certificate) (bool, string) {
	if len(ctrl.TBSCertificate) == 0 {
		return false, "TBS certificate is missing"
	}

	actualHash := hashTBSCertificate(ctrl.TBSCertificate)
	if len(ctrl.TBSHash) > 0 && !bytes.Equal(actualHash, ctrl.TBSHash) {
		return false, "TBS hash does not match TBS certificate"
	}

	tbsCert, err := parseTBSCertificate(ctrl.TBSCertificate)
	if err != nil {
		return false, fmt.Sprintf("TBS certificate parsing failed: %v", err)
	}

	s.mu.RLock()
	rootCert := s.rootCert
	s.mu.RUnlock()
	if rootCert == nil {
		return false, "root certificate is not available"
	}
	if !pkixNameEqual(tbsCert.Issuer, rootCert.Subject) {
		return false, "TBS issuer does not match current root certificate"
	}
	if tbsCert.IsCA {
		return false, "TBS certificate must not be a CA certificate"
	}
	if tbsCert.SignatureAlgorithm != x509.PureEd25519 {
		return false, "TBS certificate signature algorithm is not PureEd25519"
	}

	tbsPubKeyDER, err := x509.MarshalPKIXPublicKey(tbsCert.PublicKey)
	if err != nil {
		return false, fmt.Sprintf("failed to marshal TBS public key: %v", err)
	}
	expectedPubKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return false, fmt.Sprintf("failed to marshal enrollment public key: %v", err)
	}
	if !bytes.Equal(tbsPubKeyDER, expectedPubKeyDER) {
		return false, "TBS public key does not match enrollment certificate public key"
	}
	if !pkixNameEqual(tbsCert.Subject, cert.Subject) {
		return false, "TBS subject does not match enrollment certificate subject"
	}
	if now := time.Now(); now.Before(tbsCert.NotBefore.Add(-1*time.Minute)) || now.After(tbsCert.NotAfter) {
		return false, "TBS certificate is outside its validity window"
	}

	return true, ""
}

func pkixNameEqual(a pkix.Name, b pkix.Name) bool {
	return reflect.DeepEqual(a.ToRDNSequence(), b.ToRDNSequence())
}

func (s *TssServer) handleAdmissionReview(ctrl controlMessage) {
	approved, reason := s.evaluateAdmissionReview(ctrl)
	s.logDebug("admission", "certificate_evaluated",
		F("admission_id", ctrl.AdmissionID),
		F("candidate", ctrl.NodeName),
		F("reviewer", s.nodeName),
		F("certificate_valid", approved),
		F("reason", reason),
	)
	if approved {
		s.authorizeAdmissionSignature(ctrl.AdmissionID, ctrl.NodeName, ctrl.TBSCertificate, admissionPendingTTL)
	}
	vote := controlMessage{
		AdmissionID: ctrl.AdmissionID,
		NodeName:    s.nodeName,
		Approved:    approved,
		Error:       reason,
	}
	if ctrl.Initiator == "" {
		log.Printf("[%s] Ignoring admission review %s without initiator", s.nodeName, ctrl.AdmissionID)
		return
	}
	if err := s.sendControl(ctrl.Initiator, controlSessionAdmissionVote, vote); err != nil {
		log.Printf("[%s] Failed sending admission vote %s to %s: %v", s.nodeName, ctrl.AdmissionID, ctrl.Initiator, err)
	}
}

func (s *TssServer) handleAdmissionVote(ctrl controlMessage) {
	if ctrl.AdmissionID == "" || ctrl.NodeName == "" {
		return
	}
	s.recordAdmissionVote(ctrl.AdmissionID, ctrl.NodeName, ctrl.Approved, ctrl.Error)
}

func (s *TssServer) handleAdmissionResult(ctrl controlMessage) {
	if ctrl.AdmissionID == "" {
		return
	}
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[ctrl.AdmissionID]
	if pending == nil {
		pending = &pendingAdmission{
			ID:        ctrl.AdmissionID,
			Votes:     map[string]bool{},
			Reasons:   map[string]string{},
			ExpiresAt: time.Now().Add(admissionCompletedTTL),
		}
		s.pendingAdmissions[ctrl.AdmissionID] = pending
	}
	pending.Completed = true
	pending.Approved = ctrl.Approved
	pending.ResultError = ctrl.Error
	pending.FinalCertDER = append([]byte(nil), ctrl.FinalCertDER...)
	pending.RootCertDER = append([]byte(nil), ctrl.RootCertDER...)
	pending.ExpiresAt = time.Now().Add(admissionCompletedTTL)
	s.admissionMu.Unlock()
}

func (s *TssServer) completeAdmissionProof(admissionID string, signature []byte) (*pendingAdmission, error) {
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[admissionID]
	if pending == nil {
		s.admissionMu.Unlock()
		return nil, fmt.Errorf("unknown admission_id %s", admissionID)
	}
	pending.ChallengeSig = append([]byte(nil), signature...)
	pending.Completed = true
	pending.ExpiresAt = time.Now().Add(admissionPendingTTL)
	certPEM := append([]byte(nil), pending.EnrollmentCertPEM...)
	challenge := append([]byte(nil), pending.Challenge...)
	s.admissionMu.Unlock()

	cert, err := s.validateAdmissionProof(certPEM, challenge, signature)
	if err != nil {
		return nil, err
	}

	pubKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal enrollment public key: %w", err)
	}

	s.admissionMu.Lock()
	pending = s.pendingAdmissions[admissionID]
	if pending != nil {
		pending.LeafPublicKeyDER = append([]byte(nil), pubKeyDER...)
		pending.LeafSubject = cert.Subject.CommonName
		pending.ExpiresAt = time.Now().Add(admissionPendingTTL)
	}
	s.admissionMu.Unlock()
	return pending, nil
}

func (s *TssServer) prepareAdmissionSigningMaterial(admissionID string) error {
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[admissionID]
	if pending == nil {
		s.admissionMu.Unlock()
		return fmt.Errorf("admission %s not found", admissionID)
	}
	certPEM := append([]byte(nil), pending.EnrollmentCertPEM...)
	s.admissionMu.Unlock()

	cert, err := s.verifyEnrollmentCertificate(certPEM)
	if err != nil {
		return err
	}

	template := buildLeafCertificateTemplate(cert.Subject, cert.PublicKey)

	s.mu.RLock()
	rootCert := s.rootCert
	s.mu.RUnlock()
	if rootCert == nil {
		return fmt.Errorf("root certificate is not available")
	}
	template.Issuer = rootCert.Subject
	template.SignatureAlgorithm = x509.PureEd25519

	tbsBytes, err := s.createTBSBytes(template)
	if err != nil {
		return err
	}
	tbsHash := hashTBSCertificate(tbsBytes)

	s.admissionMu.Lock()
	pending = s.pendingAdmissions[admissionID]
	if pending != nil {
		pending.TBSCertificate = append([]byte(nil), tbsBytes...)
		pending.TBSHash = append([]byte(nil), tbsHash...)
		pending.ExpiresAt = time.Now().Add(admissionPendingTTL)
	}
	s.admissionMu.Unlock()
	return nil
}

func (s *TssServer) recordAdmissionVote(admissionID string, reviewer string, approved bool, reason string) {
	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()

	pending := s.pendingAdmissions[admissionID]
	if pending == nil {
		return
	}
	pending.Votes[reviewer] = approved
	pending.Reasons[reviewer] = reason

	approvedCount, rejectedCount := countAdmissionVotes(pending.Votes)
	required := requiredSigners(len(s.getParticipants()))
	if approvedCount >= required {
		s.admissionTokens[pending.TokenID] = true
	}
	s.logDebug("admission", "review_recorded",
		F("admission_id", admissionID),
		F("candidate", pending.ApplicantNode),
		F("reviewer", reviewer),
		F("approved", approved),
		F("certificate_valid", approved),
		F("approvals", approvedCount),
		F("rejections", rejectedCount),
		F("required", required),
		F("reason", reason),
	)
	if approvedCount == required {
		s.logInfo("admission", "threshold_reached",
			F("admission_id", admissionID),
			F("candidate", pending.ApplicantNode),
			F("approvals", approvedCount),
			F("required", required),
		)
	}
	if rejectedCount == len(s.getParticipants())-required+1 {
		s.logInfo("admission", "quorum_rejected",
			F("admission_id", admissionID),
			F("candidate", pending.ApplicantNode),
			F("rejections", rejectedCount),
			F("required", required),
			F("reason", reason),
		)
	}
}

func admissionAuthorizationKey(admissionID string, tbsHash []byte) string {
	return admissionID + ":" + hex.EncodeToString(tbsHash)
}

func (s *TssServer) authorizeAdmissionSignature(admissionID string, applicant string, tbsBytes []byte, ttl time.Duration) {
	if admissionID == "" || len(tbsBytes) == 0 {
		return
	}
	tbsHash := hashTBSCertificate(tbsBytes)
	auth := signingAuthorization{
		AdmissionID: admissionID,
		Applicant:   applicant,
		TBSHash:     append([]byte(nil), tbsHash...),
		ExpiresAt:   time.Now().Add(ttl),
	}

	s.admissionMu.Lock()
	if s.authorizedSignatures == nil {
		s.authorizedSignatures = map[string]signingAuthorization{}
	}
	s.authorizedSignatures[admissionAuthorizationKey(admissionID, tbsHash)] = auth
	s.admissionMu.Unlock()
}

func (s *TssServer) hasAdmissionSigningAuthorization(admissionID string, tbsBytes []byte) bool {
	if admissionID == "" || len(tbsBytes) == 0 {
		return false
	}
	tbsHash := hashTBSCertificate(tbsBytes)

	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()
	auth, ok := s.authorizedSignatures[admissionAuthorizationKey(admissionID, tbsHash)]
	if !ok {
		return false
	}
	if !auth.ExpiresAt.IsZero() && time.Now().After(auth.ExpiresAt) {
		delete(s.authorizedSignatures, admissionAuthorizationKey(admissionID, tbsHash))
		return false
	}
	return true
}

func countAdmissionVotes(votes map[string]bool) (approved int, rejected int) {
	for _, vote := range votes {
		if vote {
			approved++
		} else {
			rejected++
		}
	}
	return approved, rejected
}

func (s *TssServer) isAdmissionApproved(admissionID string) bool {
	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()

	pending := s.pendingAdmissions[admissionID]
	if pending == nil {
		return false
	}

	approved, _ := countAdmissionVotes(pending.Votes)
	return approved >= requiredSigners(len(s.getParticipants()))
}

func (s *TssServer) waitForAdmissionDecision(admissionID string, timeout time.Duration) (bool, string) {
	deadline := time.Now().Add(timeout)
	for {
		s.admissionMu.Lock()
		pending := s.pendingAdmissions[admissionID]
		if pending == nil {
			s.admissionMu.Unlock()
			return false, "admission not found"
		}
		approved, rejected := countAdmissionVotes(pending.Votes)
		required := requiredSigners(len(s.getParticipants()))
		if approved >= required {
			s.admissionMu.Unlock()
			return true, ""
		}
		if rejected > len(s.getParticipants())-required {
			reason := firstAdmissionRejectionReason(pending.Reasons)
			s.admissionMu.Unlock()
			if reason == "" {
				reason = "admission quorum rejected the request"
			}
			return false, reason
		}
		s.admissionMu.Unlock()

		if time.Now().After(deadline) {
			s.setAdmissionExpiry(admissionID, admissionTimeoutCleanupTTL)
			return false, "admission decision timed out"
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *TssServer) waitForAdmissionChallenge(admissionID string, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		s.admissionMu.Lock()
		pending := s.pendingAdmissions[admissionID]
		if pending != nil && len(pending.Challenge) > 0 {
			challenge := append([]byte(nil), pending.Challenge...)
			s.admissionMu.Unlock()
			return challenge, nil
		}
		s.admissionMu.Unlock()

		if time.Now().After(deadline) {
			s.setAdmissionExpiry(admissionID, admissionTimeoutCleanupTTL)
			return nil, fmt.Errorf("timed out waiting for admission challenge")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *TssServer) waitForAdmissionResult(admissionID string, timeout time.Duration) (bool, string, []byte, []byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		s.admissionMu.Lock()
		pending := s.pendingAdmissions[admissionID]
		if pending != nil && pending.Completed {
			approved := pending.Approved
			resultErr := pending.ResultError
			finalCertDER := append([]byte(nil), pending.FinalCertDER...)
			rootCertDER := append([]byte(nil), pending.RootCertDER...)
			s.admissionMu.Unlock()
			return approved, resultErr, finalCertDER, rootCertDER, nil
		}
		s.admissionMu.Unlock()

		if time.Now().After(deadline) {
			s.setAdmissionExpiry(admissionID, admissionTimeoutCleanupTTL)
			return false, "", nil, nil, fmt.Errorf("timed out waiting for admission result")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *TssServer) broadcastAdmissionReview(ctrl controlMessage) {
	participants := s.getParticipants()
	for _, participant := range participants {
		if participant == "" || participant == s.nodeName {
			continue
		}
		if err := s.sendControl(participant, controlSessionAdmissionReview, ctrl); err != nil {
			log.Printf("[%s] Failed sending admission review %s to %s: %v", s.nodeName, ctrl.AdmissionID, participant, err)
		}
	}
}

func (s *TssServer) isAdmissionTokenAvailable(tokenID string) bool {
	return s.isAdmissionTokenAvailableFor("", tokenID)
}

func (s *TssServer) isAdmissionTokenAvailableFor(admissionID string, tokenID string) bool {
	if tokenID == "" {
		return true
	}

	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()
	if s.admissionTokens[tokenID] {
		return false
	}
	for _, pending := range s.pendingAdmissions {
		if pending.ID == admissionID {
			continue
		}
		if pending.TokenID == tokenID {
			return false
		}
	}
	return true
}

func (s *TssServer) markAdmissionTokenConsumed(tokenID string) {
	if tokenID == "" {
		return
	}
	s.admissionMu.Lock()
	s.admissionTokens[tokenID] = true
	s.admissionMu.Unlock()
}

func (s *TssServer) sendAdmissionResult(admissionID string, approved bool, reason string, finalCertDER []byte, rootCertDER []byte) {
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[admissionID]
	s.admissionMu.Unlock()
	if pending == nil {
		return
	}
	s.setAdmissionExpiry(admissionID, admissionCompletedTTL)

	resultCtrl := controlMessage{
		AdmissionID:  admissionID,
		Approved:     approved,
		Error:        reason,
		FinalCertDER: append([]byte(nil), finalCertDER...),
		RootCertDER:  append([]byte(nil), rootCertDER...),
	}
	if err := s.sendControl(pending.ApplicantNode, controlSessionAdmissionResult, resultCtrl); err != nil {
		log.Printf("[%s] Failed sending admission result %s to %s: %v", s.nodeName, admissionID, pending.ApplicantNode, err)
	}
}

func (s *TssServer) issueAdmissionLDevID(admissionID string) ([]byte, []byte, error) {
	s.admissionMu.Lock()
	pending := s.pendingAdmissions[admissionID]
	var applicant string
	var tbsBytes []byte
	if pending != nil {
		applicant = pending.ApplicantNode
		tbsBytes = append([]byte(nil), pending.TBSCertificate...)
	}
	s.admissionMu.Unlock()
	if pending == nil {
		return nil, nil, fmt.Errorf("admission %s not found", admissionID)
	}

	s.mu.RLock()
	rootDER := append([]byte(nil), s.rootCertDER...)
	s.mu.RUnlock()

	if len(tbsBytes) == 0 {
		return nil, nil, fmt.Errorf("admission %s has no reviewed TBS certificate", admissionID)
	}

	finalCertDER, err := s.signAdmissionCertificate(admissionID, applicant, tbsBytes)
	if err != nil {
		return nil, nil, err
	}

	return finalCertDER, rootDER, nil
}

func parseTBSCertificate(tbsBytes []byte) (*x509.Certificate, error) {
	type certificate struct {
		Raw                asn1.RawContent
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}

	wrapped := certificate{
		TBSCertificate: asn1.RawValue{FullBytes: tbsBytes},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112},
		},
		SignatureValue: asn1.BitString{Bytes: make([]byte, ed25519.SignatureSize), BitLength: ed25519.SignatureSize * 8},
	}

	derBytes, err := asn1.Marshal(wrapped)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, err
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Cmp(big.NewInt(0)) <= 0 {
		return nil, fmt.Errorf("TBS certificate serial number is invalid")
	}
	return cert, nil
}

func firstAdmissionRejectionReason(reasons map[string]string) string {
	for _, reason := range reasons {
		if reason != "" {
			return reason
		}
	}
	return ""
}

func parsePEMCertificateChain(certPEM []byte) ([]*x509.Certificate, error) {
	rest := certPEM
	var certs []*x509.Certificate
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse enrollment certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("enrollment certificate is not PEM encoded")
	}
	return certs, nil
}
