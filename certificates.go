package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"time"

	pb "chord-pki/mpc"

	"github.com/agl/ed25519/edwards25519"
	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func (s *TssServer) loadSmartcardRootCA(path string) error {
	rootPEM, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s failed: %w", path, err)
	}

	block, _ := pem.Decode(rootPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("%s does not contain a PEM certificate", path)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parsing smartcard root CA failed: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	s.mu.Lock()
	s.smartcardRootCert = cert
	s.smartcardRootPool = pool
	s.mu.Unlock()

	s.logDebug("cert", "smartcard_root_CA_loaded", F("path", path))
	return nil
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
				Organization:       []string{"Chord-PKI"},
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
	s.lastRootInstallAt = time.Now()
	s.mu.Unlock()

	if err := writeCertificatePEM("chord-root-ca.crt", rootDER); err != nil {
		return err
	}

	s.logInfo("cert", "chord_root_CA_installed", F("path", "chord-root-ca.crt"))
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
		s.logDebug("cert", "ldevid_request_waiting", F("delay", delay.String()))
		time.Sleep(delay)

		privKey, csrBytes, err := s.buildLocalCSR()
		if err != nil {
			log.Printf("[%s] Failed to build CSR: %v", s.nodeName, err)
			time.Sleep(2 * time.Second)
			continue
		}

		coordinator := s.currentCoordinatorTarget()
		if coordinator == "" {
			log.Printf("[%s] No epoch coordinator available for LDevID enrollment", s.nodeName)
			time.Sleep(2 * time.Second)
			continue
		}
		s.logInfo("cert", "ldevid_request_started", F("coordinator", coordinator))

		conn, err := grpc.NewClient(coordinator+":8046", grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			log.Printf("[%s] Could not connect to epoch coordinator %s: %v", s.nodeName, coordinator, err)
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

		s.logInfo("cert", "ldevid_enrollment_completed")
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
			Locality:           []string{"Karlsruhe"},
			Organization:       []string{"Chord-PKI"},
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

func (s *TssServer) installLeafCertificate(privKey crypto.PrivateKey, certDER []byte) error {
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
	s.lastLDevIDAt = time.Now()
	s.mu.Unlock()

	s.logInfo("cert", "ldevid_installed",
		F("certificate_path", fmt.Sprintf("LDevID-%s.crt", s.nodeName)),
		F("private_key_path", fmt.Sprintf("LDevID-%s.key", s.nodeName)),
	)
	return nil
}

// markCertificateIssued tracks completed leaf issuance on the epoch coordinator and
// triggers the global locked state once every participant has a certificate installed.
func (s *TssServer) markCertificateIssued(nodeName string) {
	if !s.isEpochCoordinator() {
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

	s.logInfo("cert", "ldevid_issued", F("issued_for", nodeName))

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

func (s *TssServer) handleCSR(csrBytes []byte) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %v", err)
	}

	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature invalid: %v", err)
	}

	return buildLeafCertificateTemplate(csr.Subject, csr.PublicKey), nil
}

func buildLeafCertificateTemplate(subject pkix.Name, publicKey any) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      subject,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
		IsCA:                  false,
		PublicKey:             publicKey,
	}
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
