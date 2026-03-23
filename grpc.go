package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"log"
	"math/big"
	"net"
	"time"

	pb "chord-pki/mpc"

	"github.com/bnb-chain/tss-lib/v2/ecdsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/tss"
	"github.com/ollelogdahl/concord"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type TssServer struct {
	pb.UnimplementedTssTransportServer
	party         tss.Party
	sortedParties []*tss.PartyID
	saveData      *keygen.LocalPartySaveData
	activeSigning tss.Party // Current signing session
	nodeName      string
	chordNode     *concord.Concord
}

func (s *TssServer) SendTssMessage(ctx context.Context, msg *pb.WireMessage) (*pb.Ack, error) {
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

	var targetParty tss.Party
	if msg.SessionId != "" {
		targetParty = s.activeSigning
	} else {
		targetParty = s.party
	}

	if targetParty == nil {
		return nil, fmt.Errorf("no active party found for session: %s", msg.SessionId)
	}

	go func() {
		_, err := targetParty.Update(parsedMsg)
		if err != nil {
			log.Printf("Error updating party: %v", err)
		}
	}()

	return &pb.Ack{}, nil
}

func StartGrpcServer(port string) (*grpc.Server, *TssServer) {
	lis, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%s", port))
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	s := grpc.NewServer()
	tssServer := &TssServer{}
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
		SendUnicastMessage(node, localNode, payload, true, sessionID)
	}
}

func SendUnicastMessage(targetNode string, localNode string, payload []byte, isBroadcast bool, sessionID string) {
	addr := fmt.Sprintf("%s:8046", targetNode)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Printf("Error connecting to %s: %v", targetNode, err)
		return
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
	}
}

func (s *TssServer) StartSigning(ctx context.Context, req *pb.InternalSignRequest) (*pb.Ack, error) {
	log.Printf("[%s] Internal start signal received for session %s", s.nodeName, req.SessionId)

	dataToSign := new(big.Int).SetBytes(req.DataToSign)

	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if isBroadcast {
			BroadcastMessage(req.Participants, s.nodeName, wireBytes, req.SessionId)
		} else {
			SendUnicastMessage(dest, s.nodeName, wireBytes, false, req.SessionId)
		}
	}

	party, _ := InitializeSigning(s.nodeName, req.Participants, s.sortedParties, s.saveData, dataToSign, sendMsg)
	s.activeSigning = party

	return &pb.Ack{}, nil
}

func (s *TssServer) RequestSignature(ctx context.Context, req *pb.SignRequest) (*pb.SignResponse, error) {
	template, _ := s.handleCSR(req.CsrBytes)
	template.Issuer = pkix.Name{CommonName: "Distributed Chord-PKI Root CA"}
	template.SignatureAlgorithm = x509.ECDSAWithSHA256

	tbsBytes, _ := s.createTBSBytes(template)
	digest := sha256.Sum256(tbsBytes)

	successors := s.chordNode.Successors()
	participants := []string{s.nodeName}
	for _, succ := range successors {
		if len(participants) < 3 {
			participants = append(participants, succ.Name)
		}
	}

	if len(participants) < 3 {
		return nil, fmt.Errorf("not enough nodes in Chord ring to reach threshold (need 3, have %d)", len(participants))
	}

	log.Printf("[%s] Selected dynamic quorum: %v", s.nodeName, participants)
	sessionID := "session-" + req.RequesterId

	for _, p := range participants {
		if p == s.nodeName {
			continue
		}

		go func(target string) {
			conn, _ := grpc.NewClient(target+":8046", grpc.WithTransportCredentials(insecure.NewCredentials()))
			defer conn.Close()
			client := pb.NewTssTransportClient(conn)

			_, err := client.StartSigning(context.Background(), &pb.InternalSignRequest{
				SessionId:    "session-" + req.RequesterId,
				DataToSign:   digest[:],
				Participants: participants,
			})
			if err != nil {
				log.Printf("Failed to trigger node %s: %v", target, err)
			}
		}(p)
	}

	dataToSign := new(big.Int).SetBytes(digest[:])

	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if isBroadcast {
			BroadcastMessage(participants, s.nodeName, wireBytes, sessionID)
		} else {
			SendUnicastMessage(dest, s.nodeName, wireBytes, false, sessionID)
		}
	}

	party, endCh := InitializeSigning(s.nodeName, participants, s.sortedParties, s.saveData, dataToSign, sendMsg)
	s.activeSigning = party

	sigData := <-endCh
	log.Printf("[%s] MPC Signing finished!", s.nodeName)

	r := new(big.Int).SetBytes(sigData.R)
	sVal := new(big.Int).SetBytes(sigData.S)

	finalCertDER, err := s.assembleFinalCertificate(tbsBytes, r, sVal)
	if err != nil {
		return nil, fmt.Errorf("failed to assemble cert: %v", err)
	}

	log.Printf("[%s] X.509 Certificate successfully issued!", s.nodeName)

	return &pb.SignResponse{
		SignatureR:   sigData.R,
		SignatureS:   sigData.S,
		FinalCert:    finalCertDER,
		CaPublicKeyX: s.saveData.ECDSAPub.X().Bytes(),
		CaPublicKeyY: s.saveData.ECDSAPub.Y().Bytes(),
	}, nil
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

		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,

		PublicKey: csr.PublicKey,
	}

	return template, nil
}

func (s *TssServer) createTBSBytes(template *x509.Certificate) ([]byte, error) {
	dummyCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	parent := &x509.Certificate{
		Subject:   template.Issuer,
		PublicKey: dummyCAKey.Public(),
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

func (s *TssServer) assembleFinalCertificate(tbsBytes []byte, r, S *big.Int) ([]byte, error) {
	type ecdsaSignature struct {
		R, S *big.Int
	}
	sigValue, err := asn1.Marshal(ecdsaSignature{R: r, S: S})
	if err != nil {
		return nil, err
	}

	type certificate struct {
		Raw                asn1.RawContent
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}

	algoID := pkix.AlgorithmIdentifier{
		Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2},
	}

	finalCert := certificate{
		TBSCertificate:     asn1.RawValue{FullBytes: tbsBytes},
		SignatureAlgorithm: algoID,
		SignatureValue:     asn1.BitString{Bytes: sigValue, BitLength: len(sigValue) * 8},
	}

	return asn1.Marshal(finalCert)
}
