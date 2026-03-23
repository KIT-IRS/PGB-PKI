package main

import (
	pb "chord-pki/mpc"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bnb-chain/tss-lib/v2/ecdsa/keygen"
	"github.com/ollelogdahl/concord"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	nodeName := os.Getenv("NODE_NAME")
	bindAddr := os.Getenv("BIND_ADDR")
	advAddr := os.Getenv("ADV_ADDR")
	joinAddr := os.Getenv("JOIN_ADDR")

	if nodeName == "" || bindAddr == "" || advAddr == "" {
		log.Fatal("NODE_NAME, BIND_ADDR and ADV_ADDR have to be set")
	}

	config := concord.Config{
		Name:     nodeName,
		BindAddr: bindAddr,
		AdvAddr:  advAddr,
		OnRangeChange: func(r concord.Range) {
			log.Printf("[%s] Range changed: %d-%d", nodeName, r.Start, r.End)
		},
	}

	node := concord.New(config)
	if err := node.Start(); err != nil {
		log.Fatalf("Error starting node: %v", err)
	}
	defer node.Stop()

	if joinAddr == "" {
		if err := node.Create(); err != nil {
			log.Fatalf("Error creating the cluster: %v", err)
		}
		log.Printf("[%s] Cluster initialized listening to %s", nodeName, bindAddr)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		var err error
		for i := 0; i < 5; i++ {
			err = node.Join(ctx, joinAddr)
			if err == nil {
				break
			}
			log.Printf("[%s] Join failed, retry in 2s... (%v)", nodeName, err)
			time.Sleep(2 * time.Second)
		}
		if err != nil {
			log.Fatalf("[%s] Could not join cluster: %v", nodeName, err)
		}
		log.Printf("[%s] Successfully joined cluster at %s", nodeName, joinAddr)
	}

	if nodeName == "node5" {
		time.Sleep(40 * time.Second)

		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			log.Fatalf("Failed to generate local key: %v", err)
		}

		subj := pkix.Name{
			CommonName:         "node5.chord-pki.cluster",
			Country:            []string{"DE"},
			Province:           []string{"Baden-Wuerttemberg"},
			Locality:           []string{"University-Town"},
			Organization:       []string{"Chord-PKI Research"},
			OrganizationalUnit: []string{"Node-Identity"},
		}

		template := x509.CertificateRequest{
			Subject:            subj,
			SignatureAlgorithm: x509.ECDSAWithSHA256,
		}

		csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &template, privKey)
		if err != nil {
			log.Fatalf("Failed to create CSR: %v", err)
		}

		log.Printf("[%s] CSR generated and self-signed locally.", nodeName)

		conn, err := grpc.NewClient("node1:8046", grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			log.Fatalf("Could not connect to dCA: %v", err)
		}
		defer conn.Close()

		client := pb.NewTssTransportClient(conn)

		log.Printf("[%s] Sending CSR to dCA for threshold signing...", nodeName)
		resp, err := client.RequestSignature(context.Background(), &pb.SignRequest{
			RequesterId: nodeName,
			CsrBytes:    csrBytes,
		})

		if err != nil {
			log.Printf("Signature request failed: %v", err)
		} else {
			log.Printf("[%s] Received X.509 Certificate from dCA!", nodeName)

			err = os.WriteFile("node5.crt", resp.FinalCert, 0644)
			if err != nil {
				log.Printf("Failed to save certificate: %v", err)
			} else {
				log.Printf("[%s] Certificate saved to node5.crt", nodeName)
			}

			cert, err := x509.ParseCertificate(resp.FinalCert)
			if err != nil {
				log.Fatalf("Failed to parse received certificate: %v", err)
			}

			caPubKey := &ecdsa.PublicKey{
				Curve: elliptic.P256(),
				X:     new(big.Int).SetBytes(resp.CaPublicKeyX),
				Y:     new(big.Int).SetBytes(resp.CaPublicKeyY),
			}

			err = cert.CheckSignatureFrom(&x509.Certificate{
				PublicKey: caPubKey,
			})

			if err != nil {
				log.Printf("[%s] VALIDATION FAILED: Certificate signature is invalid! %v", nodeName, err)
			} else {
				log.Printf("[%s] VALIDATION SUCCESS: Certificate is cryptographically sound.", nodeName)
				log.Printf("[%s] Issuer: %s", nodeName, cert.Issuer.CommonName)
				log.Printf("[%s] Subject: %s", nodeName, cert.Subject.CommonName)
				log.Printf("[%s] Serial: %x", nodeName, cert.SerialNumber)
			}
		}
	} else {
		allNodes := []string{"node1", "node2", "node3", "node4"}
		threshold := 2

		grpcServer, tssHandler := StartGrpcServer("8046")
		tssHandler.chordNode = node
		tssHandler.nodeName = nodeName
		defer grpcServer.GracefulStop()

		sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
			if isBroadcast {
				BroadcastMessage(allNodes, nodeName, wireBytes, "")
			} else {
				SendUnicastMessage(dest, nodeName, wireBytes, false, "")
			}
		}

		onDkgFinished := func(data *keygen.LocalPartySaveData) {
			tssHandler.saveData = data
			log.Printf("[%s] Local keyshare saved to gRPC handler", nodeName)
		}

		log.Printf("[%s] Bootstrapping dCA with %d nodes (Threshold: %d)", nodeName, len(allNodes), threshold)
		party, sortedParties := InitializeDKG(nodeName, allNodes, threshold, sendMsg, onDkgFinished)

		tssHandler.nodeName = nodeName
		tssHandler.party = party
		tssHandler.sortedParties = sortedParties
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan
	log.Printf("[%s] Killing Node...", nodeName)
}
