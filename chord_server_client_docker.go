package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	pb "chord-pki/mpc"

	"github.com/bnb-chain/tss-lib/v2/tss"
	"github.com/ollelogdahl/concord"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const smartcardRootCAPath = "/etc/chord-pki/smartcard-root-ca/smartcard-root-ca.crt"

func main() {
	tss.SetCurve(tss.Edwards())

	nodeName := os.Getenv("NODE_NAME")
	bindAddr := os.Getenv("BIND_ADDR")
	advAddr := os.Getenv("ADV_ADDR")
	joinAddr := os.Getenv("JOIN_ADDR")
	useJoinCert := strings.EqualFold(os.Getenv("USE_JOIN_CERT"), "true")
	joinCertPath := os.Getenv("JOIN_CERT_PATH")
	joinKeyPath := os.Getenv("JOIN_KEY_PATH")
	joinEntryAddr := os.Getenv("JOIN_ENTRY_ADDR")
	joinIdentity := os.Getenv("JOIN_IDENTITY")
	joinTokenID := os.Getenv("JOIN_TOKEN_ID")
	metricsAddr := os.Getenv("METRICS_ADDR")

	if nodeName == "" || bindAddr == "" || advAddr == "" {
		log.Fatal("NODE_NAME, BIND_ADDR and ADV_ADDR have to be set")
	}
	if metricsAddr == "" {
		metricsAddr = "0.0.0.0:9090"
	}

	config := concord.Config{
		Name:     nodeName,
		BindAddr: bindAddr,
		AdvAddr:  advAddr,
		OnRangeChange: func(r concord.Range) {
			LogDebug(nodeName, "cluster", "range_changed",
				F("range_start", r.Start),
				F("range_end", r.End),
			)
		},
	}

	node := concord.New(config)
	if err := node.Start(); err != nil {
		log.Fatalf("Error starting node: %v", err)
	}
	defer node.Stop()

	grpcServer, tssHandler := StartGrpcServer("8046", nodeName, node)
	defer grpcServer.GracefulStop()
	tssHandler.setMetricsAddress(metricsAddr)

	monitoringServer, err := StartMonitoringServer(metricsAddr, tssHandler)
	if err != nil {
		log.Fatalf("Error starting monitoring server: %v", err)
	}
	defer monitoringServer.Shutdown(context.Background())

	if err := tssHandler.loadSmartcardRootCA(smartcardRootCAPath); err != nil {
		log.Printf("[%s] Smartcard root CA not loaded: %v", nodeName, err)
	}

	if joinAddr == "" {
		if err := node.Create(); err != nil {
			log.Fatalf("Error creating the cluster: %v", err)
		}
		tssHandler.noteRingCreated()
		LogInfo(nodeName, "cluster", "ring_created", F("bind_addr", bindAddr))
	} else {
		joinAllowed, err := queryJoinPolicy(tssHandler, nodeName, joinAddr)
		if err != nil {
			log.Fatalf("[%s] Join rejected by cluster policy: %v", nodeName, err)
		}

		if !joinAllowed {
			if !useJoinCert {
				log.Fatalf("[%s] Join rejected by cluster policy: cluster is locked; start the node with USE_JOIN_CERT=true and enrollment materials", nodeName)
			}
			if joinEntryAddr == "" {
				joinEntryAddr = strings.Split(joinAddr, ":")[0] + ":8046"
			}
			if err := attemptAdmissionJoin(tssHandler, nodeName, joinEntryAddr, joinCertPath, joinKeyPath, joinIdentity, joinTokenID); err != nil {
				log.Fatalf("[%s] Admission join failed: %v", nodeName, err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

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
		tssHandler.noteJoinSucceeded(joinAddr)
		LogInfo(nodeName, "cluster", "join_succeeded", F("join_addr", joinAddr))
	}

	time.Sleep(2 * time.Second)

	autoStart := strings.EqualFold(os.Getenv("AUTO_START_KEYGEN"), "true")
	if autoStart && joinAddr == "" {
		go func() {
			time.Sleep(8 * time.Second)
			tssHandler.TriggerKeygenBroadcast("auto-start")
		}()
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)

	for sig := range sigChan {
		switch sig {
		case syscall.SIGUSR1:
			LogDebug(nodeName, "cluster", "signal_received", F("signal", "SIGUSR1"))
			tssHandler.TriggerKeygenBroadcast("signal")
		case syscall.SIGUSR2:
			LogDebug(nodeName, "cluster", "signal_received", F("signal", "SIGUSR2"))
			tssHandler.TriggerLockBroadcast("signal")
		case syscall.SIGHUP:
			LogDebug(nodeName, "cluster", "signal_received", F("signal", "SIGHUP"))
			tssHandler.TriggerReshareBroadcast("signal")
		case syscall.SIGQUIT:
			LogDebug(nodeName, "cluster", "signal_received", F("signal", "SIGQUIT"))
			tssHandler.TriggerReshareActivation("signal")
		default:
			log.Printf("[%s] Killing Node...", nodeName)
			return
		}
	}
}

func queryJoinPolicy(tssHandler *TssServer, nodeName string, joinAddr string) (bool, error) {
	entryNode := strings.Split(joinAddr, ":")[0]
	entryGrpcAddr := entryNode + ":8046"

	conn, err := grpc.NewClient(entryGrpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return false, fmt.Errorf("connecting to %s failed: %w", entryGrpcAddr, err)
	}
	defer conn.Close()

	client := pb.NewTssTransportClient(conn)
	_, err = client.SendTssMessage(context.Background(), &pb.WireMessage{
		SessionId:   controlSessionJoinPolicyRequest,
		RoutingDest: entryGrpcAddr,
		Payload: mustJSON(controlMessage{
			NodeName: nodeName,
			Address:  nodeName,
		}),
		FromNode: nodeName,
	})
	if err != nil {
		return false, fmt.Errorf("requesting join policy failed: %w", err)
	}

	allowed, _, _, _, err := tssHandler.waitForAdmissionResult("join-policy:"+nodeName, 5*time.Second)
	if err != nil {
		return false, err
	}
	return allowed, nil
}

func attemptAdmissionJoin(tssHandler *TssServer, nodeName string, entryAddr string, certPath string, keyPath string, identity string, tokenID string) error {
	if certPath == "" || keyPath == "" {
		return fmt.Errorf("JOIN_CERT_PATH and JOIN_KEY_PATH are required when USE_JOIN_CERT=true")
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("reading join certificate failed: %w", err)
	}
	privKey, err := loadJoinPrivateKey(keyPath)
	if err != nil {
		return fmt.Errorf("loading join private key failed: %w", err)
	}

	conn, err := grpc.NewClient(entryAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("connecting to admission entry node %s failed: %w", entryAddr, err)
	}
	defer conn.Close()

	client := pb.NewTssTransportClient(conn)
	admissionID := fmt.Sprintf("admission-%s-%d", nodeName, time.Now().UnixNano())
	_, err = client.SendTssMessage(context.Background(), &pb.WireMessage{
		SessionId:   controlSessionAdmissionOpen,
		RoutingDest: entryAddr,
		Payload: mustJSON(controlMessage{
			AdmissionID:       admissionID,
			NodeName:          nodeName,
			EnrollmentCertPEM: certPEM,
			Identity:          identity,
			TokenID:           tokenID,
		}),
		FromNode: nodeName,
	})
	if err != nil {
		return fmt.Errorf("opening admission failed: %w", err)
	}

	challenge, err := tssHandler.waitForAdmissionChallenge(admissionID, 10*time.Second)
	if err != nil {
		return err
	}

	signature, err := signAdmissionChallenge(privKey, challenge)
	if err != nil {
		return fmt.Errorf("signing admission challenge failed: %w", err)
	}

	_, err = client.SendTssMessage(context.Background(), &pb.WireMessage{
		SessionId:   controlSessionAdmissionComplete,
		RoutingDest: entryAddr,
		Payload: mustJSON(controlMessage{
			AdmissionID:        admissionID,
			ChallengeSignature: signature,
		}),
		FromNode: nodeName,
	})
	if err != nil {
		return fmt.Errorf("completing admission failed: %w", err)
	}

	approved, resultErr, finalCertDER, rootCertDER, err := tssHandler.waitForAdmissionResult(admissionID, 15*time.Second)
		if err != nil {
			return err
		}
		if !approved {
			if resultErr != "" {
				return fmt.Errorf("%s", resultErr)
			}
			return fmt.Errorf("admission request was rejected")
		}
	if len(rootCertDER) == 0 || len(finalCertDER) == 0 {
		return fmt.Errorf("admission succeeded but no LDevID material was returned")
	}

	if err := tssHandler.installRootCertificate(rootCertDER); err != nil {
		return fmt.Errorf("installing admission root certificate failed: %w", err)
	}
	if err := tssHandler.installLeafCertificate(privKey, finalCertDER); err != nil {
		return fmt.Errorf("installing admission LDevID failed: %w", err)
	}
	if tssHandler.setLocked() {
		LogInfo(nodeName, "cluster", "locked",
			F("locked", true),
			F("root_installed", true),
			F("ldevid_installed", true),
			F("reason", "post-lock-admission"),
		)
	}

	LogInfo(nodeName, "admission", "approved",
		F("admission_id", admissionID),
		F("entry_addr", entryAddr),
	)
	tssHandler.noteAdmissionApproved()
	return nil
}

func loadJoinPrivateKey(path string) (crypto.PrivateKey, error) {
	keyPEM, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("private key is not PEM encoded")
	}

	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	return nil, fmt.Errorf("unsupported private key format in %s", path)
}

func signAdmissionChallenge(privKey crypto.PrivateKey, challenge []byte) ([]byte, error) {
	switch key := privKey.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(key, challenge), nil
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(challenge)
		return ecdsa.SignASN1(rand.Reader, key, sum[:])
	case *rsa.PrivateKey:
		sum := sha256.Sum256(challenge)
		return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	default:
		return nil, fmt.Errorf("unsupported private key type %T", privKey)
	}
}
