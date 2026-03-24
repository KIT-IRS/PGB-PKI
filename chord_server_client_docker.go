package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bnb-chain/tss-lib/v2/tss"
	"github.com/ollelogdahl/concord"
)

func main() {
	tss.SetCurve(tss.Edwards())

	nodeName := os.Getenv("NODE_NAME")
	bindAddr := os.Getenv("BIND_ADDR")
	advAddr := os.Getenv("ADV_ADDR")
	joinAddr := os.Getenv("JOIN_ADDR")
	bootstrapNode := os.Getenv("BOOTSTRAP_NODE")

	if nodeName == "" || bindAddr == "" || advAddr == "" {
		log.Fatal("NODE_NAME, BIND_ADDR and ADV_ADDR have to be set")
	}

	if bootstrapNode == "" {
		if joinAddr == "" {
			bootstrapNode = nodeName
		} else {
			bootstrapNode = hostFromAddr(joinAddr)
		}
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

	grpcServer, tssHandler := StartGrpcServer("8046", nodeName, bootstrapNode, node)
	defer grpcServer.GracefulStop()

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

	time.Sleep(2 * time.Second)
	tssHandler.RegisterLocalNode()

	autoStart := strings.EqualFold(os.Getenv("AUTO_START_KEYGEN"), "true")
	if autoStart && tssHandler.isBootstrap {
		go func() {
			time.Sleep(8 * time.Second)
			tssHandler.TriggerKeygenBroadcast("auto-start")
		}()
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2)

	for sig := range sigChan {
		switch sig {
		case syscall.SIGUSR1:
			log.Printf("[%s] Received SIGUSR1, triggering start keygen", nodeName)
			tssHandler.TriggerKeygenBroadcast("signal")
		case syscall.SIGUSR2:
			log.Printf("[%s] Received SIGUSR2, triggering lock bootstrap", nodeName)
			tssHandler.TriggerLockBroadcast("signal")
		default:
			log.Printf("[%s] Killing Node...", nodeName)
			return
		}
	}
}
