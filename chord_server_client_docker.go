package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ollelogdahl/concord"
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

	allNodes := []string{"node1", "node2", "node3", "node4"}
	threshold := 2

	grpcServer, tssHandler := StartGrpcServer("8046")
	defer grpcServer.GracefulStop()

	sendMsg := func(dest string, wireBytes []byte, isBroadcast bool) {
		if isBroadcast {
			BroadcastMessage(allNodes, nodeName, wireBytes)
		} else {
			SendUnicastMessage(dest, nodeName, wireBytes, false)
		}
	}

	log.Printf("[%s] Bootstrapping dCA with %d nodes (Threshold: %d)", nodeName, len(allNodes), threshold)
	party, sortedParties := InitializeDKG(nodeName, allNodes, threshold, sendMsg)

	tssHandler.party = party
	tssHandler.sortedParties = sortedParties

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan
	log.Printf("[%s] Killing Node...", nodeName)
}
