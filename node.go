package main

import (
	"context"
	"log"
	"time"

	"github.com/ollelogdahl/concord"
)

func main() {
	config := concord.Config{
		Name:     "node2",
		BindAddr: "127.0.0.1:7947",
		AdvAddr:  "127.0.0.1:7947",
	}

	node := concord.New(config)
	if err := node.Start(); err != nil {
		log.Fatal(err)
	}
	defer node.Stop()

	// Join an existing cluster
	ctx := context.Background()
	if err := node.Join(ctx, "127.0.0.1:7946"); err != nil {
		log.Fatal(err)
	}

	log.Printf("Node %s joined cluster", node.Name())

	for {
		time.Sleep(1 * time.Second)
		server, _ := node.Predecessor()
		log.Printf("Current Predecessor: %s", server)
	}
}
