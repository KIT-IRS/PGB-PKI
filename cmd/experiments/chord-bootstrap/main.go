package main

import (
	"log"
	"time"

	"github.com/ollelogdahl/concord"
)

func main() {
	config := concord.Config{
		Name:     "node1",
		BindAddr: "127.0.0.1:7946",
		AdvAddr:  "127.0.0.1:7946",
		OnRangeChange: func(r concord.Range) {
			log.Printf("Range changed: %d-%d", r.Start, r.End)
		},
	}

	node := concord.New(config)
	if err := node.Start(); err != nil {
		log.Fatal(err)
	}
	defer node.Stop()

	if err := node.Create(); err != nil {
		log.Fatal(err)
	}

	log.Printf("Node %s (ID: %d) created cluster", node.Name(), node.Id())

	for {
		time.Sleep(1 * time.Second)
		log.Printf("Server still running")
	}
}
