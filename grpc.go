package main

import (
	"context"
	"fmt"
	"log"
	"net"

	pb "chord-pki/mpc"

	"github.com/bnb-chain/tss-lib/v2/tss"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type TssServer struct {
	pb.UnimplementedTssTransportServer
	party         tss.Party
	sortedParties []*tss.PartyID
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

	go func() {
		_, err := s.party.Update(parsedMsg)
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

func BroadcastMessage(allNodes []string, localNode string, payload []byte) {
	for _, node := range allNodes {
		if node == localNode {
			continue
		}
		SendUnicastMessage(node, localNode, payload, true)
	}
}

func SendUnicastMessage(targetNode string, localNode string, payload []byte, isBroadcast bool) {
	addr := fmt.Sprintf("%s:8046", targetNode)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Printf("Did not connect to %s: %v", targetNode, err)
		return
	}
	defer conn.Close()

	c := pb.NewTssTransportClient(conn)
	_, err = c.SendTssMessage(context.Background(), &pb.WireMessage{
		RoutingDest: targetNode,
		IsBroadcast: isBroadcast,
		Payload:     payload,
		FromNode:    localNode,
	})
	if err != nil {
		log.Printf("Could not send to %s: %v", targetNode, err)
	}
}
