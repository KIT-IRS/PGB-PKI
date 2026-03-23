package main

import (
	"log"
	"math/big"

	"github.com/bnb-chain/tss-lib/v2/ecdsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/tss"
)

func InitializeDKG(localNodeID string, allNodeIDs []string, threshold int, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) (tss.Party, []*tss.PartyID) {
	var unSortedParties tss.UnSortedPartyIDs
	var localParty *tss.PartyID

	for _, id := range allNodeIDs {
		key := new(big.Int).SetBytes([]byte(id))
		party := tss.NewPartyID(id, id, key)
		unSortedParties = append(unSortedParties, party)

		if id == localNodeID {
			localParty = party
		}
	}

	sortedParties := tss.SortPartyIDs(unSortedParties)
	peerCtx := tss.NewPeerContext(sortedParties)

	params := tss.NewParameters(tss.S256(), peerCtx, localParty, len(sortedParties), threshold)

	outCh := make(chan tss.Message, len(sortedParties))
	endCh := make(chan *keygen.LocalPartySaveData, 1)

	party := keygen.NewLocalParty(params, outCh, endCh)

	go func() {
		if err := party.Start(); err != nil {
			log.Fatalf("Critical error bootstrapping DKG protocol: %v", err)
		}
	}()

	go handleProtocolMessages(outCh, endCh, sendMsg)

	return party, sortedParties
}

func handleProtocolMessages(outCh <-chan tss.Message, endCh <-chan *keygen.LocalPartySaveData, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) {
	for {
		select {
		case msg := <-outCh:
			dest := msg.GetTo()

			wireBytes, routing, err := msg.WireBytes()
			if err != nil {
				log.Printf("Error serializing TSS message: %v", err)
				continue
			}

			if dest == nil {
				log.Printf("Routing: Broadcast generated (Broadcast: %v, %d bytes)", routing.IsBroadcast, len(wireBytes))
				sendMsg("", wireBytes, true)
			} else {
				log.Printf("Routing: Unicast generated to %v", dest[0].Id)
				sendMsg(dest[0].Id, wireBytes, false)
			}

		case saveData := <-endCh:
			log.Printf("DKG successfully completed!")
			log.Printf("Global dCA Public Key (X): %x", saveData.ECDSAPub.X().Bytes())
			return
		}
	}
}
