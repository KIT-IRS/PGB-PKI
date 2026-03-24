package main

import (
	"log"
	"math/big"

	eddsakeygen "github.com/bnb-chain/tss-lib/v2/eddsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/tss"
)

// InitializeDKG creates one distributed Ed25519 key-generation party for the local node.
func InitializeDKG(localNodeID string, allNodeIDs []string, threshold int, sendMsg func(dest string, wireBytes []byte, isBroadcast bool), onFinished func(data *eddsakeygen.LocalPartySaveData)) (tss.Party, []*tss.PartyID) {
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

	params := tss.NewParameters(tss.Edwards(), peerCtx, localParty, len(sortedParties), threshold)

	outCh := make(chan tss.Message, len(sortedParties))
	endCh := make(chan *eddsakeygen.LocalPartySaveData, 1)

	party := eddsakeygen.NewLocalParty(params, outCh, endCh)

	go func() {
		if err := party.Start(); err != nil {
			log.Fatalf("Critical error bootstrapping DKG protocol: %v", err)
		}
	}()

	go handleProtocolMessages(localNodeID, outCh, endCh, sendMsg, onFinished)

	return party, sortedParties
}

// handleProtocolMessages forwards outgoing DKG traffic and stores the resulting key share locally.
func handleProtocolMessages(localNodeID string, outCh <-chan tss.Message, endCh <-chan *eddsakeygen.LocalPartySaveData, sendMsg func(dest string, wireBytes []byte, isBroadcast bool), onFinished func(data *eddsakeygen.LocalPartySaveData)) {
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
			log.Printf("[%s] DKG successfully completed!", localNodeID)
			log.Printf("[%s] Public Key (X): %x", localNodeID, saveData.EDDSAPub.X().Bytes())
			log.Printf("[%s] Public Key (Y): %x", localNodeID, saveData.EDDSAPub.Y().Bytes())

			if saveData.Xi != nil {
				log.Printf("[%s] DEBUG: Private share (Xi) exists. Share fingerprint: %x",
					localNodeID, saveData.Xi.Text(16)[:8])
			}

			log.Printf("[%s] DEBUG: Number of peer public shares stored: %d",
				localNodeID, len(saveData.Ks))

			onFinished(saveData)
			return
		}
	}
}
