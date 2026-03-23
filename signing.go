package main

import (
	"log"
	"math/big"

	"github.com/bnb-chain/tss-lib/v2/common"
	"github.com/bnb-chain/tss-lib/v2/ecdsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/ecdsa/signing"
	"github.com/bnb-chain/tss-lib/v2/tss"
)

func InitializeSigning(localNodeID string, subsetNodeIDs []string, allParties []*tss.PartyID, keyDerivation *keygen.LocalPartySaveData, dataToSign *big.Int, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) (tss.Party, chan *common.SignatureData) {
	// 1. Suche die ORIGINAL PartyIDs aus der DKG-Phase heraus
	var signingParties []*tss.PartyID
	var localParty *tss.PartyID

	for _, id := range subsetNodeIDs {
		for _, originalParty := range allParties {
			if originalParty.Id == id {
				signingParties = append(signingParties, originalParty)
				if id == localNodeID {
					localParty = originalParty
				}
				break
			}
		}
	}

	// WICHTIG: Die tss-lib braucht hier die SORTIERTEN IDs der Teilnehmer
	sortedSigningParties := tss.SortPartyIDs(signingParties)
	peerCtx := tss.NewPeerContext(sortedSigningParties)

	// Threshold ist immer n-1 Teilnehmer der aktuellen Runde (bei uns 2)
	params := tss.NewParameters(tss.S256(), peerCtx, localParty, len(sortedSigningParties), len(sortedSigningParties)-1)

	outCh := make(chan tss.Message, len(sortedSigningParties))
	endCh := make(chan *common.SignatureData, 1)

	party := signing.NewLocalParty(dataToSign, params, *keyDerivation, outCh, endCh)

	go func() {
		if err := party.Start(); err != nil {
			log.Fatalf("[%s] Error starting signing: %v", localNodeID, err)
		}
	}()

	go handleSigningMessages(localNodeID, outCh, sendMsg)

	return party, endCh
}

func handleSigningMessages(localNodeID string, outCh <-chan tss.Message, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) {
	for msg := range outCh {
		dest := msg.GetTo()
		wireBytes, _, err := msg.WireBytes()
		if err != nil {
			log.Printf("[%s] Error serializing signing message: %v", localNodeID, err)
			continue
		}

		if dest == nil {
			sendMsg("", wireBytes, true)
		} else {
			sendMsg(dest[0].Id, wireBytes, false)
		}
	}
}
