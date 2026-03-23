package main

import (
	"log"
	"math/big"

	"github.com/bnb-chain/tss-lib/v2/common"
	"github.com/bnb-chain/tss-lib/v2/ecdsa/keygen"
	"github.com/bnb-chain/tss-lib/v2/ecdsa/signing"
	"github.com/bnb-chain/tss-lib/v2/tss"
)

func InitializeSigning(localNodeID string, subsetNodeIDs []string, keyDerivation *keygen.LocalPartySaveData, dataToSign *big.Int, sendMsg func(dest string, wireBytes []byte, isBroadcast bool)) (tss.Party, chan *common.SignatureData) {
	var unSortedParties tss.UnSortedPartyIDs
	var localParty *tss.PartyID

	for _, id := range subsetNodeIDs {
		key := new(big.Int).SetBytes([]byte(id))
		party := tss.NewPartyID(id, id, key)
		unSortedParties = append(unSortedParties, party)
		if id == localNodeID {
			localParty = party
		}
	}

	sortedParties := tss.SortPartyIDs(unSortedParties)
	peerCtx := tss.NewPeerContext(sortedParties)
	params := tss.NewParameters(tss.S256(), peerCtx, localParty, len(sortedParties), len(sortedParties)-1)

	outCh := make(chan tss.Message, len(sortedParties))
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
