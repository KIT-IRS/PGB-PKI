/**
* @file ChordNode.hpp
 * @brief Core Logic for a Single Chord Node.
 *
 * This class encapsulates the state and behavior of a node in the Distributed Hash Table (DHT).
 * It manages the routing table (Successor List), handles the ring topology maintenance
 * (Stabilization, Notify), and stores the distributed application data (X.509 Certificate).
 *
 * Key Responsibilities:
 * 1. Maintain pointers to Successor and Predecessor.
 * 2. Handle node failures via the Successor List (Failover).
 * 3. Route queries to the correct next hop (Routing).
 * 4. Store and provide the shared Certificate.
 */

#ifndef CHORDNODE_H
#define CHORDNODE_H

#include "Protocol.h"
#include <array>
#include <iostream>

class ChordNode {
public:
    /**
     * @brief Constructor: Initializes a new Chord Node.
     *
     * Sets up the initial state where the node forms a ring of size 1 (points to itself).
     * The Node ID is derived from the IP address for simplicity in this implementation.
     *
     * @param my_ip   The local IPv4 address (Network Byte Order).
     * @param my_port The local TCP port (usually 5000).
     */
    ChordNode(uint32_t my_ip, uint16_t my_port) {
        myself.ip = my_ip;
        myself.port = my_port;

        // Generate ID: Zero out 20 bytes, then copy IP to the last 4 bytes.
        // This ensures a deterministic ID based on IP (e.g., 00...00:192.168.0.1)
        std::memset(myself.id.bytes, 0, 20);
        std::memcpy(&myself.id.bytes[16], &my_ip, 4);

        // Initially, the successor list points to myself (Ring of 1)
        for(int i = 0; i < SUCLIST_SIZE; ++i) {
            successor_list[i] = myself;
        }

        predecessor_valid = false; // No predecessor yet
		my_cert_len = 0;
		has_cert = false;
        std::cout << "[NODE] Init ID: " << (int)myself.id.toTinyID() << std::endl;
    }

    // --- GETTERS ---
    NodeInfo getSuccessor() const { return successor_list[0]; }
    NodeInfo getPredecessor() const { return predecessor; }
    bool hasPredecessor() const { return predecessor_valid; }
    NodeInfo getMyself() const { return myself; }

    /**
     * @brief Updates the immediate successor.
     * * CAUTION: This resets the entire successor list to the new node.
     * This is usually done when joining a new ring or after a hard reset.
     */
    void setSuccessor(const NodeInfo& new_suc) {
        for(int i=0; i<SUCLIST_SIZE; ++i) {
            successor_list[i] = new_suc;
        }
        std::cout << "[UPDATE] Successor set to " << new_suc.id << " (List Reset)" << std::endl;
    }

    /**
     * @brief Marks the predecessor as invalid/unknown.
     * Called when the predecessor fails or leaves the network.
     */
    void invalidatePredecessor() {
        predecessor_valid = false;
        std::memset(predecessor.id.bytes, 0, 20);
        predecessor.ip = 0;
    }

    /**
     * @brief Handles the critical failure of the immediate successor.
     *
     * Shifts the Successor List to the left:
     * - Successor[0] (Dead) is replaced by Successor[1].
     * - Successor[1] is replaced by Successor[2].
     * - The last entry is set to 'myself' as a fallback.
     */
    void handleSuccessorFailure() {
        std::cout << "[FAILOVER] Successor " << successor_list[0].id << " unreachable!" << std::endl;

        // Shift list entries
        for(int i=0; i < SUCLIST_SIZE-1; ++i) {
            successor_list[i] = successor_list[i+1];
        }
        // Fill the last slot with self
        successor_list[SUCLIST_SIZE-1] = myself;

        std::cout << "[FAILOVER] New Successor is " << successor_list[0].id << std::endl;

        // We also invalidate the predecessor to force a re-stabilization from both sides
        invalidatePredecessor();
    }

    /**
     * @brief Merges a received successor list into our local list.
     *
     * This is the "Backup System". We ask our successor for *their* successor list
     * and store it. If our immediate successor dies, we know who comes next.
     *
     * @param received_list Array of NodeInfos received from the successor.
     * @param count Number of valid nodes in the received list.
     */
    // TODO: Implement O(logN) finger table (see paper)
    void updateSuccessorList(const NodeInfo* received_list, int count) {
        bool changed = false;

        for(int i=0; i < count && i < (SUCLIST_SIZE-1); ++i) {
            if (successor_list[i+1].id != received_list[i].id) {
                successor_list[i+1] = received_list[i];
                changed = true;
            }
        }

        if (changed) {
            // std::cout << "[INFO] Backup-List updated." << std::endl;
        }
    }

    /**
     * @brief Exports the local successor list (for sending to predecessors).
     */
    void getMySuccessorList(NodeInfo* out, uint8_t* out_count) {
        *out_count = SUCLIST_SIZE;
        for(int i=0; i<SUCLIST_SIZE; ++i) out[i] = successor_list[i];
    }


    /**
     * @brief Process a Stabilize Response (Predecessor of Successor).
     *
     * Core Chord Logic:
     * We ask our Successor: "Who is your Predecessor?" (Node x).
     * If x is between Me and my Successor, then x is actually my NEW immediate successor.
     *
     * Interval: (MyID, SuccessorID)
     */
    void handleStabilizeResponse(const NodeInfo& x) {
        if (in_interval(x.id, myself.id, successor_list[0].id)) {

            // Optimization: Don't update if it's already the same node
            if (x.id == successor_list[0].id) return;

            std::cout << "[STABILIZE] Found closer successor: " << inet_ntoa(*(in_addr*)&x.ip) << std::endl;
            successor_list[0] = x;
        }
    }

    /**
     * @brief Handles a Notify message from another node.
     *
     * Another node thinks it might be our predecessor.
     * If we don't have a predecessor, or if this new node is closer to us
     * than our current predecessor, we update.
     */
    void handleNotify(const NodeInfo& potential_pred) {
        if (!predecessor_valid || in_interval(potential_pred.id, predecessor.id, myself.id)) {
            predecessor = potential_pred;
            predecessor_valid = true;
        }
    }

    /**
     * @brief Determines the next hop for a given Target ID.
     *
     * In a full Chord implementation, this would search the Finger Table for the
     * closest preceding node. In this simplified version, we only check the
     * successor list (linear routing).
     *
     * @param target_id The ID we are looking for.
     * @return The best node to forward the query to (usually successor).
     */
    NodeInfo findSuccessorNextHop(const Sha1ID& target_id) {
        // Simple Logic: Forward to successor (Linear Ring Traversal)
        if (in_interval(target_id, myself.id, successor_list[0].id)) {
            return successor_list[0];
        }
        return successor_list[0];
    }

    // --- MANUAL TOPOLOGY OVERRIDES (For Debugging) ---
    void handleSetSuccessor(const NodeInfo& new_suc) {
        setSuccessor(new_suc);
    }
    void handleSetPredecessor(const NodeInfo& new_pred) {
        predecessor = new_pred;
        predecessor_valid = true;
    }

    // --- CERTIFICATE MANAGEMENT ---

    /**
     * @brief Stores the shared X.509 Certificate.
     * Validates length to prevent buffer overflow.
     */
    void setCertificate(const uint8_t* data, uint32_t len) {
        if (len > 2048) len = 2048; // Hard cap at 2KB
        std::memcpy(my_cert, data, len);
        my_cert_len = len;
        has_cert = true;
    }

    bool isAlone() const {
        return successor_list[0].id == myself.id;
    }

    bool needsCertificate() const { return !has_cert; }
    const uint8_t* getCertData() const { return my_cert; }
    uint32_t getCertLen() const { return my_cert_len; }

private:
    NodeInfo myself;
    NodeInfo predecessor;
    bool predecessor_valid;

    // The Successor List (Index 0 is the immediate successor)
    NodeInfo successor_list[SUCLIST_SIZE];

    // Certificate Storage
    uint8_t my_cert[2048];
    uint32_t my_cert_len = 0;
    bool has_cert = false;
};

#endif // CHORDNODE_H