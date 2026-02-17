/**
 * @file Protocol.h
 * @brief Network Protocol Definitions for the Industrial Chord DHT.
 *
 * This header file defines the fundamental data structures, constants, and
 * message types used for communication between nodes. It ensures that
 * memory layout is consistent across different machines (serialization)
 * by using fixed-width integers and structure packing.
 *
 * Key components:
 * - 160-bit SHA-1 ID structure
 * - Circular interval arithmetic (in_interval)
 * - Message Types for RPC
 * - Packet Payloads (Header, NodeInfo, Certificate)
 */

#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <cstdint>
#include <cstring>
#include <algorithm>

// Standard port for Chord P2P communication
constexpr uint16_t DEFAULT_PORT = 5000;

// Number of successors to maintain in the successor list (for fault tolerance)
constexpr int SUCLIST_SIZE = 3;

/**
 * @struct Sha1ID
 * @brief Represents a 160-bit (20-byte) SHA-1 Identifier.
 *
 * In the Chord DHT, both Node IDs and Key IDs are 160-bit integers.
 * This struct wraps the raw byte array and provides comparison operators
 * to handle the identifier space.
 */
struct Sha1ID {
    uint8_t bytes[20];

    // Equality operator to check if two IDs are identical
    bool operator==(const Sha1ID& other) const { return std::memcmp(bytes, other.bytes, 20) == 0; }

    // Inequality operator
    bool operator!=(const Sha1ID& other) const { return !(*this == other); }

    /**
     * @brief Helper to visualize the ID for debugging.
     * @return The last byte of the ID (effectively mapping 160-bit space to 0-255).
     */
    uint8_t toTinyID() const { return bytes[19]; }

    // Stream operator for easy printing (e.g., std::cout << id)
    friend std::ostream& operator<<(std::ostream& os, const Sha1ID& id) {
        os << (int)id.toTinyID();
        return os;
    }
};

/**
 * @brief Checks if an ID is contained within a circular interval (start, end].
 *
 * This is the core logic for routing in a Distributed Hash Table. Since the
 * identifier space is circular (modulo 2^160), we must handle the "wrap-around"
 * case where start > end (e.g., start=250, end=10).
 *
 * Logic:
 * - Normal case (start < end): Returns true if start < id <= end.
 * - Wrap-around case (start > end): Returns true if id is "after" start OR "before" end.
 *
 * @param id The ID to check.
 * @param start The exclusive lower bound.
 * @param end The inclusive upper bound.
 * @return true if id is in (start, end].
 */
inline bool in_interval(const Sha1ID& id, const Sha1ID& start, const Sha1ID& end) {
    // Lambda to compare 20-byte arrays
    auto lessThan = [](const Sha1ID& a, const Sha1ID& b) {
        return std::memcmp(a.bytes, b.bytes, 20) < 0;
    };

    // If start == end, the interval implies the full circle (or empty, depending on context),
    // but in Chord routing logic, looking for a key in a single-node ring returns true.
    if (start == end) return true;

    bool start_lt_end = lessThan(start, end);
    bool start_lt_id = lessThan(start, id);
    // Inclusive end: id <= end
    bool id_le_end = (lessThan(id, end) || id == end);

    if (start_lt_end) {
        // Case: [ ... start ... id ... end ... ]
        // Normal interval: start < id AND id <= end
        return start_lt_id && id_le_end;
    } else {
        // Case: [ ... id ... end ... start ... ] OR [ ... end ... start ... id ... ]
        // Wrap-around interval: id > start OR id <= end
        return start_lt_id || id_le_end;
    }
}

/**
 * @struct NodeInfo
 * @brief Basic contact information for a Node in the network.
 */
struct NodeInfo {
    Sha1ID id;      // The position on the ring
    uint32_t ip;    // IP Address (Network Byte Order)
    uint16_t port;  // TCP Port (Network Byte Order)
};

/**
 * @enum MessageType
 * @brief Defines the types of Remote Procedure Calls (RPC) supported by the protocol.
 */
enum MessageType : uint8_t {
    MSG_PING = 0x01,                    // Keep-alive check
    MSG_FIND_SUCCESSOR = 0x02,          // Request: Who is responsible for ID X?
    MSG_FIND_SUCCESSOR_RESPONSE = 0x03, // Response: Here is the NodeInfo.
    MSG_NOTIFY = 0x04,                  // Notify a node that I might be its predecessor.
    // 0x05 was unused/deprecated
    MSG_GET_PREDECESSOR = 0x06,         // Request: Who is your predecessor?
    MSG_GET_PREDECESSOR_RESPONSE = 0x07,// Response: NodeInfo of predecessor.
    MSG_SET_SUCCESSOR = 0x08,           // (Optional) Manual topology fix
    MSG_SET_PREDECESSOR = 0x09,         // (Optional) Manual topology fix
    MSG_GET_SUCLIST = 0x0A,             // Request: Get your list of backup successors.
    MSG_GET_SUCLIST_RESPONSE = 0x0B,    // Response: List of NodeInfos.
    MSG_GET_CERT = 0x0C,                // Request: Download the Security Certificate.
    MSG_CERT_RESPONSE = 0x0D            // Response: Payload containing the Certificate.
};

// ============================================================================
// PACKET STRUCTURES
// #pragma pack(push, 1) ensures 1-byte alignment.
// This prevents the compiler from adding padding bytes between fields,
// allowing us to send these structs directly over the TCP socket.
// ============================================================================

#pragma pack(push, 1)

/**
 * @struct CertPayload
 * @brief Payload for certificate transfer.
 * Defines a fixed buffer size (2KB) to avoid dynamic allocation on PLCs.
 */
struct CertPayload {
    uint32_t cert_len;  // Actual length of the certificate string
    uint8_t data[2048]; // Fixed buffer for X.509 Certificate data
};

#pragma pack(pop)

#pragma pack(push, 1)

/**
 * @struct PacketHeader
 * @brief The standard header prefixed to EVERY message sent over TCP.
 */
struct PacketHeader {
    uint8_t magic;          // Protocol Magic Byte (e.g., 0xCC) to verify sync.
    uint8_t type;           // One of MessageType enum.
    uint32_t payload_len;   // Length of the following data block in bytes.
};

/**
 * @brief Payload for MSG_FIND_SUCCESSOR
 */
struct FindSuccessorPayload { Sha1ID target_id; };

/**
 * @brief Generic payload for wrapping a single NodeInfo
 * Used for: FIND_SUCCESSOR_RESPONSE, GET_PREDECESSOR_RESPONSE, NOTIFY
 */
struct NodeInfoPayload { NodeInfo node; };

/**
 * @brief Payload for MSG_GET_SUCLIST_RESPONSE
 * Transmits the successor list for fault tolerance.
 */
struct NodeListPayload {
    uint8_t count;               // How many valid nodes are in the array (0 to SUCLIST_SIZE)
    NodeInfo nodes[SUCLIST_SIZE];// Fixed-size array of backup nodes
};

#pragma pack(pop)

#endif // PROTOCOL_H