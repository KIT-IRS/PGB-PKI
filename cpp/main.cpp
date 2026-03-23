/**
* @file main.cpp
 * @brief Main Entry Point and Event Loop for the Industrial Chord DHT Node.
 *
 * This file implements the application lifecycle of a single node in the
 * peer-to-peer network. Unlike traditional Chord implementations that use
 * random joining, this version is optimized for Industrial IoT (PLC) environments
 * using a "Static Bootstrap" architecture.
 *
 * Key Functionalities:
 * 1. Role Detection: Automatically determines if this node is the "Bootstrap Master"
 * or a "Worker Client" by comparing its own IP with the configured BOOTSTRAP_IP.
 * 2. Network Initialization:
 * - Master: Initializes the ring and loads the Root Certificate.
 * - Client: Connects to the Master, joins the ring, and downloads the Certificate.
 * 3. Event Loop:
 * - Runs a non-blocking TCP Server (using select()) to handle incoming RPCs.
 * - Periodically executes the 'Stabilize' algorithm to repair ring topology.
 * 4. Cross-Platform Support: Handles Socket initialization for both Windows (Winsock)
 * and Linux (BSD Sockets).
 */

#include <iostream>
#include <vector>
#include <thread>
#include <chrono>
#include <csignal>
#include <atomic>
#include <cstring>
#include <cstdlib>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#define SOCKET int
#define INVALID_SOCKET -1
#define SOCKET_ERROR -1
#define closesocket close
#endif

#define CHORD_PORT 5000
#define DISCOVERY_PORT 5001

#include "Protocol.h"
#include "ChordNode.hpp"

// Global flag to handle graceful shutdown on CTRL+C
std::atomic<bool> g_running(true);
// Signal Handler to catch SIGINT (CTRL+C)
void signalHandler(int) { g_running = false; }

/**
 * @brief Retrieves the local IPv4 address of the machine.
 *
 * This function handles platform-specific differences between Windows (Winsock)
 * and Linux (getifaddrs). It iterates through network interfaces to find
 * a valid non-loopback IPv4 address.
 *
 * @return uint32_t The local IP address in network byte order (Big Endian).
 * Returns 0 if no IP could be found.
 */
uint32_t get_local_ip() {
    uint32_t my_ip = 0;
#ifdef _WIN32
    // Windows implementation using gethostname and getaddrinfo
    char name[255];
    if (gethostname(name, sizeof(name)) == 0) {
        struct addrinfo hints, *res;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        if (getaddrinfo(name, NULL, &hints, &res) == 0) {
            my_ip = ((struct sockaddr_in*)res->ai_addr)->sin_addr.s_addr;
            freeaddrinfo(res);
        }
    }
#else
    // Linux implementation using getifaddrs
    struct ifaddrs *ifAddrStruct = nullptr;
    if (getifaddrs(&ifAddrStruct) != -1) {
        for (struct ifaddrs* ifa = ifAddrStruct; ifa != nullptr; ifa = ifa->ifa_next) {
            // Check if it is an IPv4 address
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            // Ignore the loopback interface (127.0.0.1)
            if (std::strcmp(ifa->ifa_name, "lo") != 0) {
                my_ip = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr;
                break;
            }
        }
        freeifaddrs(ifAddrStruct);
    }
#endif
    return my_ip;
}

/**
 * @brief Helper function to send a raw protocol packet.
 *
 * Sends the fixed-size PacketHeader first, followed immediately by the
 * variable-length payload (if any).
 *
 * @param sock The active socket descriptor.
 * @param type The message type (e.g., MSG_FIND_SUCCESSOR).
 * @param payload Pointer to the data to send (can be nullptr if len is 0).
 * @param len Length of the payload in bytes.
 */
void sendPacket(SOCKET sock, uint8_t type, const void* payload, uint32_t len) {
    PacketHeader hdr;
    hdr.magic = 0xCC; // Magic byte for protocol verification
    hdr.type = type;
    hdr.payload_len = len;
    // Send header
    send(sock, (const char*)&hdr, sizeof(hdr), 0);
    // Send payload
    if (len > 0) send(sock, (const char*)payload, len, 0);
}

/**
 * @brief Executes a Remote Procedure Call (RPC).
 *
 * This function performs a complete request-response cycle:
 * 1. Creates a new TCP socket.
 * 2. Connects to the target node.
 * 3. Sends the request packet.
 * 4. Waits for the response header and payload (with timeout).
 * 5. Closes the connection.
 *
 * @param target The IP and Port of the target node.
 * @param type The request message type.
 * @param payload Request data.
 * @param len Length of request data.
 * @param out_hdr [Output] Buffer to store the received response header.
 * @param out_buffer [Output] Buffer to store the received response payload.
 * @param max_buffer_len Size of the output buffer.
 * @param timeout_ms Socket timeout in milliseconds.
 * @return true if the RPC was successful, false on failure or timeout.
 */
bool sendRpc(NodeInfo target, uint8_t type, const void* payload, uint32_t len, PacketHeader* out_hdr, uint8_t* out_buffer, uint32_t max_buffer_len, uint16_t timeout_ms = 200) {
    // Clear output buffer, sometimes old messages were stuck in it
    if (out_buffer && max_buffer_len > 0) std::memset(out_buffer, 0, max_buffer_len);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) return false;

#ifdef _WIN32
    u_long mode = 1; ioctlsocket(sock, FIONBIO, &mode);
#else
    fcntl(sock, F_SETFL, O_NONBLOCK);
#endif

    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = target.ip;
    addr.sin_port = htons(target.port);

	connect(sock, (struct sockaddr*)&addr, sizeof(addr));

	fd_set writefds; FD_ZERO(&writefds); FD_SET(sock, &writefds);
    timeval tv_conn; tv_conn.tv_sec = 0; tv_conn.tv_usec = timeout_ms * 1000;

	if (select(sock + 1, NULL, &writefds, NULL, &tv_conn) <= 0) {
        closesocket(sock);
        return false;
    }

#ifdef _WIN32
    mode = 0; ioctlsocket(sock, FIONBIO, &mode);
#else
    fcntl(sock, F_SETFL, 0);
#endif

#ifdef _WIN32
    DWORD timeout = timeout_ms;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
#else
    struct timeval tv; tv.tv_sec = 0; tv.tv_usec = timeout_ms * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
#endif

    // 1. Send Request
    sendPacket(sock, type, payload, len);

    // 2. Receive Response (if caller expects one)
    if (out_hdr) {
        if (recv(sock, (char*)out_hdr, sizeof(PacketHeader), 0) == sizeof(PacketHeader)) {
            // If response has payload, read it
            if (out_hdr->payload_len > 0 && out_buffer) {
                uint32_t to_read = std::min(out_hdr->payload_len, max_buffer_len);
                uint32_t received = 0;

                // Loop to ensure full payload is received
                while (received < to_read) {
                    int r = recv(sock, (char*)out_buffer + received, to_read - received, 0);
                    if (r <= 0) break;
                    received += r;
                }
            }
            closesocket(sock); return true; // Success with response
        }
    } else {
        closesocket(sock); return true; // Send only success
    }
    closesocket(sock); return false; // Connection failed
}

int main(int argc, char* argv[]) {
    // Register signal handlers
    signal(SIGINT, signalHandler);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif

    // Initialize Winsock on Windows
#ifdef _WIN32
    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    uint32_t bootstrap_ip = 0;

    // Determine local ip
    uint32_t my_ip = get_local_ip();
    if (my_ip == 0) {
        std::cerr << "[ERROR] Could not determine local IP. Loopback fallback." << std::endl;
        my_ip = inet_addr("127.0.0.1");
    }

	std::cout << "[CLIENT] Starting up on IP: " << inet_ntoa(*(in_addr*)&my_ip)<< std::endl;

    // Random sleep to prevent all nodes from starting exactly at the same time, can be removed for production use
    // TODO: Remove random sleep on startup
    std::srand(my_ip);
    std::this_thread::sleep_for(std::chrono::milliseconds(std::rand() % 2000));

    // Optional: Command line override for bootstrap ip
    if (argc > 1) {
        bootstrap_ip = inet_addr(argv[1]);
    }

    ChordNode node(my_ip, CHORD_PORT); // Initialize CHORD Node logic
    uint8_t rpc_buffer[4096]; // Buffer for incoming RPC data

    // Read Configuration from env variables
    const char* env_bootstrap = std::getenv("BOOTSTRAP_IP");

    if (env_bootstrap) {
        bootstrap_ip = inet_addr(env_bootstrap);
    } else {
        std::cerr << "[ERROR] BOOTSTRAP_IP env var is missing!" << std::endl;
        return 1;
    }

    // Bootstrap Logic
    // If my ip matches the bootstrap ip, I am the chosen one, therefore initialize the certificate
    // This is again for testing in a docker container where one node has to have the certificate preinstalled
    if (my_ip == bootstrap_ip) {
        std::cout << "==========================================" << std::endl;
        std::cout << "   I AM THE BOOTSTRAP MASTER NODE" << std::endl;
        std::cout << "==========================================" << std::endl;

        const char* root_cert = "---INDUSTRY-ROOT-CERT-V1---";
        node.setCertificate((uint8_t*)root_cert, strlen(root_cert) + 1);
    }
    else { // I am a client / slave / worker node
        if (bootstrap_ip != 0 && bootstrap_ip != INADDR_NONE) {
            std::cout << "[CLIENT] Attempting to join Bootstrap Node at " << env_bootstrap << "..." << std::endl;

            // Loop until we successfully join the ring
            bool joined = false;
            while (g_running && !joined) {
                NodeInfo target; target.ip = bootstrap_ip; target.port = CHORD_PORT;

                FindSuccessorPayload req; req.target_id = node.getMyself().id;
                PacketHeader res_hdr;

                // A. Ask Bootstrap node for my successor
                if (sendRpc(target, MSG_FIND_SUCCESSOR, &req, sizeof(req), &res_hdr, rpc_buffer, 4096)) {
                    if (res_hdr.type == MSG_FIND_SUCCESSOR_RESPONSE) {
                        NodeInfo suc = ((NodeInfoPayload*)rpc_buffer)->node;
                        node.setSuccessor(suc);
                        std::cout << "[JOIN] Successor set to " << inet_ntoa(*(in_addr*)&suc.ip) << std::endl;

                        // B. Immediately download the certificate from the new successor
                        // If this is the second node, the successor is the bootstrap node, which already has the certificate and so on
                        if (sendRpc(suc, MSG_GET_CERT, nullptr, 0, &res_hdr, rpc_buffer, 4096)) {
                            if (res_hdr.type == MSG_CERT_RESPONSE) {
                                CertPayload* cp = (CertPayload*)rpc_buffer;
                                if (cp->cert_len > 0) {
                                    node.setCertificate(cp->data, cp->cert_len);
                                    std::cout << "[SECURITY] Certificate downloaded successfully!" << std::endl;
                                } else {
                                    std::cout << "[SECURITY] Warning, received empty certificate!" << std::endl;
                                }
                            }
                        }
                        joined = true; // Exit loop
                    }
                }

                if (!joined) {
                    std::cout << "[CLIENT] Bootstrap not ready, retrying in 2s..." << std::endl;
                    std::this_thread::sleep_for(std::chrono::seconds(2));
                }
            }
        } else {
            std::cout << "[ERROR] No BOOTSTRAP_IP defined! I am lost." << std::endl;
        }
    }

    // Setup TCP server (Listening on socket port)
    SOCKET server_fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in srv_addr;
    std::memset(&srv_addr, 0, sizeof(srv_addr));
    srv_addr.sin_family = AF_INET;
    srv_addr.sin_port = htons(CHORD_PORT);
    srv_addr.sin_addr.s_addr = INADDR_ANY;

    int opt = 1; setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));
    if (bind(server_fd, (struct sockaddr*)&srv_addr, sizeof(srv_addr)) == SOCKET_ERROR) return 1;
    listen(server_fd, 10);

    // Set server socket to Non-Blocking mode
#ifdef _WIN32
    u_long mode = 1; ioctlsocket(server_fd, FIONBIO, &mode);
#else
    fcntl(server_fd, F_SETFL, O_NONBLOCK);
#endif

    // Timers for periodic tasks
    auto last_stabilize = std::chrono::steady_clock::now();
    // Use a negative offset to force a join attempt/check immediately if needed
    auto last_join_attempt = std::chrono::steady_clock::now() - std::chrono::seconds(10);

    // Main event loop
    // The magic happens here
    while (g_running) {
        fd_set readfds; FD_ZERO(&readfds); FD_SET(server_fd, &readfds);
        timeval tv = {0, 20000}; // 20ms Select Timeout

        // --- HANDLE INCOMING MESSAGES (Server) ---
        if (select(server_fd + 1, &readfds, NULL, NULL, &tv) > 0) {
            sockaddr_in c_addr; socklen_t c_len = sizeof(c_addr);
            SOCKET client = accept(server_fd, (struct sockaddr*)&c_addr, &c_len);

            if (client != INVALID_SOCKET) {
                PacketHeader hdr;
                // Read Header
                if (recv(client, (char*)&hdr, sizeof(hdr), 0) == sizeof(hdr)) {
                    std::vector<uint8_t> buf(hdr.payload_len);
                    // Read Payload
                    if (hdr.payload_len > 0) {
                        uint32_t r = 0;
                        while(r < hdr.payload_len) {
                            int chunk = recv(client, (char*)buf.data()+r, hdr.payload_len-r, 0);
                            if (chunk <= 0) break;
                            r += chunk;
                        }
                    }

                    // Dispatch Message based on Type
                    // See Protocol.h for available message types
                    if (hdr.type == MSG_FIND_SUCCESSOR) {
                        FindSuccessorPayload* req = (FindSuccessorPayload*)buf.data();
                        NodeInfo next = node.findSuccessorNextHop(req->target_id);
                        NodeInfoPayload resp; resp.node = next;
                        sendPacket(client, MSG_FIND_SUCCESSOR_RESPONSE, &resp, sizeof(resp));
                    }
                    else if (hdr.type == MSG_GET_PREDECESSOR) {
                        if (node.hasPredecessor()) {
                            NodeInfoPayload resp; resp.node = node.getPredecessor();
                            sendPacket(client, MSG_GET_PREDECESSOR_RESPONSE, &resp, sizeof(resp));
                        } else {
                            // Send empty payload if no predecessor exists
                            PacketHeader err = hdr;
							err.payload_len = 0;
                            send(client, (char*)&err, sizeof(err), 0);
                        }
                    }
                    else if (hdr.type == MSG_NOTIFY) {
                        // Another node thinks it might be our predecessor
                        node.handleNotify(((NodeInfoPayload*)buf.data())->node);
                    }
                    else if (hdr.type == MSG_GET_SUCLIST) {
                        NodeListPayload resp;
                        node.getMySuccessorList(resp.nodes, &resp.count);
                        sendPacket(client, MSG_GET_SUCLIST_RESPONSE, &resp, sizeof(resp));
                    }
                    else if (hdr.type == MSG_GET_CERT) {
                        // Send our current certificate to the requester
                        CertPayload resp; resp.cert_len = node.getCertLen();
                        std::memcpy(resp.data, node.getCertData(), resp.cert_len);
                        sendPacket(client, MSG_CERT_RESPONSE, &resp, sizeof(uint32_t) + resp.cert_len);
                    }
                    else if (hdr.type == MSG_PING) {
                        NodeInfoPayload me;
                        me.node = node.getMyself();
                        sendPacket(client, MSG_NOTIFY, &me, sizeof(me));
                    }
                }
                closesocket(client);
            }
        }

        auto now = std::chrono::steady_clock::now();

        // --- STABILIZE LOGIC ---
        // Runs every 1000ms to maintain the Ring Topology
        // Maybe this can be slowed down?
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_stabilize).count() > 500) {
            NodeInfo suc = node.getSuccessor();

            // If I am not alone in the ring
            if (suc.ip != my_ip) {
                PacketHeader h;

                // 1. Ask my successor: "Who is YOUR predecessor?"
                if (sendRpc(suc, MSG_GET_PREDECESSOR, nullptr, 0, &h, rpc_buffer, 4096)) {
                    if (h.type == MSG_GET_PREDECESSOR_RESPONSE && h.payload_len >= sizeof(NodeInfoPayload)) {
                        // Check if the successor's predecessor is closer to me
                        node.handleStabilizeResponse(((NodeInfoPayload*)rpc_buffer)->node);
                    }
                    // 2. Backup: Get the Successor List (for fault tolerance)
                    if (sendRpc(suc, MSG_GET_SUCLIST, nullptr, 0, &h, rpc_buffer, 4096)) {
                        if (h.type == MSG_GET_SUCLIST_RESPONSE) {
                            NodeListPayload* lp = (NodeListPayload*)rpc_buffer;
                            node.updateSuccessorList(lp->nodes, lp->count);
                        }
                    }
                    // 3. Notify my successor that I am here
                    NodeInfoPayload me;
                    me.node = node.getMyself();
                    sendRpc(suc, MSG_NOTIFY, &me, sizeof(me), nullptr, nullptr, 200);
                } else {
                    // Successor failed to respond -> Initiate Failover
                    // The successor has left the ring, is unavailable, ...
                    node.handleSuccessorFailure();
                }
            } else if (node.hasPredecessor() && node.getPredecessor().ip != my_ip) {
                // Edge case: If I thought I was alone, but have a predecessor, loop close the ring
                node.setSuccessor(node.getPredecessor());
            }
            last_stabilize = now;
        }

		// --- CHECK PREDECESSOR LOGIC ---
        static auto last_check_pred = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_check_pred).count() > 1000) {
            if (node.hasPredecessor()) {
                NodeInfo pred = node.getPredecessor();
                PacketHeader h;

                if (!sendRpc(pred, MSG_PING, nullptr, 0, &h, nullptr, 0, 100)) {
                    std::cout << "[CHECK] Predecessor " << (int)pred.id.toTinyID() << " is dead. Clearing." << std::endl;
                    node.invalidatePredecessor();
                }
            }
            last_check_pred = now;
        }
    }

    closesocket(server_fd);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}