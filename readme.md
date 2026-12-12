## pqc.udp: Post-Quantum Encrypted Peer-to-Peer Tunnel

[![License: MIT](https://shields.io)](https://opensource.org)
![AI Assisted](https://shields.io)

An experimental, lightweight, high-performance C implementation of a 1-to-1 Peer-to-Peer (P2P) encrypted communication tunnel over UDP. It combines reliable, fragmented transport (ENet) with NIST-standardized Post-Quantum Cryptography (liboqs) and high-speed authenticated symmetric encryption (libsodium).

Designed specifically for direct connections between peers with static IP addresses, the protocol handles large post-quantum public keys and signatures seamlessly at the application layer without triggering IP-level fragmentation.


### Features

* Post-Quantum Key Exchange (KEM): Uses ML-KEM-768 (Kyber) via liboqs to establish quantum-resistant ephemeral shared secrets.
* Mutual Authentication: Uses ML-DSA-65 (Dilithium) digital signatures in a 3-way handshake to authenticate both peers and prevent Man-in-the-Middle (MITM) attacks.
* Symmetric Data Protection: Encrypts all post-handshake traffic using ChaCha20-Poly1305 (libsodium) with independent directional keys (TX/RX) and a 64-bit sliding anti-replay window.
* Application-Layer Fragmentation: Configures ENet with a 1200-byte MTU to split large PQC keys and signatures (~3.3 KB - 4.5 KB) into safe UDP datagrams, avoiding firewall drops caused by IP fragmentation.
* Symmetric P2P Tie-Breaking: Deterministically resolves simultaneous connection attempts between equal peers using 256-bit public key fingerprints.
* Seamless Key Rotation (Rekeying): Supports live session key ratcheting without dropping packets via dual-key fallback windows.
* DoS & Flood Protection: Enforces strict handshake timeouts, per-IP connection limits, and packet size caps.

---

### Architecture

* Connection & Tie-Breaking

    Both peers bind to a local UDP port and simultaneously attempt to connect to the remote peer's static IP and port. If both peers initiate a connection at the exact same time, the tie is broken by comparing their 32-byte BLAKE2b public key fingerprints (Peer ID):
        . Higher Peer ID: Acts as the Initiator (generates and sends the ephemeral ML-KEM public key).
        . Lower Peer ID: Acts as the Responder (encapsulates the shared secret and signs the transcript).

* Authenticated 3-Way Handshake

```text
Initiator (Peer A)                                     Responder (Peer B)

       |                                                       |
       |--- [1] MSG_CLIENT_HELLO (ML-KEM Public Key) --------->|
       |                                                       | (Encapsulates Secret)
       |<-- [2] MSG_SERVER_HELLO (Ciphertext + ML-DSA Sig) ----| (Signs Transcript)
       |                                                       |
 (Verifies Peer B Sig)                                         |
 (Derives Session Keys)                                        |

       |--- [3] MSG_CLIENT_AUTH [Encrypted] (ID + ML-DSA Sig)->|
       |                                                       | (Verifies Peer A Sig)
       |<== [4] MSG_ENCRYPTED_DATA (ChaCha20-Poly1305) =======>|
```

* ENet Channel Layout

    Channel 0 (CHAN_CONTROL - Reliable):** Handshake messages and live key rotation (MSG_REKEY_*).
    Channel 1 (CHAN_DATA_REL - Reliable):** Critical application payloads requiring guaranteed, ordered delivery.
    Channel 2 (CHAN_REALTIME - Unsequenced):** Low-latency streaming data (telemetry, audio/video) protected by a 64-bit sliding anti-replay bitmap.


### Prerequisites

* Compiler: GCC or Clang with C11 support
* Build System: CMake (>= 3.16) and pkg-config
* Libraries:**
    - ENet ( http://enet.bespin.org ) ( libenet-dev ) Reliable UDP networking
    - libsodium ( https://libsodium.org ) ( libsodium-dev ) Symmetric AEAD & hashing
    - liboqs ( https://github.com/open-quantum-safe ) Post-quantum KEM and Signature algorithms

Installing Dependencies (Ubuntu / Debian)

    sudo apt update
    sudo apt install -y build-essential cmake pkg-config git libenet-dev libsodium-dev libssl-dev

Build and install liboqs

    git clone https://github.com/open-quantum-safe/liboqs.git
    cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON
    cmake --build liboqs/build
    sudo cmake --install liboqs/build
    sudo ldconfig


### Building

git clone https://github.com/xxx/pqc.udp.git
mkdir build && cd build
cmake ..
cmake --build .


### Usage

Step 1: Generate Long-Term PQC Identities

    Each peer must generate its long-term ML-DSA-65 keypair and exchange its .pub file out-of-band (e.g., via SSH/SCP) before starting the tunnel.

    # On Peer A (192.168.1.10)
    ./pqc_peer --keygen peer_a

    # On Peer B (192.168.1.20)
    ./pqc_peer --keygen peer_b

    Copy peer_a.pub to Peer B, and peer_b.pub to Peer A.

Step 2A: Start Both Peers

    Launch the daemon on both machines, specifying the local bind port, the remote static IP:Port, local private key, and trusted remote public key.

    On Peer A (192.168.1.10):

        ./pqc_peer --bind 9000 --peer 192.168.1.20:9000 --key peer_a.key --trust peer_b.pub


    On Peer B (192.168.1.20):

        ./pqc_peer --bind 9000 --peer 192.168.1.10:9000 --key peer_b.key --trust peer_a.pub

Step 2B: Start Both Peers with local TCP vlient

    On Peer A (192.168.1.10):

        # terminal 1
        ./pqc_peer --bind 9000 --peer 192.168.1.20:9000 --key peer_a.key --trust peer_b.pub --listen-tcp 10000
        # terminal 2 - bridges the connected local TCP client on 192.168.1.20
        telnet localhost 10000

    On Peer B (192.168.1.20):

        # terminal 1
        ./pqc_peer --bind 9000 --peer 192.168.1.10:9000 --key peer_b.key --trust peer_a.pub --listen-tcp 10000
        # terminal 2 - bridges the connected local TCP client on 192.168.1.10
        telnet localhost 10000


### Security Considerations

* Key Storage: Keep .key files (ML-DSA-65 secret keys) restricted with chmod 600. Ephemeral KEM secret keys and shared secrets are wiped from RAM immediately after derivation using OQS_MEM_cleanse().
* Replay Protection: All encrypted packets carry a monotonically increasing 64-bit sequence number bound as the ChaCha20-Poly1305 nonce and verified against a sliding window.
* Firewall Configuration: Ensure UDP port 9000 (or your chosen bind port) is allowed inbound and outbound on both hosts.


### Future Dev

* replay protection and key-rotation support
* vpn tunnel implementation
* virtual network support


### Inspired by

QUIC ( https://github.com/google/quiche ) encrypted transport-layer network protocol built on top of UDP
