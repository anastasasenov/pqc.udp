/**
 * Post-Quantum Encrypted Peer-to-Peer
 * 
 * version 1.0
 */


#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <enet/enet.h>
#include <enet/time.h>
#include <errno.h>
#include <fcntl.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>


#define PQC_KEM_ALG OQS_KEM_alg_ml_kem_768
#define PQC_SIG_ALG OQS_SIG_alg_ml_dsa_65
#define PEER_ID_LEN 32
#define HANDSHAKE_TIMEOUT_MS 5000
#define MAX_PACKET_SIZE 65536
#define TCP_CHUNK_SIZE 4096
#define PQC_PEER_VERSION_MAJOR 1
#define PQC_PEER_VERSION_MINOR 0


enum ProtocolChannels {

    CHAN_CONTROL = 0,
    CHAN_DATA_REL = 1,
    CHAN_COUNT = 2
};

enum MsgType {

    MSG_CLIENT_HELLO = 1,   /** Initiator -> Responder: [kem_pk] */
    MSG_SERVER_HELLO = 2,   /** Responder -> Initiator: [kem_ct][responder_sig] */
    MSG_CLIENT_AUTH = 3,    /** Initiator -> Responder (Encrypted): [initiator_sig] */
    MSG_ENCRYPTED_DATA = 4  /** Bidirectional (Encrypted): [payload] */
};

typedef struct {

    int keys_derived;
    int authenticated;
    uint32_t connect_time_ms;
    uint8_t tx_key[crypto_aead_chacha20poly1305_ietf_KEYBYTES];
    uint8_t rx_key[crypto_aead_chacha20poly1305_ietf_KEYBYTES];
    uint64_t tx_nonce;
    uint64_t rx_nonce;

    /** Temporary data for Handshake */
    OQS_KEM *kem;
    uint8_t *kem_pk;
    uint8_t *kem_sk;
    size_t kem_sk_len;
    uint8_t *transcript;
    size_t transcript_len;

} SessionContext;

/** Helper functions for working with files */
static int save_file(
    const char *path,
    const uint8_t *data,
    size_t len) {

    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    size_t written = fwrite(data, 1, len, f);
    fclose(f);
    return written == len;
}

static int load_file(
    const char *path,
    uint8_t *buf,
    size_t expected_len) {

    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t read_bytes = fread(buf, 1, expected_len, f);
    int extra = fgetc(f);
    fclose(f);
    return read_bytes == expected_len && extra == EOF;
}

static int parse_port(
    const char *s,
    uint16_t *out_port) {

    if (!s || *s == '\0') return 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (*end != '\0' || val <= 0 || val > 65535) return 0;
    *out_port = (uint16_t)val;
    return 1;
}

static int set_nonblocking(
    int fd) {

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int create_tcp_listener(
    uint16_t port) {

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }

    if (set_nonblocking(fd) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static void write_all_stdout(
    const uint8_t *data,
    size_t len) {

    size_t off = 0;
    while (off < len) {
        ssize_t w = write(STDOUT_FILENO, data + off, len - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

static void write_all_fd(
    int *fd,
    const uint8_t *data, size_t len) {

    if (!fd || *fd < 0 || !data || len == 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(*fd, data + off, len - off, 0);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct timeval tv = { .tv_sec = 0, .tv_usec = 5000 };
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(*fd, &wfds);
            if (select(*fd + 1, NULL, &wfds, NULL, &tv) <= 0) break;
        } else {
            close(*fd);
            *fd = -1;
            break;
        }
    }
}

/** Generating a long-term ML-DSA-65 key pair (--keygen <prefix>) */
static int cmd_keygen(
    const char *prefix) {

    int rc = 1;
    uint8_t *pk = NULL;
    uint8_t *sk = NULL;
    uint8_t *combined_sk = NULL;

    OQS_SIG *sig = OQS_SIG_new(PQC_SIG_ALG);
    if (!sig) return 1;

    pk = malloc(sig->length_public_key);
    sk = malloc(sig->length_secret_key);
    if (!pk || !sk) {
        fprintf(stderr, "Memory allocation failed.\n");
        goto cleanup; /** bad practice */
    }

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
        fprintf(stderr, "Error generating ML-DSA-65 keys.\n");
        goto cleanup; /** bad practice */
    }

    char pub_path[256], key_path[256];
    int n1 = snprintf(pub_path, sizeof(pub_path), "%s.pub", prefix);
    int n2 = snprintf(key_path, sizeof(key_path), "%s.key", prefix);
    if (n1 < 0 || (size_t)n1 >= sizeof(pub_path) || n2 < 0 || (size_t)n2 >= sizeof(key_path)) {
        fprintf(stderr, "Key prefix path too long.\n");
        goto cleanup; /** bad practice */
    }

    /** Save the .key file as [secret_key || public_key] for easy loading. */
    size_t total_sk_len = sig->length_secret_key + sig->length_public_key;
    combined_sk = malloc(total_sk_len);
    if (!combined_sk) {
        fprintf(stderr, "Memory allocation failed.\n");
        goto cleanup; /** bad practice */
    }

    memcpy(combined_sk, sk, sig->length_secret_key);
    memcpy(combined_sk + sig->length_secret_key, pk, sig->length_public_key);

    if (save_file(pub_path, pk, sig->length_public_key) &&
        save_file(key_path, combined_sk, total_sk_len)) {
        uint8_t id[PEER_ID_LEN];
        char id_hex[PEER_ID_LEN * 2 + 1];
        crypto_generichash(id, PEER_ID_LEN, pk, sig->length_public_key, NULL, 0);
        sodium_bin2hex(id_hex, sizeof(id_hex), id, PEER_ID_LEN);
        printf("Generated keys:\n  Public:  %s\n  Private: %s\n  Peer ID: %s\n",
               pub_path, key_path, id_hex);
        rc = 0;
    } else {
        fprintf(stderr, "Error writing key files.\n");
    }

cleanup:
    if (sk) {
        OQS_MEM_cleanse(sk, sig->length_secret_key);
        free(sk);
    }
    if (combined_sk) {
        OQS_MEM_cleanse(combined_sk, sig->length_secret_key + sig->length_public_key);
        free(combined_sk);
    }
    free(pk);
    OQS_SIG_free(sig);
    return rc;
}

static void derive_session_keys(
    SessionContext *ctx,
    const uint8_t *ss,
    size_t ss_len,
    int is_responder) {

    uint8_t k_i2r[32], k_r2i[32];
    crypto_generichash(k_i2r, 32, (const uint8_t *)"INIT_TO_RESP", 12, ss, ss_len);
    crypto_generichash(k_r2i, 32, (const uint8_t *)"RESP_TO_INIT", 12, ss, ss_len);

    if (is_responder) {
        memcpy(ctx->rx_key, k_i2r, 32);
        memcpy(ctx->tx_key, k_r2i, 32);
    } else {
        memcpy(ctx->tx_key, k_i2r, 32);
        memcpy(ctx->rx_key, k_r2i, 32);
    }

    OQS_MEM_cleanse(k_i2r, 32);
    OQS_MEM_cleanse(k_r2i, 32);
    ctx->tx_nonce = 1;
    ctx->rx_nonce = 0;
    ctx->keys_derived = 1;
}

static void send_raw_msg(
    ENetPeer *peer,
    uint8_t type,
    const uint8_t *data,
    size_t len) {

    if (!peer) return;
    ENetPacket *pkt = enet_packet_create(NULL, 1 + len, ENET_PACKET_FLAG_RELIABLE);
    if (!pkt) return;
    pkt->data[0] = type;
    if (len > 0 && data) memcpy(pkt->data + 1, data, len);
    enet_peer_send(peer, CHAN_CONTROL, pkt);
}

static int send_encrypted_packet(
    ENetPeer *peer,
    SessionContext *ctx,
    uint8_t channel,
    uint8_t msg_type,
    const uint8_t *pt,
    size_t pt_len) {

    if (!peer || !ctx || !ctx->keys_derived) return -1;

    uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {0};
    uint64_t seq = ctx->tx_nonce++;
    memcpy(nonce, &seq, sizeof(seq));

    size_t max_ct = pt_len + crypto_aead_chacha20poly1305_ietf_ABYTES;
    ENetPacket *pkt = enet_packet_create(NULL, 1 + sizeof(seq) + max_ct, ENET_PACKET_FLAG_RELIABLE);
    if (!pkt) return -1;

    pkt->data[0] = msg_type;
    memcpy(pkt->data + 1, &seq, sizeof(seq));

    unsigned long long ct_len = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(
        pkt->data + 1 + sizeof(seq), &ct_len,
        pt, pt_len, &msg_type, 1, NULL, nonce, ctx->tx_key
    );

    enet_packet_resize(pkt, 1 + sizeof(seq) + (size_t)ct_len);
    enet_peer_send(peer, channel, pkt);
    return 0;
}

static int decrypt_packet(
    SessionContext *ctx,
    uint8_t msg_type,
    const uint8_t *payload,
    size_t len,
    uint8_t *out_pt) {

    if (!ctx || !ctx->keys_derived || !payload || !out_pt) return -1;
    if (len < sizeof(uint64_t) + crypto_aead_chacha20poly1305_ietf_ABYTES) return -1;

    uint64_t seq = 0;
    memcpy(&seq, payload, sizeof(seq));
    if (seq <= ctx->rx_nonce) return -1;

    uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {0};
    memcpy(nonce, &seq, sizeof(seq));

    unsigned long long pt_len = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(
            out_pt, &pt_len, NULL,
            payload + sizeof(seq), len - sizeof(seq),
            &msg_type, 1, nonce, ctx->rx_key) != 0) {
        return -1;
    }

    ctx->rx_nonce = seq;
    return (int)pt_len;
}

static void free_session(
    SessionContext *ctx) {

    if (!ctx) return;
    if (ctx->kem_sk) {
        size_t sk_len = ctx->kem_sk_len ? ctx->kem_sk_len : (ctx->kem ? ctx->kem->length_secret_key : 0);
        if (sk_len > 0) OQS_MEM_cleanse(ctx->kem_sk, sk_len);
        free(ctx->kem_sk);
        ctx->kem_sk = NULL;
    }
    free(ctx->kem_pk);
    ctx->kem_pk = NULL;
    free(ctx->transcript);
    ctx->transcript = NULL;
    if (ctx->kem) {
        OQS_KEM_free(ctx->kem);
        ctx->kem = NULL;
    }
    OQS_MEM_cleanse(ctx->tx_key, sizeof(ctx->tx_key));
    OQS_MEM_cleanse(ctx->rx_key, sizeof(ctx->rx_key));
    free(ctx);
}

static void tune_peer(
    ENetPeer *peer) {

    if (!peer) return;
    peer->mtu = 1200;
    peer->windowSize = 262144;
    enet_peer_throttle_configure(peer, 1000, 1, 1);
    enet_peer_timeout(peer, 64, 10000, 45000);
}

/** Initiating a PQC Handshake as an Initiator */
static void start_initiator_handshake(
    ENetPeer *peer,
    SessionContext *ctx) {

    if (!peer || !ctx) return;
    ctx->kem = OQS_KEM_new(PQC_KEM_ALG);
    if (!ctx->kem) return;

    ctx->kem_pk = malloc(ctx->kem->length_public_key);
    ctx->kem_sk = malloc(ctx->kem->length_secret_key);
    ctx->kem_sk_len = ctx->kem->length_secret_key;

    if (!ctx->kem_pk || !ctx->kem_sk) {
        free_session(ctx);
        return;
    }

    if (OQS_KEM_keypair(ctx->kem, ctx->kem_pk, ctx->kem_sk) == OQS_SUCCESS) {
        send_raw_msg(peer, MSG_CLIENT_HELLO, ctx->kem_pk, ctx->kem->length_public_key);
        printf("[HANDSHAKE] Sent MSG_CLIENT_HELLO (%zu bytes)...\n", ctx->kem->length_public_key);
    }
}

/** Entry point */
int main(
    int argc,
    char **argv) {

    if (sodium_init() < 0 || enet_initialize() != 0) return 1;

    if (argc == 3 && strcmp(argv[1], "--keygen") == 0) {
        int res = cmd_keygen(argv[2]);
        enet_deinitialize();
        return res;
    }

    uint16_t bind_port = 0;
    uint16_t listen_tcp_port = 0;
    char *peer_arg = NULL, *key_path = NULL, *trust_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            if (!parse_port(argv[++i], &bind_port)) {
                fprintf(stderr, "Invalid --bind port.\n");
                enet_deinitialize();
                return 1;
            }
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            peer_arg = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_path = argv[++i];
        } else if (strcmp(argv[i], "--trust") == 0 && i + 1 < argc) {
            trust_path = argv[++i];
        } else if (strcmp(argv[i], "--listen-tcp") == 0 && i + 1 < argc) {
            if (!parse_port(argv[++i], &listen_tcp_port)) {
                fprintf(stderr, "Invalid --listen-tcp port.\n");
                enet_deinitialize();
                return 1;
            }
        }
    }

    if (!bind_port || !peer_arg || !key_path || !trust_path) {
        fprintf(stderr, "Using:\n"
                        "  %s --keygen <prefix>\n"
                        "  %s --bind <port> --peer <ip:port> --key <my.key> --trust <peer.pub> [--listen-tcp <port>]\n",
                argv[0], argv[0]);
        enet_deinitialize();
        return 1;
    }

    /** Separating the IP and port of the remote peer */
    char remote_ip[128] = {0};
    uint16_t remote_port = 0;
    char *colon = strchr(peer_arg, ':');
    if (!colon || (size_t)(colon - peer_arg) == 0 || (size_t)(colon - peer_arg) >= sizeof(remote_ip)) {
        fprintf(stderr, "Invalid format for --peer (expected ip:port).\n");
        enet_deinitialize();
        return 1;
    }
    memcpy(remote_ip, peer_arg, (size_t)(colon - peer_arg));
    remote_ip[colon - peer_arg] = '\0';
    if (!parse_port(colon + 1, &remote_port)) {
        fprintf(stderr, "Invalid port in --peer.\n");
        enet_deinitialize();
        return 1;
    }

    /** Loading the ML-DSA-65 keys */
    OQS_SIG *sig = OQS_SIG_new(PQC_SIG_ALG);
    if (!sig) {
        fprintf(stderr, "Failed to initialize ML-DSA-65.\n");
        enet_deinitialize();
        return 1;
    }

    size_t total_sk_len = sig->length_secret_key + sig->length_public_key;
    uint8_t *my_combined_sk = malloc(total_sk_len);
    uint8_t *trusted_peer_pk = malloc(sig->length_public_key);
    if (!my_combined_sk || !trusted_peer_pk) {
        fprintf(stderr, "Memory allocation failed.\n");
        free(my_combined_sk);
        free(trusted_peer_pk);
        OQS_SIG_free(sig);
        enet_deinitialize();
        return 1;
    }

    if (!load_file(key_path, my_combined_sk, total_sk_len) ||
        !load_file(trust_path, trusted_peer_pk, sig->length_public_key)) {
        fprintf(stderr, "Error loading keys.\n");
        OQS_MEM_cleanse(my_combined_sk, total_sk_len);
        free(my_combined_sk);
        free(trusted_peer_pk);
        OQS_SIG_free(sig);
        enet_deinitialize();
        return 1;
    }

    uint8_t *my_sk = my_combined_sk;
    uint8_t *my_pk = my_combined_sk + sig->length_secret_key;

    /** TIE-BREAKING: Calculating footprints and determining the role */
    uint8_t my_id[PEER_ID_LEN], remote_id[PEER_ID_LEN];
    crypto_generichash(my_id, PEER_ID_LEN, my_pk, sig->length_public_key, NULL, 0);
    crypto_generichash(remote_id, PEER_ID_LEN, trusted_peer_pk, sig->length_public_key, NULL, 0);

    int cmp = memcmp(my_id, remote_id, PEER_ID_LEN);
    if (cmp == 0) {
        fprintf(stderr, "Error: The own key and the trusted key match!\n");
        OQS_MEM_cleanse(my_combined_sk, total_sk_len);
        free(my_combined_sk);
        free(trusted_peer_pk);
        OQS_SIG_free(sig);
        enet_deinitialize();
        return 1;
    }

    int is_initiator = (cmp > 0);
    printf("[P2P] Role according to Tie-Breaking: %s (v%d.%d)\n",
           is_initiator ? "INITIATOR (Client)" : "RESPONDER (Server)",
           PQC_PEER_VERSION_MAJOR, PQC_PEER_VERSION_MINOR);

    int tcp_listen_fd = -1;
    int tcp_client_fd = -1;
    if (listen_tcp_port > 0) {
        tcp_listen_fd = create_tcp_listener(listen_tcp_port);
        if (tcp_listen_fd < 0) {
            fprintf(stderr, "Failed to listen on TCP 127.0.0.1:%u.\n", listen_tcp_port);
            OQS_MEM_cleanse(my_combined_sk, total_sk_len);
            free(my_combined_sk);
            free(trusted_peer_pk);
            OQS_SIG_free(sig);
            enet_deinitialize();
            return 1;
        }
        printf("[TCP] Forwarding TCP 127.0.0.1:%u <-> stdin/stdout tunnel\n", listen_tcp_port);
    }

    /** Creating a symmetric ENet host (listens on bind_port and can initiate connections) */
    ENetAddress bind_addr = { .host = ENET_HOST_ANY, .port = bind_port };
    ENetHost *host = enet_host_create(&bind_addr, 4, CHAN_COUNT, 0, 0);
    if (!host) {
        fprintf(stderr, "Failed to open UDP port %u.\n", bind_port);
        if (tcp_client_fd >= 0) close(tcp_client_fd);
        if (tcp_listen_fd >= 0) close(tcp_listen_fd);
        OQS_MEM_cleanse(my_combined_sk, total_sk_len);
        free(my_combined_sk);
        free(trusted_peer_pk);
        OQS_SIG_free(sig);
        enet_deinitialize();
        return 1;
    }

    host->maximumPacketSize = MAX_PACKET_SIZE;
    enet_socket_set_option(host->socket, ENET_SOCKOPT_RCVBUF, 2 * 1024 * 1024);
    enet_socket_set_option(host->socket, ENET_SOCKOPT_SNDBUF, 2 * 1024 * 1024);

    ENetAddress target_addr;
    if (enet_address_set_host(&target_addr, remote_ip) != 0) {
        fprintf(stderr, "Failed to resolve peer address '%s'.\n", remote_ip);
        enet_host_destroy(host);
        if (tcp_client_fd >= 0) close(tcp_client_fd);
        if (tcp_listen_fd >= 0) close(tcp_listen_fd);
        OQS_MEM_cleanse(my_combined_sk, total_sk_len);
        free(my_combined_sk);
        free(trusted_peer_pk);
        OQS_SIG_free(sig);
        enet_deinitialize();
        return 1;
    }
    target_addr.port = remote_port;

    ENetPeer *active_peer = NULL;
    ENetPeer *outbound_peer = NULL;
    uint32_t last_reconnect_ms = 0;

    printf("[P2P] Listening on UDP:%u, looking for peer %s:%u...\n",
           bind_port, remote_ip, remote_port);

    ENetEvent event;
    while (1) {
        fd_set readfds;
        FD_ZERO(&readfds);
        int max_fd = STDIN_FILENO;
        FD_SET(STDIN_FILENO, &readfds);

        if (tcp_listen_fd >= 0) {
            FD_SET(tcp_listen_fd, &readfds);
            if (tcp_listen_fd > max_fd) max_fd = tcp_listen_fd;
        }
        if (tcp_client_fd >= 0) {
            FD_SET(tcp_client_fd, &readfds);
            if (tcp_client_fd > max_fd) max_fd = tcp_client_fd;
        }

        struct timeval tv = { .tv_sec = 0, .tv_usec = 0 };
        if (select(max_fd + 1, &readfds, NULL, NULL, &tv) > 0) {
            if (tcp_listen_fd >= 0 && FD_ISSET(tcp_listen_fd, &readfds)) {
                int accepted = accept(tcp_listen_fd, NULL, NULL);
                if (accepted >= 0) {
                    set_nonblocking(accepted);
                    if (tcp_client_fd >= 0) {
                        close(tcp_client_fd);
                    }
                    tcp_client_fd = accepted;
                    printf("[TCP] Client connected on port %u.\n", listen_tcp_port);
                }
            }

            if (tcp_client_fd >= 0 && FD_ISSET(tcp_client_fd, &readfds)) {
                uint8_t tcp_buf[TCP_CHUNK_SIZE];
                ssize_t n = recv(tcp_client_fd, tcp_buf, sizeof(tcp_buf), 0);
                if (n > 0) {
                    write_all_stdout(tcp_buf, (size_t)n);
                    if (active_peer && active_peer->data) {
                        SessionContext *ctx = (SessionContext *)active_peer->data;
                        if (ctx->authenticated) {
                            send_encrypted_packet(active_peer, ctx, CHAN_DATA_REL,
                                MSG_ENCRYPTED_DATA, (uint8_t *)tcp_buf, (size_t)n);
                        }
                    }
                } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    close(tcp_client_fd);
                    tcp_client_fd = -1;
                    printf("[TCP] Client disconnected.\n");
                }
            }

            if (FD_ISSET(STDIN_FILENO, &readfds)) {
                if (tcp_listen_fd > 0) {
                    uint8_t in_buf[TCP_CHUNK_SIZE];
                    ssize_t n = read(STDIN_FILENO, in_buf, sizeof(in_buf));
                    if (n > 0 && tcp_client_fd >= 0) {
                        write_all_fd(&tcp_client_fd, in_buf, (size_t)n);
                    }
                } else {
                    char line[BUFSIZ];
                    if (fgets(line, sizeof(line), stdin)) {
                        size_t len = strlen(line);
                        if (len > 0 && line[len - 1] == '\n') line[--len] = '\0';
                        if (len > 0 && active_peer && active_peer->data) {
                            SessionContext *ctx = (SessionContext *)active_peer->data;
                            if (ctx->authenticated) {
                                send_encrypted_packet(active_peer, ctx, CHAN_DATA_REL,
                                                      MSG_ENCRYPTED_DATA, (uint8_t *)line, len);
                            } else {
                                printf("[INFO] Wait for PQC authentication to complete...\n");
                            }
                        }
                    }
                }
            }
        }

        uint32_t now = enet_time_get();

        /** Clean up disconnected outbound_peer handle */
        if (outbound_peer && outbound_peer->state == ENET_PEER_STATE_DISCONNECTED) {
            if (outbound_peer->data) {
                free_session((SessionContext *)outbound_peer->data);
                outbound_peer->data = NULL;
            }
            if (outbound_peer == active_peer) {
                active_peer = NULL;
            }
            outbound_peer = NULL;
        }

        /** Periodic attempt to reconnect if there is no active or pending connection */
        if (is_initiator && !active_peer && !outbound_peer) {
            if (last_reconnect_ms == 0 || ENET_TIME_DIFFERENCE(now, last_reconnect_ms) >= 2000) {
                outbound_peer = enet_host_connect(host, &target_addr, CHAN_COUNT, 0);
                if (outbound_peer) {
                    enet_host_flush(host);
                }
                last_reconnect_ms = now;
            }
        }

        /** Handshake timeout check */
        if (active_peer && active_peer->data) {
            SessionContext *ctx = (SessionContext *)active_peer->data;
            if (!ctx->authenticated &&
                ENET_TIME_DIFFERENCE(now, ctx->connect_time_ms) > HANDSHAKE_TIMEOUT_MS) {
                fprintf(stderr, "[TIMEOUT] PQC Handshake did not complete in time. Restarting...\n");
                free_session(ctx);
                active_peer->data = NULL;
                enet_peer_reset(active_peer);
                if (outbound_peer == active_peer) outbound_peer = NULL;
                active_peer = NULL;
                last_reconnect_ms = now;
            }
        }

        /** Handling of network events (5 ms cycle for low latency) */
        errno = 0;
        while (enet_host_service(host, &event, 5) > 0) {
            if (event.type == ENET_EVENT_TYPE_CONNECT) {
                int is_outbound = (event.peer == outbound_peer);
                if (event.peer->address.host != target_addr.host ||
                    (is_outbound && event.peer->address.port != target_addr.port)) {
                    fprintf(stderr, "[NETWORK] Rejecting unexpected peer.\n");
                    enet_peer_reset(event.peer);
                    if (is_outbound) outbound_peer = NULL;
                    continue;
                }

                if (active_peer && active_peer != event.peer) {
                    fprintf(stderr, "[NETWORK] Rejecting duplicate connection.\n");
                    enet_peer_reset(event.peer);
                    if (is_outbound) outbound_peer = NULL;
                    continue;
                }

                active_peer = event.peer;
                if (is_outbound) {
                    outbound_peer = NULL;
                }

                tune_peer(active_peer);

                SessionContext *ctx = calloc(1, sizeof(*ctx));
                if (!ctx) {
                    enet_peer_reset(active_peer);
                    active_peer = NULL;
                    continue;
                }

                ctx->connect_time_ms = enet_time_get();
                active_peer->data = ctx;

                printf("[NETWORK] UDP connection established!\n");

                if (is_initiator) {
                    start_initiator_handshake(active_peer, ctx);
                }
            } else if (event.type == ENET_EVENT_TYPE_RECEIVE) {
                SessionContext *ctx = (SessionContext *)event.peer->data;
                if (ctx && event.packet && event.packet->dataLength >= 1) {
                    uint8_t msg_type = event.packet->data[0];
                    const uint8_t *payload = event.packet->data + 1;
                    size_t payload_len = event.packet->dataLength - 1;

                    /** RESPONDER: Receiving MSG_CLIENT_HELLO */
                    if (msg_type == MSG_CLIENT_HELLO && !is_initiator && !ctx->keys_derived) {
                        OQS_KEM *kem = OQS_KEM_new(PQC_KEM_ALG);
                        if (kem && payload_len == kem->length_public_key) {
                            uint8_t *ct = malloc(kem->length_ciphertext);
                            uint8_t *ss = malloc(kem->length_shared_secret);
                            if (ct && ss && OQS_KEM_encaps(kem, ct, ss, payload) == OQS_SUCCESS) {
                                size_t s_trans_len = kem->length_public_key + kem->length_ciphertext;
                                uint8_t *s_trans = malloc(s_trans_len);
                                uint8_t *s_sig = malloc(sig->length_signature);
                                size_t hello_len = kem->length_ciphertext + sig->length_signature;
                                uint8_t *hello_buf = malloc(hello_len);

                                if (s_trans && s_sig && hello_buf) {
                                    memcpy(s_trans, payload, kem->length_public_key);
                                    memcpy(s_trans + kem->length_public_key, ct, kem->length_ciphertext);

                                    size_t s_sig_len = 0;
                                    if (OQS_SIG_sign(sig, s_sig, &s_sig_len, s_trans, s_trans_len, my_sk) == OQS_SUCCESS) {
                                        free(ctx->transcript);
                                        ctx->transcript_len = s_trans_len + s_sig_len;
                                        ctx->transcript = malloc(ctx->transcript_len);
                                        if (ctx->transcript) {
                                            memcpy(ctx->transcript, s_trans, s_trans_len);
                                            memcpy(ctx->transcript + s_trans_len, s_sig, s_sig_len);

                                            size_t actual_hello_len = kem->length_ciphertext + s_sig_len;
                                            memcpy(hello_buf, ct, kem->length_ciphertext);
                                            memcpy(hello_buf + kem->length_ciphertext, s_sig, s_sig_len);

                                            derive_session_keys(ctx, ss, kem->length_shared_secret, 1);
                                            send_raw_msg(event.peer, MSG_SERVER_HELLO, hello_buf, actual_hello_len);
                                        }
                                    }
                                }
                                free(s_trans);
                                free(s_sig);
                                free(hello_buf);
                            }
                            if (ss) OQS_MEM_cleanse(ss, kem->length_shared_secret);
                            free(ct);
                            free(ss);
                        }
                        if (kem) OQS_KEM_free(kem);
                    }
                    /** INITIATOR: Receiving MSG_SERVER_HELLO */
                    else if (msg_type == MSG_SERVER_HELLO && is_initiator && !ctx->keys_derived && ctx->kem) {
                        size_t ct_len = ctx->kem->length_ciphertext;
                        if (payload_len > ct_len) {
                            const uint8_t *ct = payload;
                            const uint8_t *r_sig = payload + ct_len;
                            size_t r_sig_len = payload_len - ct_len;
                            size_t s_trans_len = ctx->kem->length_public_key + ct_len;
                            uint8_t *s_trans = malloc(s_trans_len);

                            if (s_trans) {
                                memcpy(s_trans, ctx->kem_pk, ctx->kem->length_public_key);
                                memcpy(s_trans + ctx->kem->length_public_key, ct, ct_len);

                                if (OQS_SIG_verify(sig, s_trans, s_trans_len, r_sig, r_sig_len, trusted_peer_pk) == OQS_SUCCESS) {
                                    size_t ss_len = ctx->kem->length_shared_secret;
                                    uint8_t *ss = malloc(ss_len);
                                    if (ss && OQS_KEM_decaps(ctx->kem, ss, ct, ctx->kem_sk) == OQS_SUCCESS) {
                                        derive_session_keys(ctx, ss, ss_len, 0);

                                        size_t full_len = s_trans_len + r_sig_len;
                                        uint8_t *full_trans = malloc(full_len);
                                        uint8_t *i_sig = malloc(sig->length_signature);
                                        size_t i_sig_len = 0;

                                        if (full_trans && i_sig) {
                                            memcpy(full_trans, s_trans, s_trans_len);
                                            memcpy(full_trans + s_trans_len, r_sig, r_sig_len);
                                            if (OQS_SIG_sign(sig, i_sig, &i_sig_len, full_trans, full_len, my_sk) == OQS_SUCCESS) {
                                                send_encrypted_packet(event.peer, ctx, CHAN_CONTROL,
                                                                      MSG_CLIENT_AUTH, i_sig, i_sig_len);
                                                ctx->authenticated = 1;
                                                printf("[SECURITY] Mutual PQC authentication is SUCCESSFUL! You may proceed to write:\n");
                                            }
                                        }

                                        free(full_trans);
                                        if (i_sig) {
                                            OQS_MEM_cleanse(i_sig, sig->length_signature);
                                            free(i_sig);
                                        }

                                        OQS_MEM_cleanse(ctx->kem_sk, ctx->kem_sk_len);
                                        free(ctx->kem_sk);
                                        ctx->kem_sk = NULL;
                                        ctx->kem_sk_len = 0;

                                        free(ctx->kem_pk);
                                        ctx->kem_pk = NULL;

                                        OQS_KEM_free(ctx->kem);
                                        ctx->kem = NULL;
                                    } else {
                                        fprintf(stderr, "[CRITICAL] ML-KEM decapsulation failed!\n");
                                        free_session(ctx);
                                        event.peer->data = NULL;
                                        enet_peer_reset(event.peer);
                                        if (outbound_peer == event.peer) outbound_peer = NULL;
                                        if (active_peer == event.peer) active_peer = NULL;
                                    }

                                    if (ss) {
                                        OQS_MEM_cleanse(ss, ss_len);
                                        free(ss);
                                    }
                                } else {
                                    fprintf(stderr, "[CRITICAL] Invalid ML-DSA-65 signature from the remote peer!\n");
                                    free_session(ctx);
                                    event.peer->data = NULL;
                                    enet_peer_reset(event.peer);
                                    if (outbound_peer == event.peer) outbound_peer = NULL;
                                    if (active_peer == event.peer) active_peer = NULL;
                                }
                                free(s_trans);
                            }
                        }
                    }
                    /** RESPONDER: Receiving encrypted MSG_CLIENT_AUTH */
                    else if (msg_type == MSG_CLIENT_AUTH && !is_initiator && ctx->keys_derived && !ctx->authenticated) {
                        uint8_t *i_sig = malloc(payload_len);
                        if (i_sig) {
                            int sig_len = decrypt_packet(ctx, msg_type, payload, payload_len, i_sig);
                            if (sig_len > 0 && ctx->transcript &&
                                OQS_SIG_verify(sig, ctx->transcript, ctx->transcript_len,
                                               i_sig, (size_t)sig_len, trusted_peer_pk) == OQS_SUCCESS) {
                                ctx->authenticated = 1;
                                free(ctx->transcript);
                                ctx->transcript = NULL;
                                ctx->transcript_len = 0;
                                printf("[SECURITY] Mutual PQC authentication is SUCCESSFUL! You may proceed to write:\n");
                            } else {
                                fprintf(stderr, "[CRITICAL] The remote peer failed to authenticate!\n");
                                free_session(ctx);
                                event.peer->data = NULL;
                                enet_peer_reset(event.peer);
                                if (outbound_peer == event.peer) outbound_peer = NULL;
                                if (active_peer == event.peer) active_peer = NULL;
                            }
                            free(i_sig);
                        }
                    }
                    /** TWO-WAY: Receiving encrypted data */
                    else if (msg_type == MSG_ENCRYPTED_DATA && ctx->authenticated) {
                        uint8_t *pt = malloc(payload_len > 0 ? payload_len : 1);
                        if (pt) {
                            int pt_len = decrypt_packet(ctx, msg_type, payload, payload_len, pt);
                            if (pt_len >= 0) {
                                printf("\r[Peer]: %.*s\n", pt_len, pt);
                                fflush(stdout);
                                if (tcp_client_fd >= 0) {
                                    write_all_fd(&tcp_client_fd, pt, (size_t)pt_len);
                                }
                            }
                            free(pt);
                        }
                    }
                }
                if (event.packet) {
                    enet_packet_destroy(event.packet);
                }
            } else if (event.type == ENET_EVENT_TYPE_DISCONNECT) {
                if (event.peer->data) {
                    free_session((SessionContext *)event.peer->data);
                    event.peer->data = NULL;
                }
                if (event.peer == active_peer) {
                    printf("[NETWORK] Connection to the peer was lost. Attempting to reconnect...\n");
                    active_peer = NULL;
                    last_reconnect_ms = enet_time_get();
                }
                if (event.peer == outbound_peer) {
                    outbound_peer = NULL;
                }
            }
        }
    }

    if (tcp_client_fd >= 0) close(tcp_client_fd);
    if (tcp_listen_fd >= 0) close(tcp_listen_fd);
    OQS_MEM_cleanse(my_combined_sk, total_sk_len);
    free(my_combined_sk);
    free(trusted_peer_pk);
    OQS_SIG_free(sig);
    enet_host_destroy(host);
    enet_deinitialize();
    return 0;
}

