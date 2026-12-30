#include <enet/enet.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <stdint.h>

typedef struct {
    int event_type;      /* 0=none, 1=connect, 2=disconnect, 3=receive */
    uint8_t channel_id;
    uint32_t data;
    const uint8_t *packet_data;
    size_t packet_len;
    ENetPeer *peer;
    ENetPacket *packet;
} ml_enet_event_t;

int ml_enet_init(void) {
    return enet_initialize();
}

void ml_enet_deinit(void) {
    enet_deinitialize();
}

ENetHost *ml_enet_server_create(uint16_t port) {
    ENetAddress addr;
    struct sockaddr_in sin;
    memset(&addr, 0, sizeof(addr));
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons(port);
    memcpy(&addr.address, &sin, sizeof(sin));
    addr.addressLength = sizeof(sin);
    return enet_host_create(AF_INET, &addr, 4, 8, 0, 0);
}

void ml_enet_host_destroy(ENetHost *host) {
    if (host) {
        enet_host_destroy(host);
    }
}

int ml_enet_service(ENetHost *host, uint32_t timeout_ms, ml_enet_event_t *out) {
    ENetEvent ev;
    memset(out, 0, sizeof(*out));
    int rc = enet_host_service(host, &ev, timeout_ms);
    if (rc <= 0) {
        return rc;
    }
    out->event_type = (int)ev.type;
    out->channel_id = ev.channelID;
    out->data = ev.data;
    out->peer = ev.peer;
    out->packet = ev.packet;
    if (ev.packet) {
        out->packet_data = ev.packet->data;
        out->packet_len = ev.packet->dataLength;
    }
    return 1;
}

void ml_enet_packet_destroy(ENetPacket *pkt) {
    if (pkt) {
        enet_packet_destroy(pkt);
    }
}

int ml_enet_send(ENetHost *host, ENetPeer *peer, uint8_t channel, const uint8_t *data, size_t len, int reliable) {
    if (!host || !peer) {
        return -1;
    }
    uint32_t flags = reliable ? ENET_PACKET_FLAG_RELIABLE : 0;
    ENetPacket *pkt = enet_packet_create(data, len, flags);
    if (!pkt) {
        return -1;
    }
    int rc = enet_peer_send(peer, channel, pkt);
    if (rc == 0) {
        enet_host_flush(host);
    } else {
        enet_packet_destroy(pkt);
    }
    return rc;
}

void ml_enet_peer_disconnect(ENetPeer *peer) {
    if (peer) {
        enet_peer_disconnect_now(peer, 0);
    }
}
