// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2022 Felix Fietkau <nbd@nbd.name>
 */
#include "unetd.h"

static const struct wg_ops *wg_get_ops(struct network *net)
{
	if (wg_user_ops.check(net))
		return &wg_user_ops;

#ifdef linux
	return &wg_linux_ops;
#else
	return NULL;
#endif
}

int wg_init_network(struct network *net)
{
	net->wg.ops = wg_get_ops(net);

	if (!net->wg.ops)
		return -1;

	return net->wg.ops->init(net);
}

void wg_cleanup_network(struct network *net)
{
	if (net->wg.ops)
		net->wg.ops->cleanup(net);
}

const uint8_t *wg_peer_psk(struct network_peer *peer)
{
	static const uint8_t no_psk[WG_KEY_LEN];

	switch (peer->pqc) {
	case PQC_STRICT:
	case PQC_ACTIVE:
		return peer->psk;
	default:
		return no_psk;
	}
}

static void
wg_peer_set_connected(struct network *net, struct network_peer *peer, bool val)
{
	if (peer->state.connected == val)
		return;

	peer->state.connected = val;
	/*
	 * A connection state change means the current endpoint either just
	 * proved to work or stopped working; refresh the timestamp so the
	 * connect timer gives it a full retry window before rotating to the
	 * next candidate.
	 */
	peer->state.last_ep_update = unet_gettime();
	network_services_peer_update(net, peer);
}

int wg_peer_refresh(struct network *net)
{
	struct network_peer *peer;

	vlist_for_each_element(&net->peers, peer, node) {
		if (peer->indirect)
			continue;

		peer->state.handshake = false;
		peer->state.idle++;
		if (peer->state.ping_wait > 0)
			peer->state.ping_wait--;
		if (peer->state.idle >= 2 * net->net_config.keepalive)
			wg_peer_set_connected(net, peer, false);
		if (peer->state.idle > net->net_config.keepalive)
			network_pex_event(net, peer, PEX_EV_PING);
	}

	return net->wg.ops->peer_refresh(net);
}

struct network_peer *wg_peer_update_start(struct network *net, const uint8_t *key)
{
	struct network_peer *peer;

	peer = vlist_find(&net->peers, key, peer, node);
	if (!peer || peer->indirect)
		return NULL;

	return peer;
}

void wg_peer_update_done(struct network *net, struct network_peer *peer)
{
	if (!peer->state.handshake)
		return;

	peer->state.handshake = false;
	network_pex_event(net, peer, PEX_EV_HANDSHAKE);
}

void wg_peer_set_last_handshake(struct network *net, struct network_peer *peer,
				uint64_t now, uint64_t sec)
{
	peer->state.last_handshake_diff = now - sec;
	if (sec == peer->state.last_handshake)
		return;

	peer->state.handshake = true;
	peer->state.last_handshake = sec;
	sec = now - sec;
	if (sec <= net->net_config.keepalive) {
		if (peer->state.idle > sec)
			peer->state.idle = sec;
		peer->state.last_ep_update = unet_gettime();
		wg_peer_set_connected(net, peer, true);
	}
}

void wg_peer_set_rx_bytes(struct network *net, struct network_peer *peer,
			  uint64_t bytes)
{
	int64_t diff = bytes - peer->state.rx_bytes;
	bool first = !peer->state.has_rx_bytes;

	peer->state.has_rx_bytes = true;
	peer->state.rx_bytes = bytes;
	if (first)
		return;

	if (diff > 0) {
		peer->state.idle = 0;
		peer->state.last_ep_update = unet_gettime();
		wg_peer_set_connected(net, peer, true);
	}
}

void wg_peer_set_tx_bytes(struct network *net, struct network_peer *peer,
			  uint64_t bytes)
{
	peer->state.tx_bytes = bytes;
}

void wg_peer_set_endpoint(struct network *net, struct network_peer *peer,
			  void *data, size_t len)
{
	if (len > sizeof(peer->state.endpoint))
		return;

	if (!memcmp(&peer->state.endpoint, data, len))
		return;

	memset(&peer->state.endpoint, 0, sizeof(peer->state.endpoint));
	memcpy(&peer->state.endpoint, data, len);
	peer->state.last_ep_update = unet_gettime();
	network_pex_event(net, peer, PEX_EV_ENDPOINT_CHANGE);
}
