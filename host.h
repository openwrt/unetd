// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2022 Felix Fietkau <nbd@nbd.name>
 */
#ifndef __UNETD_HOST_H
#define __UNETD_HOST_H

#include "chacha20.h"
#include "pex-pqc.h"
#include "sntrup761.h"

enum peer_endpoint_type {
	ENDPOINT_TYPE_STATIC,
	ENDPOINT_TYPE_PEX,
	ENDPOINT_TYPE_ENDPOINT_NOTIFY,
	ENDPOINT_TYPE_ENDPOINT_PORT_NOTIFY,
	__ENDPOINT_TYPE_MAX,
};

enum network_peer_pqc {
	PQC_OFF,
	PQC_STRICT,
	PQC_PENDING,
	PQC_ACTIVE,
};

struct network_peer {
	struct vlist_node node;
	uint8_t key[CURVE25519_KEY_SIZE];

	uint8_t pqc_pub[SNTRUP761_PUB_SIZE];
	bool has_pqc_pub;
	enum network_peer_pqc pqc;
	uint8_t announced_pqc_pub[SNTRUP761_PUB_SIZE];
	bool has_announced_pqc_pub;
	uint8_t psk[CHACHA20_KEY_SIZE];
	struct pex_pqc_ctx kex_ctx;

	union network_addr local_addr;
	const char *endpoint;
	struct blob_attr *ipaddr;
	struct blob_attr *subnet;
	struct blob_attr *meta;
	int port;
	int pex_port;
	bool dynamic;
	bool indirect;
	bool gateway_dirty;

	struct {
		int connect_attempt;
		bool connected;
		bool handshake;
		bool has_rx_bytes;
		bool has_local_ep_addr;
		union network_addr local_ep_addr;
		union network_endpoint endpoint;

		uint8_t next_endpoint_idx;
		union network_endpoint next_endpoint[__ENDPOINT_TYPE_MAX];
		uint64_t last_ep_update;

		uint64_t rx_bytes, tx_bytes;
		uint64_t last_handshake;
		uint64_t last_request;
		uint64_t last_query_sent;
		uint64_t last_psk_handshake;
		uint64_t last_pqc_init_time;
		union network_endpoint pqc_addr;
		uint64_t pqc_attempt_time;
		uint64_t pqc_next_attempt;
		uint64_t pqc_connected_time;
		uint64_t pqc_request_time;
		unsigned int pqc_backoff;

		int ping_wait;
		int last_handshake_diff;
		int idle;
		int num_net_queries;
	} state;
};

struct network_dynamic_peer {
	struct list_head list;

	struct network_peer peer;
};

struct network_host {
	struct avl_node node;

	const char *gateway;
	struct network_peer peer;
};

struct network_group {
	struct avl_node node;
	const char *name;

	int n_members;
	struct network_host **members;
};

static inline const char *network_host_name(struct network_host *host)
{
	if (!host)
		return "(none)";

	return host->node.key;
}

static inline bool network_host_is_peer(struct network_host *host)
{
	return !!host->peer.node.avl.key;
}

static inline const char *network_peer_name(struct network_peer *peer)
{
	struct network_host *host;

	if (!peer || peer->dynamic)
		return "(none)";

	host = container_of(peer, struct network_host, peer);
	return network_host_name(host);
}


static inline bool
network_is_gateway(struct network *net, const char *name)
{
	char **gw;

	if (!net->net_config.gateways || !name)
		return false;

	for (gw = net->net_config.gateways; *gw; gw++)
		if (!strcmp(*gw, name))
			return true;

	return false;
}

static inline unsigned int
network_host_non_gateway_rank(struct network *net, struct network_host *host)
{
	struct network_host *cur;
	unsigned int rank = 0;

	if (!host)
		return 0;

	/* rank among the non-gateway hosts (avl order = name order) */
	avl_for_each_element(&net->hosts, cur, node) {
		if (network_is_gateway(net, network_host_name(cur)))
			continue;
		if (cur == host)
			break;
		rank++;
	}

	return rank;
}

/*
 * Pick the gateway that relays a non-gateway host's traffic. The non-gateway
 * hosts are spread evenly over the gateway list (round-robin in name order),
 * so every gateway carries about the same share of the relayed addresses and
 * no address is advertised through more than one gateway.
 *
 * Both ends of a (local host, remote host) pair must pick the same gateway,
 * so the index is the sum of the ranks of both hosts. The sum is symmetric,
 * making it identical regardless of which end computes it. Only gateway names
 * present in net->hosts are counted and selected.
 */
static inline const char *
network_host_assigned_gateway(struct network *net, struct network_host *host)
{
	struct network_host *cur;
	unsigned int idx, count = 0;
	char **gw;

	if (!net->net_config.gateways || !host || !net->net_config.local_host)
		return NULL;

	idx = network_host_non_gateway_rank(net, host) +
	      network_host_non_gateway_rank(net, net->net_config.local_host);

	for (gw = net->net_config.gateways; *gw; gw++)
		if (avl_find_element(&net->hosts, *gw, cur, node))
			count++;

	if (!count)
		return NULL;

	idx %= count;

	for (gw = net->net_config.gateways; *gw; gw++) {
		if (!avl_find_element(&net->hosts, *gw, cur, node))
			continue;
		if (!idx)
			return *gw;
		idx--;
	}

	return NULL;
}

static inline bool
network_host_uses_peer_route(struct network_host *host, struct network *net,
			    struct network_peer *peer)
{
	struct network_host *peer_host = container_of(peer, struct network_host, peer);

	if (host == peer_host || host == net->net_config.local_host)
		return false;

	if (net->net_config.local_host &&
	    net->net_config.local_host->gateway &&
	    !strcmp(net->net_config.local_host->gateway, network_peer_name(peer)))
		return true;

	if (!host->gateway) {
		const char *assigned;

		if (!net->net_config.gateways)
			return false;

		/*
		 * In "none" mode no relayed addresses are advertised at all:
		 * non-gateway hosts reach only the gateways, never each other.
		 */
		if (net->net_config.gateway_mode == NETWORK_GATEWAY_MODE_NONE)
			return false;

		/*
		 * With a global gateway list, a non-gateway host reaches every
		 * other non-gateway host through a single gateway, assigned so
		 * that the relayed addresses are spread evenly over the gateway
		 * list. Gateways, and a local host that is itself a gateway, are
		 * always connected directly, so their subnets are never routed
		 * via a peer.
		 */
		if (network_is_gateway(net, network_host_name(net->net_config.local_host)) ||
		    network_is_gateway(net, network_host_name(host)))
			return false;

		assigned = network_host_assigned_gateway(net, host);

		return assigned && !strcmp(assigned, network_peer_name(peer));
	}

	return !strcmp(host->gateway, network_peer_name(peer));
}

#define for_each_routed_host(cur_host, net, peer)			\
	avl_for_each_element(&(net)->hosts, cur_host, node)		\
		if (network_host_uses_peer_route(cur_host, net, peer))


void network_hosts_update_start(struct network *net);
void network_hosts_update_done(struct network *net);
void network_hosts_add(struct network *net, struct blob_attr *hosts);
void network_hosts_reload_dynamic_peers(struct network *net);

void network_hosts_init(struct network *net);
void network_hosts_free(struct network *net);

#endif
