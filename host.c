// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2022 Felix Fietkau <nbd@nbd.name>
 */
#include <libubox/avl-cmp.h>
#include <libubox/blobmsg_json.h>
#include <libubox/utils.h>
#include <string.h>
#include "random.h"
#include "sntrup761.h"
#include "unetd.h"

static LIST_HEAD(old_hosts);
static struct blob_buf b;

static int avl_key_cmp(const void *k1, const void *k2, void *ptr)
{
	return memcmp(k1, k2, CURVE25519_KEY_SIZE);
}

static bool
network_peer_pqc_equal(struct network_peer *p1, struct network_peer *p2)
{
	if (p1->pqc == PQC_OFF || p2->pqc == PQC_OFF)
		return p1->pqc == p2->pqc;

	return !memcmp(p1->pqc_pub, p2->pqc_pub, sizeof(p1->pqc_pub));
}

static bool
network_peer_equal(struct network_peer *p1, struct network_peer *p2)
{
	return !memcmp(&p1->local_addr, &p2->local_addr, sizeof(p1->local_addr)) &&
	       blob_attr_equal(p1->ipaddr, p2->ipaddr) &&
	       blob_attr_equal(p1->subnet, p2->subnet) &&
	       p1->port == p2->port &&
	       p1->indirect == p2->indirect &&
	       network_peer_pqc_equal(p1, p2);
}

static void
network_peer_pqc_init(struct network *net, struct network_peer *peer)
{
	if (!net->net_config.pqc || !peer->has_pqc_pub)
		return;

	/* a random PSK blocks WireGuard handshakes until the PQC handshake is done */
	peer->pqc = PQC_STRICT;
	randombytes(peer->psk, sizeof(peer->psk));
	pex_pqc_ctx_init(net, peer);
}

/*
 * Keep the PSK that WireGuard uses on a live peer across network data
 * updates: a peer that gains PQC keeps working without a PSK until its first
 * PQC handshake.
 */
static void
network_peer_pqc_update(struct network_peer *h_new, struct network_peer *h_old)
{
	if (h_new->pqc == PQC_OFF)
		return;

	if (h_old->pqc == PQC_OFF) {
		h_new->pqc = PQC_PENDING;
		memset(h_new->psk, 0, sizeof(h_new->psk));
		pex_pqc_force_handshake(h_new);
		return;
	}

	h_new->pqc = h_old->pqc;
	memcpy(h_new->psk, h_old->psk, sizeof(h_new->psk));
	if (memcmp(h_new->pqc_pub, h_old->pqc_pub, sizeof(h_new->pqc_pub)) != 0) {
		pex_pqc_force_handshake(h_new);
		return;
	}

	memcpy(&h_new->kex_ctx, &h_old->kex_ctx, sizeof(h_new->kex_ctx));
}

static void
network_peer_pqc_announce_update(struct network_peer *h_new,
				 struct network_peer *h_old)
{
	if (!h_old->has_announced_pqc_pub ||
	    (h_new->has_pqc_pub &&
	     !memcmp(h_new->pqc_pub, h_old->announced_pqc_pub, sizeof(h_new->pqc_pub))))
		return;

	memcpy(h_new->announced_pqc_pub, h_old->announced_pqc_pub,
	       sizeof(h_new->announced_pqc_pub));
	h_new->has_announced_pqc_pub = true;
}

static void
network_peer_free_secrets(struct network_peer *peer)
{
	explicit_bzero(peer->psk, sizeof(peer->psk));
	explicit_bzero(&peer->kex_ctx, sizeof(peer->kex_ctx));
}

static const char *
network_peer_gateway(struct network_peer *peer)
{
	struct network_host *host;

	if (peer->dynamic)
		return NULL;

	host = container_of(peer, struct network_host, peer);
	return host->gateway;
}

static bool
network_peer_gateway_equal(struct network_peer *p1, struct network_peer *p2)
{
	const char *gw1 = network_peer_gateway(p1);
	const char *gw2 = network_peer_gateway(p2);

	if (!gw1 || !gw2)
		return gw1 == gw2;

	return !strcmp(gw1, gw2);
}

static void
network_peer_mark_gateway_dirty(struct network *net, struct network_peer *peer)
{
	struct network_host *local = net->net_config.local_host;
	struct network_host *host;
	const char *name;

	if (peer->dynamic)
		return;

	host = container_of(peer, struct network_host, peer);
	name = host->gateway;
	if (!name && local && local->gateway)
		name = local->gateway;
	if (!name)
		return;

	host = avl_find_element(&net->hosts, name, host, node);
	if (!host || host == local || host->peer.indirect)
		return;

	host->peer.gateway_dirty = true;
}

static void
network_peer_update(struct vlist_tree *tree,
		    struct vlist_node *node_new,
		    struct vlist_node *node_old)
{
	struct network *net = container_of(tree, struct network, peers);
	struct network_peer *h_new = container_of_safe(node_new, struct network_peer, node);
	struct network_peer *h_old = container_of_safe(node_old, struct network_peer, node);
	bool old_direct = h_old && !h_old->indirect;
	int ret;

	if (h_new && h_old) {
		memcpy(&h_new->state, &h_old->state, sizeof(h_new->state));
		network_peer_pqc_update(h_new, h_old);
		network_peer_pqc_announce_update(h_new, h_old);

		if (network_peer_equal(h_new, h_old)) {
			if (!network_peer_gateway_equal(h_new, h_old)) {
				network_peer_mark_gateway_dirty(net, h_old);
				network_peer_mark_gateway_dirty(net, h_new);
			}
			return;
		}
	}

	if (h_new && h_new->indirect) {
		if (old_direct)
			wg_peer_update(net, h_old, WG_PEER_DELETE);
		network_peer_mark_gateway_dirty(net, h_new);
		return;
	}

	if (!h_new && !old_direct) {
		network_peer_mark_gateway_dirty(net, h_old);
		return;
	}

	if (h_new)
		ret = wg_peer_update(net, h_new, old_direct ? WG_PEER_UPDATE : WG_PEER_CREATE);
	else
		ret = wg_peer_update(net, h_old, WG_PEER_DELETE);

	if (h_new && h_old && h_old->indirect)
		network_peer_mark_gateway_dirty(net, h_old);

	if (ret)
		fprintf(stderr, "Failed to %s peer on network %s: %s\n",
			h_new ? "update" : "delete", network_name(net),
			strerror(-ret));
}

static struct network_group *
network_group_get(struct network *net, const char *name)
{
	struct network_group *group;
	char *name_buf;

	group = avl_find_element(&net->groups, name, group, node);
	if (group)
		return group;

	group = calloc_a(sizeof(*group), &name_buf, strlen(name) + 1);
	if (!group)
		return NULL;

	group->node.key = strcpy(name_buf, name);
	avl_insert(&net->groups, &group->node);

	return group;
}

static void
network_host_add_group(struct network *net, struct network_host *host,
		       const char *name)
{
	struct network_host **members;
	struct network_group *group;
	int i;

	group = network_group_get(net, name);
	if (!group)
		return;

	for (i = 0; i < group->n_members; i++)
		if (group->members[i] == host)
			return;

	members = realloc(group->members, (group->n_members + 1) * sizeof(*members));
	if (!members)
		return;

	group->members = members;
	group->members[group->n_members++] = host;
}

enum {
	NETWORK_HOST_KEY,
	NETWORK_HOST_PQC_KEY,
	NETWORK_HOST_GROUPS,
	NETWORK_HOST_IPADDR,
	NETWORK_HOST_SUBNET,
	NETWORK_HOST_PORT,
	NETWORK_HOST_PEX_PORT,
	NETWORK_HOST_ENDPOINT,
	NETWORK_HOST_GATEWAY,
	NETWORK_HOST_META,
	__NETWORK_HOST_MAX
};

static const struct blobmsg_policy host_policy[__NETWORK_HOST_MAX] = {
	[NETWORK_HOST_KEY] = { "key", BLOBMSG_TYPE_STRING },
	[NETWORK_HOST_PQC_KEY] = { "pqc-key", BLOBMSG_TYPE_STRING },
	[NETWORK_HOST_GROUPS] = { "groups", BLOBMSG_TYPE_ARRAY },
	[NETWORK_HOST_IPADDR] = { "ipaddr", BLOBMSG_TYPE_ARRAY },
	[NETWORK_HOST_SUBNET] = { "subnet", BLOBMSG_TYPE_ARRAY },
	[NETWORK_HOST_PORT] = { "port", BLOBMSG_TYPE_INT32 },
	[NETWORK_HOST_PEX_PORT] = { "peer-exchange-port", BLOBMSG_TYPE_INT32 },
	[NETWORK_HOST_ENDPOINT] = { "endpoint", BLOBMSG_TYPE_STRING },
	[NETWORK_HOST_GATEWAY] = { "gateway", BLOBMSG_TYPE_STRING },
	[NETWORK_HOST_META] = { "meta", BLOBMSG_TYPE_TABLE },
};

static void
network_host_create(struct network *net, struct blob_attr *attr, bool dynamic)
{
	struct blob_attr *tb[__NETWORK_HOST_MAX];
	struct blob_attr *cur, *ipaddr, *subnet, *meta;
	uint8_t key[CURVE25519_KEY_SIZE];
	uint8_t pqc_key[SNTRUP761_PUB_SIZE] = {0};
	struct network_host *host = NULL;
	struct network_peer *peer;
	size_t ipaddr_len, subnet_len, meta_len;
	const char *endpoint, *gateway;
	char *endpoint_buf, *gateway_buf;
	bool has_pqc_key = false;
	int rem;

	blobmsg_parse(host_policy, __NETWORK_HOST_MAX, tb, blobmsg_data(attr), blobmsg_len(attr));

	if (!tb[NETWORK_HOST_KEY])
		return;

	ipaddr_len = tb[NETWORK_HOST_IPADDR] ? blob_pad_len(tb[NETWORK_HOST_IPADDR]) : 0;
	if (ipaddr_len &&
	    blobmsg_check_array(tb[NETWORK_HOST_IPADDR], BLOBMSG_TYPE_STRING) < 0)
		ipaddr_len = 0;

	subnet_len = tb[NETWORK_HOST_SUBNET] ? blob_pad_len(tb[NETWORK_HOST_SUBNET]) : 0;
	if (subnet_len &&
	    blobmsg_check_array(tb[NETWORK_HOST_SUBNET], BLOBMSG_TYPE_STRING) < 0)
		subnet_len = 0;

	meta_len = tb[NETWORK_HOST_META] ? blob_pad_len(tb[NETWORK_HOST_META]) : 0;
	if (meta_len &&
	    blobmsg_check_array(tb[NETWORK_HOST_META], BLOBMSG_TYPE_UNSPEC) < 0)
		meta_len = 0;

	if ((cur = tb[NETWORK_HOST_ENDPOINT]) != NULL)
		endpoint = blobmsg_get_string(cur);
	else
		endpoint = NULL;

	if (!dynamic && (cur = tb[NETWORK_HOST_GATEWAY]) != NULL)
		gateway = blobmsg_get_string(cur);
	else
		gateway = NULL;

	if (b64_decode(blobmsg_get_string(tb[NETWORK_HOST_KEY]), key,
		       sizeof(key)) != sizeof(key))
		return;

	if (tb[NETWORK_HOST_PQC_KEY] &&
	    b64_decode(blobmsg_get_string(tb[NETWORK_HOST_PQC_KEY]),
		       pqc_key, SNTRUP761_PUB_SIZE) == SNTRUP761_PUB_SIZE)
		has_pqc_key = true;

	if (dynamic) {
		struct network_dynamic_peer *dyn_peer;

		/* don't override/alter hosts configured via network data */
		peer = vlist_find(&net->peers, key, peer, node);
		if (peer && !peer->dynamic &&
			peer->node.version == net->peers.version)
			return;

		dyn_peer = calloc_a(sizeof(*dyn_peer),
				&ipaddr, ipaddr_len,
				&subnet, subnet_len,
				&meta, meta_len,
				&endpoint_buf, endpoint ? strlen(endpoint) + 1 : 0);
		if (!dyn_peer)
			return;

		list_add_tail(&dyn_peer->list, &net->dynamic_peers);
		peer = &dyn_peer->peer;
	} else {
		const char *name;
		char *name_buf;

		name = blobmsg_name(attr);
		host = avl_find_element(&net->hosts, name, host, node);
		if (host)
			return;

		host = calloc_a(sizeof(*host),
				&name_buf, strlen(name) + 1,
				&ipaddr, ipaddr_len,
				&subnet, subnet_len,
				&meta, meta_len,
				&endpoint_buf, endpoint ? strlen(endpoint) + 1 : 0,
				&gateway_buf, gateway ? strlen(gateway) + 1 : 0);
		if (!host)
			return;

		host->node.key = strcpy(name_buf, name);
		peer = &host->peer;
	}

	peer->dynamic = dynamic;
	if ((cur = tb[NETWORK_HOST_IPADDR]) != NULL && ipaddr_len)
		peer->ipaddr = memcpy(ipaddr, cur, ipaddr_len);
	if ((cur = tb[NETWORK_HOST_SUBNET]) != NULL && subnet_len)
		peer->subnet = memcpy(subnet, cur, subnet_len);
	if ((cur = tb[NETWORK_HOST_PORT]) != NULL)
		peer->port = blobmsg_get_u32(cur);
	else
		peer->port = net->net_config.port;
	if ((cur = tb[NETWORK_HOST_PEX_PORT]) != NULL)
		peer->pex_port = blobmsg_get_u32(cur);
	else
		peer->pex_port = net->net_config.pex_port;
	if (endpoint)
		peer->endpoint = strcpy(endpoint_buf, endpoint);
	if ((cur = tb[NETWORK_HOST_META]) != NULL && meta_len)
		peer->meta = memcpy(meta, cur, meta_len);
	memcpy(peer->key, key, sizeof(key));
	if (has_pqc_key) {
		memcpy(peer->pqc_pub, pqc_key, sizeof(pqc_key));
		peer->has_pqc_pub = true;
	}

	memcpy(&peer->local_addr.network_id,
		   &net->net_config.addr.network_id,
		   sizeof(peer->local_addr.network_id));
	network_fill_host_addr(&peer->local_addr, peer->key);

	if (!host)
		return;

	if (gateway)
		host->gateway = strcpy(gateway_buf, gateway);

	blobmsg_for_each_attr(cur, tb[NETWORK_HOST_GROUPS], rem) {
		if (!blobmsg_check_attr(cur, false) ||
		    blobmsg_type(cur) != BLOBMSG_TYPE_STRING)
			continue;

		network_host_add_group(net, host, blobmsg_get_string(cur));
	}

	avl_insert(&net->hosts, &host->node);
	if (!memcmp(peer->key, net->config.pubkey, sizeof(key))) {
		if (!net->prev_local_host ||
		    !network_peer_equal(&net->prev_local_host->peer, &host->peer))
			net->net_config.local_host_changed = true;

		net->net_config.local_host = host;
	}
}

static void
network_hosts_load_dynamic_file(struct network *net, const char *file)
{
	struct blob_attr *cur;
	int rem;

	blob_buf_init(&b, 0);

    if (!blobmsg_add_json_from_file(&b, file))
		return;

	blob_for_each_attr(cur, b.head, rem)
		network_host_create(net, cur, true);
}

static void
network_hosts_load_dynamic_peers(struct network *net)
{
	struct network_dynamic_peer *dyn;
	struct blob_attr *cur;
	int rem;

	if (!net->config.peer_data)
		return;

	blobmsg_for_each_attr(cur, net->config.peer_data, rem)
		network_hosts_load_dynamic_file(net, blobmsg_get_string(cur));

	blob_buf_free(&b);

	list_for_each_entry(dyn, &net->dynamic_peers, list) {
		network_peer_pqc_init(net, &dyn->peer);
		vlist_add(&net->peers, &dyn->peer.node, &dyn->peer.key);
	}
}

static void
network_host_free_dynamic_peers(struct list_head *list)
{
	struct network_dynamic_peer *dyn, *dyn_tmp;

	list_for_each_entry_safe(dyn, dyn_tmp, list, list) {
		list_del(&dyn->list);
		network_peer_free_secrets(&dyn->peer);
		free(dyn);
	}
}

void network_hosts_reload_dynamic_peers(struct network *net)
{
	struct network_peer *peer;
	LIST_HEAD(old_entries);

	if (!net->config.peer_data)
		return;

	list_splice_init(&net->dynamic_peers, &old_entries);

	vlist_for_each_element(&net->peers, peer, node)
		if (peer->dynamic)
			peer->node.version = net->peers.version - 1;

	network_hosts_load_dynamic_peers(net);

	vlist_flush(&net->peers);

	network_host_free_dynamic_peers(&old_entries);
}

void network_hosts_update_start(struct network *net)
{
	struct network_host *host, *htmp;
	struct network_group *group, *gtmp;

	avl_remove_all_elements(&net->hosts, host, node, htmp)
		list_add_tail(&host->node.list, &old_hosts);

	avl_remove_all_elements(&net->groups, group, node, gtmp) {
		free(group->members);
		free(group);
	}

	vlist_update(&net->peers);
}

static void
network_hosts_refresh_gateways(struct network *net)
{
	struct network_host *local = net->net_config.local_host;
	struct network_host *host;
	bool dirty;
	int ret;

	avl_for_each_element(&net->hosts, host, node) {
		dirty = host->peer.gateway_dirty;
		host->peer.gateway_dirty = false;

		if (!dirty || !local || host == local || host->peer.indirect)
			continue;

		ret = wg_peer_update(net, &host->peer, WG_PEER_UPDATE);
		if (ret)
			fprintf(stderr, "Failed to update gateway peer on network %s: %s\n",
				network_name(net), strerror(-ret));
	}
}

static const char *
network_pqc_local_error(struct network *net, struct network_peer *local)
{
	if (!net->config.has_pqc_sec)
		return "missing_key";

	if (memcmp(local->pqc_pub, net->config.pqc_pub, sizeof(local->pqc_pub)) != 0)
		return "key_mismatch";

	if (net->config.type != NETWORK_TYPE_DYNAMIC)
		return "unsupported_network_type";

	return NULL;
}

/*
 * PQC must be decided the same way on both ends of a link: a host that does
 * not use its own pqc-key from the network data uses PQC with no peer.
 */
static bool
network_pqc_local_check(struct network *net, struct network_peer *local)
{
	if (!local->has_pqc_pub)
		return false;

	net->pqc_local_error = network_pqc_local_error(net, local);
	if (!net->pqc_local_error)
		return true;

	fprintf(stderr, "Network %s: PQC disabled for all peers, local pqc-key error: %s\n",
		network_name(net), net->pqc_local_error);

	return false;
}

static void
__network_hosts_update_done(struct network *net, bool free_net)
{
	struct network_host *local, *host, *tmp;
	LIST_HEAD(old_dynamic);
	const char *local_name;

	list_splice_init(&net->dynamic_peers, &old_dynamic);
	net->pqc_local_error = NULL;
	if (free_net)
		goto out;

	local = net->net_config.local_host;
	if (!local)
		goto out;

	local_name = network_host_name(local);
	net->net_config.pqc = network_pqc_local_check(net, &local->peer);

	if (net->net_config.local_host_changed)
		wg_init_local(net, &local->peer);

	avl_for_each_element(&net->hosts, host, node) {
		if (host == local)
			continue;
		host->peer.indirect = false;
		if (host->gateway && strcmp(host->gateway, local_name) != 0)
			host->peer.indirect = true;
		if (local->gateway && strcmp(local->gateway, network_host_name(host)) != 0)
			host->peer.indirect = true;
		network_peer_pqc_init(net, &host->peer);
		vlist_add(&net->peers, &host->peer.node, host->peer.key);
	}

	network_hosts_load_dynamic_peers(net);

out:
	vlist_flush(&net->peers);

	if (!free_net)
		network_hosts_refresh_gateways(net);

	network_host_free_dynamic_peers(&old_dynamic);

	list_for_each_entry_safe(host, tmp, &old_hosts, node.list) {
		list_del(&host->node.list);
		network_peer_free_secrets(&host->peer);
		free(host);
	}
}

void network_hosts_update_done(struct network *net)
{
	return __network_hosts_update_done(net, false);
}

/*
 * Minimum time in seconds a candidate endpoint is kept before the next one
 * is tried. A WireGuard handshake needs at least a round trip to complete,
 * and the response can be delayed or lost on lossy paths. Rotating the
 * candidate on every connect timer run would switch the WireGuard endpoint
 * every second, which aborts handshakes that are still in flight, so a peer
 * with multiple candidate addresses (e.g. a static/DDNS endpoint, addresses
 * learned via PEX and endpoint notifications) may never finish connecting.
 */
#define EP_CANDIDATE_TRY_TIME 5

static union network_endpoint *
network_peer_next_endpoint(struct network_peer *peer)
{
	union network_endpoint *ep;
	int i;

	for (i = 0; i < __ENDPOINT_TYPE_MAX; i++) {
		int cur = peer->state.next_endpoint_idx;

		if (++peer->state.next_endpoint_idx == __ENDPOINT_TYPE_MAX)
			peer->state.next_endpoint_idx = 0;

		ep = &peer->state.next_endpoint[cur];
		if (cur == ENDPOINT_TYPE_STATIC &&
			(!peer->endpoint ||
		     network_get_endpoint(ep, AF_UNSPEC, peer->endpoint, peer->port,
					  peer->state.connect_attempt++)))
			continue;

		if (!ep->sa.sa_family)
			continue;

		return ep;
	}

	return NULL;
}


static void
network_hosts_connect_cb(struct uloop_timeout *t)
{
	struct network *net = container_of(t, struct network, connect_timer);
	struct network_host *host;
	struct network_peer *peer;
	union network_endpoint *ep;

	avl_for_each_element(&net->hosts, host, node)
		host->peer.state.num_net_queries = 0;
	net->num_net_queries = 0;

	/* keep the timer alive on early exit, it resets the query rate limits above */
	if (!net->net_config.local_host)
		goto rearm;

	vlist_for_each_element(&net->peers, peer, node) {
		if (peer->pqc == PQC_OFF || peer->indirect)
			continue;

		pex_pqc_poll(net, peer);
	}

	if (!net->net_config.keepalive)
		goto rearm;

	wg_peer_refresh(net);

	vlist_for_each_element(&net->peers, peer, node) {
		if (peer->state.connected || peer->indirect)
			continue;

		/*
		 * Keep the current endpoint candidate until it had enough time
		 * to complete a handshake, or until traffic confirmed it, before
		 * rotating to the next candidate.
		 */
		if (peer->state.endpoint.sa.sa_family &&
		    unet_gettime() - peer->state.last_ep_update <
		    EP_CANDIDATE_TRY_TIME)
			ep = &peer->state.endpoint;
		else
			ep = network_peer_next_endpoint(peer);

		if (!ep)
			continue;

		if (memcmp(ep, &peer->state.endpoint, sizeof(*ep)) != 0 &&
		    !network_skip_endpoint_route(net, ep))
			unetd_ubus_netifd_add_route(net, ep);

		wg_peer_connect(net, peer, ep);
	}

	network_pex_event(net, NULL, PEX_EV_QUERY);

rearm:
	uloop_timeout_set(t, 1000);
}

void network_hosts_add(struct network *net, struct blob_attr *hosts)
{
	struct blob_attr *cur;
	int rem;

	blobmsg_for_each_attr(cur, hosts, rem)
		network_host_create(net, cur, false);
}

void network_hosts_init(struct network *net)
{
	INIT_LIST_HEAD(&net->dynamic_peers);
	avl_init(&net->hosts, avl_strcmp, false, NULL);
	vlist_init(&net->peers, avl_key_cmp, network_peer_update);
	avl_init(&net->groups, avl_strcmp, false, NULL);
	net->connect_timer.cb = network_hosts_connect_cb;
}

void network_hosts_free(struct network *net)
{
	uloop_timeout_cancel(&net->connect_timer);
	network_hosts_update_start(net);
	__network_hosts_update_done(net, true);
	net->net_config.local_host = NULL;
}
