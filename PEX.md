
# PEX - Peer Endpoint eXchange protocol

## Header:

	struct pex_hdr {
	    uint8_t version;
	    uint8_t opcode;
	    uint16_t len;
	    uint8_t id[8];
	};

- version: always 0 for now
- opcode: message type
- len: payload length
- id: local peer id

All multi-byte integer fields are in big-endian byte order.
Peer identifiers contain the first 8 bytes of the public key

## Message types

### opcode=0: PEX_MSG_HELLO

Payload (single item):

	struct pex_hello {
	    uint16_t flags;
	    uint8_t local_addr[16];
	};

- local_addr: Local IPv4 or IPv6 address used for connecting to the remote endpoint
- flags:
Bit 0: local_addr is an IPv6 address

Sent after any successful handshake.

### opcode=1: PEX_MSG_NOTIFY_PEERS

Used to send information about one or more peers, either proactively, or as a response to PEX_MSG_QUERY

Payload (multiple):

	struct pex_peer_endpoint {
	    uint16_t flags;
	    uint16_t port;
	    uint8_t peer_id[PEX_ID_LEN];
	    uint8_t addr[16];
	};

- port: endpoint port
- addr: IPv4 or IPv6 endpoint address
- peer_id: peer ID
- flags:
Bit 0: addr is an IPv6 address
Bit 1: addr refers to the local network address of the peer

### opcode=2: PEX_MSG_QUERY

Used to ask for the endpoint address of one or more peers. Expects a PEX_MSG_NOTIFY_PEERS response, but only if there is known data about any of the queried peers.

Payload (multiple):

	uint8_t peer_id[8];

For any peer in the payload list that has a known endpoint address, compare the IP address against the endpoint address of the sender of this message.
If the IP address matches, send back the local address of the peer (from the PEX_MSG_HELLO message) instead of the discovered wireguard endpoint address. This helps with establishing a direct connection through double-NAT.

### opcode=3: PEX_MSG_PING

Used to ping a peer (to keep the connection alive).
No payload.

### opcode=4: PEX_MSG_PONG

Response to PEX_MSG_PING.
No payload.

## Unencrypted messages (outside of the tunnel)

These are only supported for networks using signed network data that can be updated dynamically.
The struct pex_hdr header is followed by a second header:

	struct pex_ext_hdr {
		uint64_t nonce;
		uint8_t auth_id[8];
	};

- nonce: nonce for id hash
- auth_id: first 8 bytes of the auth public key

In these messages, pex_hdr::id is XORed with siphash(req_id || req_id, auth_key)

### opcode=5: PEX_MSG_UPDATE_REQUEST

This message can be used outside of the wireguard tunnel in order to request signed network data
It is used to ask a peer for the latest signed network data

Payload:
	struct pex_update_request {
		uint64_t cur_version;
		uint32_t req_id;
	};

- cur_version: latest version of the network data that the sender already has
- req_id: request id copied to response messages

### opcode=6: PEX_MSG_UPDATE_RESPONSE

Used to send updated signed network data to a peer

Payload:
	struct pex_update_response {
		uint64_t req_id;
		uint32_t data_len;
		uint8_t e_key[32];
	};

followed by the first chunk of network data.

- req_id: request id of the PEX_MSG_UPDATE_REQUEST message
- data_len: total length of the network data
- e_key: ephemeral curve25519 public key

The network data is chacha20 encrypted with the following key:
	DH(e_key_priv, peer_key)
And using req_id as nonce.

- e_key_priv: private key belonging to e_key
- peer_key: public key belonging to the receiver (from the network data)

### opcode=7: PEX_MSG_UPDATE_RESPONSE_DATA

Continuation of PEX_MSG_UPDATE_RESPONSE network data

Payload:
	struct pex_update_response_data {
		uint64_t req_id;
		uint32_t offset;
	};

followed by encrypted network data

### opcode=8: PEX_MSG_UPDATE_RESPONSE_NO_DATA

Indicates that the network data with the timestamp given in PEX_MSG_UPDATE_REQUEST
is up to date

Payload:

	struct pex_update_response_no_data {
		uint64_t req_id;
		uint64_t cur_version;
	};

- req_id: request id of the PEX_MSG_UPDATE_REQUEST message
- cur_version: latest version of the network data

### opcode=11: PEX_MSG_ENROLL

Used by the enroll protocol, which lets a new host join a network. The
payload starts with a header:

	struct enroll_msg_hdr {
		uint8_t op;
		uint8_t pubkey[32];
		uint8_t hmac[32];
		uint8_t nonce[8];
	};

- op: enroll message type
- pubkey: ephemeral enroll public key of the sender
- hmac: HMAC of the encrypted blobmsg payload
- nonce: chacha20 nonce, incremented for each message of the sender

The header is followed by an encrypted blobmsg table, except for op=0.
Messages with a nonce at or below the last one received from the same
sender are dropped.

Enroll message types:
- 0: client discovery
- 1: server discovery
- 2: client announce
- 3: server confirm
- 4: client accept
- 5: client PQC key

#### Client PQC key (op=5)

A client that generates a sntrup761 key pair adds `pqc_hash` (base64,
first 32 bytes of SHA-512 of the public key) to the client announce. It
then sends the public key in two chunks of 579 bytes, as blobmsg fields
`offset` (int32) and `data` (unspec), and resends them every 3 seconds
until the server confirms. The server accepts the enroll key only once
both chunks arrived and match `pqc_hash`, and delays its confirm until
then.

A server that does not support op=5 ignores `pqc_hash` and drops the
chunks; the client then joins without a PQC key.

## Post-quantum PSK exchange

Hosts with a `pqc-key` (sntrup761 public key) in the network data run a
pqKK handshake that derives the WireGuard preshared key. The host with
the larger WireGuard public key is the initiator. The messages use the
extended header and are sent to the global PEX port (51819): the
initiator sends to all known addresses of the peer, the responder answers
to the source address of the request. The source address and port of the
last PQC message of a peer are also a target, since a NAT can change the
port. Every message stays below 1280
bytes including the IPv6 and UDP headers.

A host uses PQC with a peer only if both have a `pqc-key` in the network
data and the local `pqc-key` matches the locally configured secret key.

- Peer added with PQC (start, restart, configuration change): random PSK,
  no WireGuard link until the first PQC handshake.
- Peer that gains PQC through a network data update: no PSK until the
  first PQC handshake, the link stays up.
- A new or changed local secret key is a configuration change: netifd
  sets up the interface again, and all links of the host are down for a
  few seconds. Until its public key is in the network data, the host
  keeps its links without a PSK.
- After a handshake, the derived PSK is used and renewed every hour.

A host whose `pqc-key` is in the network data, but which runs a unetd
without PQC support or lost its local secret key, has no link to its
PQC peers.

### opcode=13: PEX_MSG_PQC_M1A

	struct pex_pqc_m1a {
		uint8_t c1[1039];
		uint8_t c1_time[8];
		uint8_t c1_mac[32];
		uint8_t nonce[8];
	};

Initiator to responder: KEM ciphertext for the static key of the
responder and a wall clock timestamp, encrypted and authenticated with a
key derived from the static Curve25519 DH of both hosts.

### opcode=14: PEX_MSG_PQC_M1B

	struct pex_pqc_m1b {
		uint8_t e_pub_enc[1158];
		uint8_t e_pub_mac[32];
		uint8_t nonce[8];
	};

Initiator to responder: ephemeral sntrup761 public key, encrypted with a
key derived from the first KEM secret.

### opcode=15: PEX_MSG_PQC_M2A, opcode=16: PEX_MSG_PQC_M2B

	struct pex_pqc_m2 {
		uint8_t c_enc[1039];
		uint8_t c_mac[32];
		uint8_t nonce[8];
	};

Responder to initiator: KEM ciphertexts for the ephemeral key (M2A) and
for the static key of the initiator (M2B). The responder caches them
and resends them for a retransmitted M1A.

### opcode=17: PEX_MSG_PQC_M1_REJECT

	struct pex_pqc_m1_reject {
		uint8_t m1a_ref[8];
		uint8_t challenge[32];
		uint8_t mac[32];
	};

Responder to initiator, for an M1A whose timestamp is not newer than
the last accepted one, and for the first M1A after a start of the
responder, which keeps the last timestamp in memory only. The initiator
binds the challenge into the MAC of a retransmitted M1A.

### opcode=18: PEX_MSG_PQC_REQUEST

	struct pex_pqc_request {
		uint8_t nonce[8];
		uint8_t mac[32];
	};

Responder to initiator: asks for a new handshake, every 5 seconds while
the responder uses a random PSK, or while an active link is down for
more than 30 seconds. The initiator starts a handshake if none is in progress
and the last one started at least 5 seconds ago. The initiator also
starts one when its own active link is down for more than 30 seconds.

A link is down while it carries no traffic, or while its last completed
WireGuard handshake is older than 180 seconds. A peer with another PSK
still sends WireGuard handshake initiations, which count as traffic, but
no handshake completes.

### opcode=19: PEX_MSG_PQC_KEY_ANNOUNCE

Sent inside the tunnel, after a WireGuard handshake, while the network
data does not hold the local PQC public key. Payload: the sntrup761
public key (1158 bytes). The receiver reports it in network_get, so that
an administrator can add it to the network data.
