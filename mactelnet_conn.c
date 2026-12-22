/*
	MacTelnet Connection Module - Shared connection logic
	Copyright (C) 2024

	This program is free software; you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at your option) any later version.
*/

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include "protocol.h"
#include "interfaces.h"
#include "utils.h"
#include "mndp.h"
#include "mactelnet_conn.h"

/* Connection state */
static SOCKET macrecv = INVALID_SOCKET;
static SOCKET macsend = INVALID_SOCKET;
static struct net_interface *outiface = NULL;
static unsigned int outcounter = 0;
static unsigned int incounter = 0;
static int keepalive_counter = 0;
static int running = 0;

/* Incremented for every connection attempt, see mactelnet_connect() */
static unsigned int connect_seq = 0;

/* Critical section protecting send_udp / outcounter from concurrent access */
static CRITICAL_SECTION conn_cs;
static BOOL conn_cs_initialized = FALSE;

/* Terminal callbacks */
static mactelnet_data_cb_t data_callback = NULL;
static mactelnet_status_cb_t status_callback = NULL;
static void *callback_userdata = NULL;

/* Forward declarations */
static int send_udp(struct mt_packet *packet, int retransmit, mactelnet_conn_t *conn);
static int handle_packet(struct mt_mactelnet_hdr *pkt, int data_len, mactelnet_conn_t *conn);
static int disconnect(mactelnet_conn_t *conn);

/* Parse MAC address string */
int parse_mac(const char *str, unsigned char *mac)
{
	int i;
	unsigned int vals[ETH_ALEN];
	
	/* Try colon-separated format */
	if (sscanf(str, "%02x:%02x:%02x:%02x:%02x:%02x",
		&vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]) == ETH_ALEN) {
		for (i = 0; i < ETH_ALEN; i++)
			mac[i] = (unsigned char)vals[i];
		return 1;
	}
	
	/* Try dash-separated format */
	if (sscanf(str, "%02x-%02x-%02x-%02x-%02x-%02x",
		&vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]) == ETH_ALEN) {
		for (i = 0; i < ETH_ALEN; i++)
			mac[i] = (unsigned char)vals[i];
		return 1;
	}
	
	return 0;
}

/* Initialize connection structure */
void mactelnet_conn_init(mactelnet_conn_t *conn)
{
	memset(conn, 0, sizeof(mactelnet_conn_t));
	conn->socket = INVALID_SOCKET;
	if (!conn_cs_initialized) {
		InitializeCriticalSection(&conn_cs);
		conn_cs_initialized = TRUE;
	}
}

/* Set callbacks */
void mactelnet_set_callbacks(mactelnet_data_cb_t data_cb, mactelnet_status_cb_t status_cb, void *userdata)
{
	data_callback = data_cb;
	status_callback = status_cb;
	callback_userdata = userdata;
}

/* Send a MAC-Telnet datagram.
 *
 * When the device's IPv4 address is known and lies on the same subnet as the
 * outgoing interface, the request is sent as a unicast to that address. A
 * limited broadcast reaches every MAC-Telnet device on the segment and older
 * mactelnetd builds accept a request addressed to any MAC, so the first reply
 * could belong to another device than the one selected. Devices without a
 * usable IPv4 fall back to 255.255.255.255 (instead of the subnet broadcast:
 * mactelnetd only accepts packets its IP stack considers local, and a subnet
 * broadcast of the client's NIC is not local when client and device are on the
 * same L2 segment but in different subnets). */
static int send_to_server(const unsigned char *data, int len, mactelnet_conn_t *conn)
{
	struct sockaddr_in addr;
	int result;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(MT_MACTELNET_PORT);

	if (outiface && outiface->ipv4_mask.s_addr && conn->server_ipv4.s_addr &&
	    (conn->server_ipv4.s_addr & outiface->ipv4_mask.s_addr) ==
	    (outiface->ipv4_addr.s_addr & outiface->ipv4_mask.s_addr))
		addr.sin_addr = conn->server_ipv4;
	else
		addr.sin_addr.s_addr = htonl(INADDR_BROADCAST);

	result = sendto(macsend, (char *)data, len, 0,
		(struct sockaddr *)&addr, sizeof(addr));

	/* Fall back to the interface broadcast if the stack refuses to send
	 * a limited broadcast from a socket bound to a specific address. */
	if (result == SOCKET_ERROR && outiface) {
		addr.sin_addr = outiface->ipv4_bcast;
		result = sendto(macsend, (char *)data, len, 0,
			(struct sockaddr *)&addr, sizeof(addr));
	}

	return result;
}

/* Send UDP packet */
static int send_udp(struct mt_packet *packet, int retransmit, mactelnet_conn_t *conn)
{
	int sent_bytes;
	struct mt_mactelnet_hdr hdr = { };
	
	/* Clear keepalive counter */
	keepalive_counter = 0;
	
	sent_bytes = send_to_server(packet->data, packet->size, conn);
	
	/* Retransmit logic */
	if (retransmit) {
		int i;
		for (i = 0; i < MAX_RETRANSMIT_INTERVALS; ++i) {
			if (net_readable(macrecv, retransmit_intervals[i])) {
				int result = net_recv_packet(macrecv, &hdr, NULL);
				if (result > 0 && handle_packet(&hdr, result, conn) == MT_PTYPE_ACK)
					return sent_bytes;
			}
			send_to_server(packet->data, packet->size, conn);
		}
		
		if (status_callback)
			status_callback(MT_STATUS_TIMEOUT, "Connection timed out", callback_userdata);
		return -1;
	}
	
	return sent_bytes;
}

/* Handle incoming data packet */
static int handle_data(struct mt_mactelnet_hdr *pkt, int data_len, mactelnet_conn_t *conn)
{
	struct mt_packet odata;
	struct mt_mactelnet_control_hdr cpkt;
	int success = 0;
	
	/* Always transmit ACKNOWLEDGE packets */
	init_packet(&odata, MT_PTYPE_ACK, outiface->mac_addr, conn->server_mac,
		conn->session_key, pkt->counter + (data_len - MT_HEADER_LEN));
	send_udp(&odata, 0, conn);
	
	/* Accept first packet and packets greater than incounter */
	if (incounter == 0 || pkt->counter > incounter || (incounter - pkt->counter) > 65535)
		incounter = pkt->counter;
	else
		return -1; /* Ignore double or old packets */
	
	/* Parse control packet data */
	success = parse_control_packet(pkt->data, data_len - MT_HEADER_LEN, &cpkt);
	
	while (success) {
		if (cpkt.cptype == MT_CPTYPE_PLAINDATA) {
			/* Send data to callback */
			if (data_callback)
				data_callback(cpkt.data, cpkt.length, callback_userdata);
		}
		else if (cpkt.cptype == MT_CPTYPE_END_AUTH) {
			if (status_callback)
				status_callback(MT_STATUS_CONNECTED, "Connected", callback_userdata);
		}
		else if (cpkt.cptype == MT_CPTYPE_ENCRYPTIONKEY) {
			/* The device asks for MD5 challenge-response authentication
			 * (MikroTik, or an OpenWrt/mactelnetd with a password). This
			 * client only logs in to devices without a password; report
			 * it instead of leaving the terminal waiting forever. */
			if (status_callback)
				status_callback(MT_STATUS_ERROR,
					"Device requires password authentication, which is not supported",
					callback_userdata);
			disconnect(conn);
			return -1;
		}
		
		/* Parse next control packet */
		success = parse_control_packet(NULL, 0, &cpkt);
	}
	
	return pkt->ptype;
}

/* Handle incoming packet */
static int handle_packet(struct mt_mactelnet_hdr *pkt, int data_len, mactelnet_conn_t *conn)
{
	/* Only the device we are connected to may talk to this session. The
	 * request is broadcast, so every MAC-Telnet device on the segment sees
	 * it; without this check the first reply wins and the terminal can end
	 * up attached to a different device than the one that was clicked. */
	if (memcmp(pkt->srcaddr, conn->server_mac, ETH_ALEN) != 0)
		return -1;
	
	/* We only care about packets with correct sessionkey */
	if (pkt->seskey != conn->session_key)
		return -1;
	
	switch (pkt->ptype) {
	case MT_PTYPE_DATA:
		return handle_data(pkt, data_len, conn);
		
	case MT_PTYPE_ACK:
		return MT_PTYPE_ACK;
		
	case MT_PTYPE_END:
		return disconnect(conn);
		
	default:
		return -1;
	}
}

/* Disconnect */
static int disconnect(mactelnet_conn_t *conn)
{
	struct mt_packet data;
	
	if (!outiface)
		return -1;
	
	/* Send END packet */
	init_packet(&data, MT_PTYPE_END, outiface->mac_addr, conn->server_mac,
		conn->session_key, 0);
	send_udp(&data, 0, conn);
	
	if (status_callback)
		status_callback(MT_STATUS_DISCONNECTED, "Disconnected", callback_userdata);
	
	conn->connected = 0;
	running = 0;
	return MT_PTYPE_END;
}

/* Try to start a session on a single interface */
static int try_interface(struct net_interface *iface, mactelnet_conn_t *conn, int timeout)
{
	struct mt_packet data;
	struct sockaddr_in local;
	int opt = 1;
	SOCKET mactest;

	/* Initialize receiving socket on the device chosen */
	local.sin_family = AF_INET;
	local.sin_port = htons(conn->source_port);
	local.sin_addr = iface->ipv4_addr;

	/* Initialize socket and bind to udp port */
	mactest = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (mactest == INVALID_SOCKET)
		return 0;

	setsockopt(mactest, SOL_SOCKET, SO_BROADCAST, (char *)&opt, sizeof(opt));
	setsockopt(mactest, SOL_SOCKET, SO_REUSEADDR, (char *)&opt, sizeof(opt));

	if (bind(mactest, (struct sockaddr *)&local, sizeof(local)) == SOCKET_ERROR) {
		closesocket(mactest);
		return 0;
	}

	/* Set the global socket handle and source mac address */
	macsend = mactest;
	outiface = iface;

	/* Send SESSIONSTART message */
	init_packet(&data, MT_PTYPE_SESSIONSTART, outiface->mac_addr,
		conn->server_mac, conn->session_key, 0);
	send_udp(&data, 0, conn);

	/* Wait for response */
	if (net_readable(macrecv, timeout * 1000))
		return 1;

	closesocket(mactest);
	macsend = INVALID_SOCKET;
	outiface = NULL;
	return 0;
}

/* Find interface for connection */
static int find_interface(mactelnet_conn_t *conn, int timeout)
{
	struct net_interface *iface;

	/* Device was discovered on a specific interface: only use that one */
	if (conn->if_index) {
		iface = net_iface_by_index(conn->if_index);

		if (!iface) {
			if (status_callback)
				status_callback(MT_STATUS_ERROR,
					"Discovery interface not found", callback_userdata);
			return 0;
		}

		if (iface->ipv4_addr.s_addr == 0) {
			if (status_callback)
				status_callback(MT_STATUS_ERROR,
					"Interface has no IPv4 address", callback_userdata);
			return 0;
		}

		return try_interface(iface, conn, timeout);
	}

	/* No interface information (manual MAC or unsupported platform):
	 * probe every usable interface. */
	list_for_each_entry(iface, &ifaces, list) {
		if (iface->ipv4_addr.s_addr == 0)
			continue;

		if (try_interface(iface, conn, timeout))
			return 1;
	}
	return 0;
}

/* Setup MAC socket */
static int setup_mac_socket(int port)
{
	int opt = 1;
	int sock;
	struct sockaddr_in local;
	
	local.sin_family = AF_INET;
	local.sin_port = htons(port);
	local.sin_addr.s_addr = htonl(INADDR_ANY);
	
	sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET)
		return INVALID_SOCKET;
	
	setsockopt(sock, SOL_SOCKET, SO_BROADCAST, (char *)&opt, sizeof(opt));
	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char *)&opt, sizeof(opt));
	
	if (bind(sock, (struct sockaddr *)&local, sizeof(local)) == SOCKET_ERROR) {
		closesocket(sock);
		return INVALID_SOCKET;
	}
	
	return sock;
}

/* Connect to server */
int mactelnet_connect(mactelnet_conn_t *conn, const unsigned char *server_mac,
                      int timeout, unsigned int if_index, int cols, int rows)
{
	struct mt_packet data;
	struct mt_mactelnet_hdr hdr = { };
	int result;
	
	/* Copy server MAC and preferred interface */
	memcpy(conn->server_mac, server_mac, ETH_ALEN);
	conn->if_index = if_index;

	/* Reset any state left over from a previous connection */
	outiface = NULL;
	if (macrecv != INVALID_SOCKET) {
		closesocket(macrecv);
		macrecv = INVALID_SOCKET;
	}
	if (macsend != INVALID_SOCKET) {
		closesocket(macsend);
		macsend = INVALID_SOCKET;
	}
	outcounter = 0;
	incounter = 0;
	keepalive_counter = 0;
	running = 0;
	
	/* Generate a source port and session key that are unique per attempt.
	 * Seeding rand() with GetTickCount() alone can repeat both values when
	 * two connects happen within the same clock tick; the device would then
	 * resolve the new session to the previous connection. */
	srand((unsigned int)GetTickCount() ^ (++connect_seq * 2654435761u));
	conn->source_port = 1024 + (rand() % 30000);
	conn->session_key = rand() & 0xFFFF;
	
	/* Setup receive socket */
	macrecv = setup_mac_socket(conn->source_port);
	if (macrecv == INVALID_SOCKET) {
		if (status_callback)
			status_callback(MT_STATUS_ERROR, "Failed to create socket", callback_userdata);
		return -1;
	}
	
	/* Enumerate interfaces */
	net_enum_ifaces();
	
	/* Find interface and send SESSIONSTART */
	if (!find_interface(conn, timeout)) {
		closesocket(macrecv);
		macrecv = INVALID_SOCKET;
		if (status_callback)
			status_callback(MT_STATUS_ERROR, "No response from server", callback_userdata);
		return -1;
	}
	
	/* Wait for the first packet from the device we selected. Replies from
	 * other devices are discarded and we keep waiting until the timeout
	 * expires, so a stray broadcast answer cannot hijack the session. */
	{
		DWORD deadline = GetTickCount() + (DWORD)timeout * 1000;
		int hresult = -1;

		for (;;) {
			int left = (int)(deadline - GetTickCount());

			if (left <= 0 || !net_readable(macrecv, left))
				break;

			result = net_recv_packet(macrecv, &hdr, NULL);
			if (result < 1)
				continue;

			if (memcmp(hdr.srcaddr, conn->server_mac, ETH_ALEN) != 0)
				continue;

			hresult = handle_packet(&hdr, result, conn);
			break;
		}

		if (hresult < 0) {
			closesocket(macrecv);
			macrecv = INVALID_SOCKET;
			closesocket(macsend);
			macsend = INVALID_SOCKET;
			if (status_callback)
				status_callback(MT_STATUS_ERROR, "Connection failed", callback_userdata);
			return -1;
		}
	}
	
	/* Send terminal info before BEGINAUTH so the server has the terminal
	 * type and geometry when it spawns the session (same order as the
	 * command-line MAC-SSH client). */
	if (cols < 1) cols = 80;
	if (cols > 65535) cols = 65535;
	if (rows < 1) rows = 25;
	if (rows > 65535) rows = 65535;

	init_packet(&data, MT_PTYPE_DATA, outiface->mac_addr, conn->server_mac,
		conn->session_key, 0);

	const char *termtype = "xterm-256color";
	/* The protocol encodes window dimensions as little-endian 16-bit values. */
	uint8_t width_bytes[2] = { (uint8_t)(cols & 0xFF), (uint8_t)((cols >> 8) & 0xFF) };
	uint8_t height_bytes[2] = { (uint8_t)(rows & 0xFF), (uint8_t)((rows >> 8) & 0xFF) };

	outcounter += add_control_packet(&data, MT_CPTYPE_TERM_TYPE, (void *)termtype, strlen(termtype));
	outcounter += add_control_packet(&data, MT_CPTYPE_TERM_WIDTH, width_bytes, 2);
	outcounter += add_control_packet(&data, MT_CPTYPE_TERM_HEIGHT, height_bytes, 2);
	outcounter += add_control_packet(&data, MT_CPTYPE_BEGINAUTH, NULL, 0);

	send_udp(&data, 0, conn);
	
	conn->connected = 1;
	running = 1;
	
	if (status_callback)
		status_callback(MT_STATUS_CONNECTING, "Connecting...", callback_userdata);
	
	return 0;
}

/* Send a prepared packet and wait for its ACK. Caller holds conn_cs. */
static int send_packet_wait_ack(mactelnet_conn_t *conn, struct mt_packet *pkt)
{
	struct mt_mactelnet_hdr hdr = { };
	int i;

	keepalive_counter = 0;
	send_to_server(pkt->data, pkt->size, conn);

	/* Retransmit loop using a LOCAL fd_set to avoid the global selectset race.
	 * conn_cs is held, so the background thread is blocked: we are the sole
	 * reader of macrecv here, guaranteeing we catch our own ACK. */
	for (i = 0; i < MAX_RETRANSMIT_INTERVALS; i++) {
		fd_set rset;
		struct timeval tv;
		int result;

		FD_ZERO(&rset);
		FD_SET(macrecv, &rset);
		tv.tv_sec  = retransmit_intervals[i] / 1000;
		tv.tv_usec = (retransmit_intervals[i] % 1000) * 1000;

		if (select(-1, &rset, NULL, NULL, &tv) > 0 && FD_ISSET(macrecv, &rset)) {
			result = net_recv_packet(macrecv, &hdr, NULL);
			if (result > 0) {
				if (handle_packet(&hdr, result, conn) == MT_PTYPE_ACK)
					break; /* server confirmed receipt */
				/* DATA packet received while waiting — ACK was sent by
				 * handle_data; keep waiting for our ACK */
			}
		} else {
			/* Timeout — retransmit */
			send_to_server(pkt->data, pkt->size, conn);
			keepalive_counter = 0;
		}
	}

	return (int)pkt->size;
}

/* Send data to server */
int mactelnet_send(mactelnet_conn_t *conn, const unsigned char *data, int len)
{
	struct mt_packet pkt;
	int total = 0;

	if (!conn->connected || !data)
		return -1;
	if (len <= 0)
		return 0;

	EnterCriticalSection(&conn_cs);

	while (len > 0) {
		int chunk = len;
		if (chunk > MT_PACKET_LEN - MT_HEADER_LEN)
			chunk = MT_PACKET_LEN - MT_HEADER_LEN;

		init_packet(&pkt, MT_PTYPE_DATA, outiface->mac_addr, conn->server_mac,
			conn->session_key, outcounter);
		add_control_packet(&pkt, MT_CPTYPE_PLAINDATA, (void *)data, chunk);
		outcounter += chunk;

		send_packet_wait_ack(conn, &pkt);

		total += chunk;
		data += chunk;
		len -= chunk;
	}

	LeaveCriticalSection(&conn_cs);
	return total;
}

/* Inform the server that the terminal window was resized. */
int mactelnet_send_resize(mactelnet_conn_t *conn, int cols, int rows)
{
	struct mt_packet pkt;
	uint8_t width_bytes[2];
	uint8_t height_bytes[2];
	int plen;
	int plen2;

	if (!conn->connected)
		return -1;

	if (cols < 1) cols = 1;
	if (cols > 65535) cols = 65535;
	if (rows < 1) rows = 1;
	if (rows > 65535) rows = 65535;

	width_bytes[0]  = (uint8_t)(cols & 0xFF);
	width_bytes[1]  = (uint8_t)((cols >> 8) & 0xFF);
	height_bytes[0] = (uint8_t)(rows & 0xFF);
	height_bytes[1] = (uint8_t)((rows >> 8) & 0xFF);

	EnterCriticalSection(&conn_cs);

	init_packet(&pkt, MT_PTYPE_DATA, outiface->mac_addr, conn->server_mac,
		conn->session_key, outcounter);
	plen = add_control_packet(&pkt, MT_CPTYPE_TERM_WIDTH, width_bytes, 2);
	plen2 = add_control_packet(&pkt, MT_CPTYPE_TERM_HEIGHT, height_bytes, 2);
	if (plen < 0 || plen2 < 0) {
		LeaveCriticalSection(&conn_cs);
		return -1;
	}

	outcounter += plen + plen2;
	send_packet_wait_ack(conn, &pkt);

	LeaveCriticalSection(&conn_cs);
	return 0;
}

/* Run connection loop - processes incoming data */
int mactelnet_run(mactelnet_conn_t *conn, int timeout_ms)
{
	struct mt_mactelnet_hdr hdr = { };
	int result;
	
	if (!conn->connected || !running)
		return -1;
	
	/* Wait for data without holding lock (non-blocking select) */
	if (net_select(timeout_ms, macrecv, INVALID_SOCKET) > 0) {
		if (net_readable(macrecv, -1)) {
			result = net_recv_packet(macrecv, &hdr, NULL);
			if (result > 0) {
				/* Lock while processing packet (which sends ACK via send_udp) */
				EnterCriticalSection(&conn_cs);
				handle_packet(&hdr, result, conn);
				LeaveCriticalSection(&conn_cs);
			}
		}
	} else {
		/* Keepalive */
		if (keepalive_counter++ == 10) {
			struct mt_packet odata;
			EnterCriticalSection(&conn_cs);
			init_packet(&odata, MT_PTYPE_ACK, outiface->mac_addr, conn->server_mac,
				conn->session_key, outcounter);
			send_udp(&odata, 0, conn);
			LeaveCriticalSection(&conn_cs);
		}
	}
	
	return running ? 0 : -1;
}

/* Disconnect */
void mactelnet_disconnect(mactelnet_conn_t *conn)
{
	if (conn->connected) {
		disconnect(conn);
		conn->connected = 0;
	}
	
	if (macrecv != INVALID_SOCKET) {
		closesocket(macrecv);
		macrecv = INVALID_SOCKET;
	}
	
	if (macsend != INVALID_SOCKET) {
		closesocket(macsend);
		macsend = INVALID_SOCKET;
	}
}
