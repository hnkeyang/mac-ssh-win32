/*
	MacSSH - MAC-Telnet SSH Connect utility for Windows
	Copyright (C) 2014, Jo-Philipp Wich <jow@openwrt.org>

	Based on MAC-Telnet with SSH extension support.
	Copyright (C) 2011, Ali Onur Uyar <aouyar@gmail.com>

	Based on MAC-Telnet implementation for Linux.
	Copyright (C) 2010, Håkon Nessjøen <haakon.nessjoen@gmail.com>


	This program is free software; you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at your option) any later version.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU General Public License for more details.

	You should have received a copy of the GNU General Public License along
	with this program; if not, write to the Free Software Foundation, Inc.,
	51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <ipifcons.h>

#include "utils.h"
#include "protocol.h"
#include "interfaces.h"

LIST_HEAD(ifaces);

static fd_set selectset;
static unsigned char packetbuf[1500];


int net_recv_packet(int fd, struct mt_mactelnet_hdr *h, struct sockaddr_in *s)
{
	int result;
	struct sockaddr_in dummy;
	int slen = sizeof(dummy);

	memset(packetbuf, 0, sizeof(packetbuf));

	result = recvfrom(fd, (char *)packetbuf, sizeof(packetbuf), 0,
	                  (struct sockaddr *)(s ? s : &dummy), &slen);

	if (result > 0 && h)
		parse_packet(packetbuf, h);

	return result;
}

void net_enable_pktinfo(SOCKET fd)
{
	int on = 1;

	setsockopt(fd, IPPROTO_IP, IP_PKTINFO, (char *)&on, sizeof(on));
}

/* WSARecvMsg is not exported by name on all Windows versions, resolve it
 * at runtime. Returns NULL when the platform does not support it. */
static LPFN_WSARECVMSG net_recvmsg_func(SOCKET fd)
{
	static LPFN_WSARECVMSG recvmsg = NULL;
	static int tried = 0;
	GUID guid = WSAID_WSARECVMSG;
	DWORD bytes = 0;

	if (!tried)
	{
		tried = 1;

		if (WSAIoctl(fd, SIO_GET_EXTENSION_FUNCTION_POINTER,
		             &guid, sizeof(guid), &recvmsg, sizeof(recvmsg),
		             &bytes, NULL, NULL) == SOCKET_ERROR)
			recvmsg = NULL;
	}

	return recvmsg;
}

int net_recv_packet_pktinfo(SOCKET fd, unsigned char *buf, int len,
                            struct sockaddr_in *from, unsigned int *ifindex)
{
	LPFN_WSARECVMSG recvmsg;
	struct sockaddr_in dummy;
	WSABUF dataBuf;
	WSAMSG msg;
	char ctrl[WSA_CMSG_SPACE(sizeof(IN_PKTINFO))];
	DWORD bytes = 0;
	int slen = sizeof(struct sockaddr_in);

	if (ifindex)
		*ifindex = 0;

	recvmsg = net_recvmsg_func(fd);

	if (recvmsg)
	{
		memset(&msg, 0, sizeof(msg));
		dataBuf.buf = (char *)buf;
		dataBuf.len = len;
		msg.name = (struct sockaddr *)(from ? from : &dummy);
		msg.namelen = sizeof(struct sockaddr_in);
		msg.lpBuffers = &dataBuf;
		msg.dwBufferCount = 1;
		msg.Control.buf = ctrl;
		msg.Control.len = sizeof(ctrl);

		if (recvmsg(fd, &msg, &bytes, NULL, NULL) != SOCKET_ERROR)
		{
			if (ifindex && msg.Control.len > 0)
			{
				LPWSACMSGHDR cmsg = WSA_CMSG_FIRSTHDR(&msg);

				while (cmsg)
				{
					if (cmsg->cmsg_level == IPPROTO_IP &&
					    cmsg->cmsg_type == IP_PKTINFO)
					{
						IN_PKTINFO *pi = (IN_PKTINFO *)WSA_CMSG_DATA(cmsg);
						*ifindex = pi->ipi_ifindex;
						break;
					}

					cmsg = WSA_CMSG_NXTHDR(&msg, cmsg);
				}
			}

			return (int)bytes;
		}
	}

	return recvfrom(fd, (char *)buf, len, 0,
	                (struct sockaddr *)(from ? from : &dummy), &slen);
}

struct net_interface * net_iface_by_index(unsigned int index)
{
	struct net_interface *iface;

	if (!index)
		return NULL;

	list_for_each_entry(iface, &ifaces, list)
		if (iface->index == index)
			return iface;

	return NULL;
}

struct net_interface * net_iface_by_source(struct in_addr addr)
{
	struct net_interface *iface;

	list_for_each_entry(iface, &ifaces, list)
	{
		if ((iface->ipv4_addr.s_addr & iface->ipv4_mask.s_addr) ==
		    (addr.s_addr & iface->ipv4_mask.s_addr))
			return iface;
	}

	return NULL;
}

void net_enum_ifaces(void)
{
	int rv, i = 0;
	unsigned long len = 15000;
	PIP_ADAPTER_INFO ifa, ifas;
	struct net_interface *iface, *tmp;

	if (!list_empty(&ifaces))
	{
		list_for_each_entry_safe(iface, tmp, &ifaces, list)
		{
			list_del(&iface->list);
			free(iface);
		}
	}

    do {
        ifas = (IP_ADAPTER_INFO *) malloc(len);

		if (!ifas)
			return;

        rv = GetAdaptersInfo(ifas, &len);

		if (rv == ERROR_SUCCESS)
			break;

        free(ifas);
        ifas = NULL;
    }
	while ((rv == ERROR_BUFFER_OVERFLOW) && (++i < 5));

	if (!ifas)
		return;

	for (ifa = ifas; ifa; ifa = ifa->Next)
	{
		if (ifa->AddressLength != ETH_ALEN)
			continue;

		/* Loopback and adapters without an IPv4 address cannot be used
		 * for broadcast based MAC-Telnet connections. */
		if (ifa->Type == MIB_IF_TYPE_LOOPBACK)
			continue;

		if (!ifa->IpAddressList.IpAddress.String[0] ||
		    !strcmp(ifa->IpAddressList.IpAddress.String, "0.0.0.0"))
			continue;

		iface = calloc(1, sizeof(*iface));

		if (!iface)
			continue;

		memcpy(iface->mac_addr, ifa->Address, sizeof(iface->mac_addr));
		strncpy(iface->name, ifa->AdapterName, sizeof(iface->name) - 1);
		iface->index = (unsigned int)ifa->Index;

		iface->ipv4_addr.s_addr =
			inet_addr(ifa->IpAddressList.IpAddress.String);

		iface->ipv4_mask.s_addr =
			inet_addr(ifa->IpAddressList.IpMask.String);

		iface->ipv4_bcast.s_addr =
			iface->ipv4_addr.s_addr | ~iface->ipv4_mask.s_addr;

		list_add_tail(&iface->list, &ifaces);
	}

	free(ifas);
}

int _net_select(int timeout, ...)
{
	va_list ap;
	SOCKET sock;
	struct timeval t;

	FD_ZERO(&selectset);

	va_start(ap, timeout);

	while (1)
	{
		sock = va_arg(ap, SOCKET);

		if (sock == INVALID_SOCKET)
			break;

		FD_SET(sock, &selectset);
	}

	va_end(ap);

	t.tv_sec = timeout / 1000;
	t.tv_usec = (timeout % 1000) * 1000;

	return select(-1, &selectset, NULL, NULL, &t);
}

int net_readable(SOCKET sock, int timeout)
{
	fd_set rset;
	struct timeval tv;

	if (sock == INVALID_SOCKET)
		return 0;

	/* Use a local fd_set: the global selectset is shared with the
	 * connection threads and racing on it can report a socket readable
	 * that is not, which then blocks forever in recvfrom(). */
	FD_ZERO(&rset);
	FD_SET(sock, &rset);

	if (timeout <= 0) {
		/* Caller already waited (negative) or asked for a poll (zero) */
		tv.tv_sec = 0;
		tv.tv_usec = 0;
	} else {
		tv.tv_sec = timeout / 1000;
		tv.tv_usec = (timeout % 1000) * 1000;
	}

	if (select(-1, &rset, NULL, NULL, &tv) == SOCKET_ERROR)
		return 0;

	return FD_ISSET(sock, &rset);
}
