/*
	MacConnect - SSH transport backed by libssh2
	Copyright (C) 2026

	This program is free software; you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at your option) any later version.
*/

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <libssh2.h>

#include "ssh_conn.h"
#include "mactelnet_conn.h"

#define SSH_CONNECT_TIMEOUT_MS 5000
#define SSH_IO_TIMEOUT_MS      10000
#define SSH_MAX_AUTH_ATTEMPTS  3

struct ssh_state {
	CRITICAL_SECTION cs;
	BOOL cs_ready;
	LIBSSH2_SESSION *session;
	LIBSSH2_CHANNEL *channel;
	SOCKET sock;
	HANDLE hThread;
	DWORD thread_id;
	volatile BOOL active;
	volatile BOOL thread_running;
	mactelnet_data_cb_t data_cb;
	mactelnet_status_cb_t status_cb;
	void *userdata;
	/* Outbound data queued by the UI thread, flushed by the reader thread */
	unsigned char *out_buf;
	size_t out_len;
	size_t out_cap;
	BOOL resize_pending;
	int cols;
	int rows;
};

static struct ssh_state g_ssh = { 0 };
static BOOL g_libssh2_ready = FALSE;

/* State shared with the keyboard-interactive auth callback */
static ssh_password_cb_t g_kbd_password_cb = NULL;
static void *g_kbd_password_ud = NULL;
static const char *g_kbd_initial_password = NULL;
static int g_kbd_used_initial = 0;
static int g_kbd_attempts = 0;

static void ssh_set_error(char *errbuf, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	if (!errbuf || errlen == 0)
		return;

	va_start(ap, fmt);
	_vsnprintf_s(errbuf, errlen, _TRUNCATE, fmt, ap);
	va_end(ap);
}

static void ssh_session_error(LIBSSH2_SESSION *session, char *errbuf, size_t errlen,
                              const char *prefix)
{
	char *msg = NULL;
	int len = 0;

	if (session)
		libssh2_session_last_error(session, &msg, &len, 0);

	ssh_set_error(errbuf, errlen, "%s: %s", prefix,
	              (msg && len > 0) ? msg : "unknown libssh2 error");
}

static void ssh_cleanup_locked(void)
{
	if (g_ssh.channel) {
		libssh2_channel_free(g_ssh.channel);
		g_ssh.channel = NULL;
	}
	if (g_ssh.session) {
		libssh2_session_disconnect(g_ssh.session, "Normal Shutdown");
		libssh2_session_free(g_ssh.session);
		g_ssh.session = NULL;
	}
	if (g_ssh.sock != INVALID_SOCKET) {
		closesocket(g_ssh.sock);
		g_ssh.sock = INVALID_SOCKET;
	}
	free(g_ssh.out_buf);
	g_ssh.out_buf = NULL;
	g_ssh.out_len = 0;
	g_ssh.out_cap = 0;
	g_ssh.resize_pending = FALSE;
}

static void ssh_report_status(int status, const char *msg)
{
	mactelnet_status_cb_t cb = g_ssh.status_cb;
	void *ud = g_ssh.userdata;

	if (cb)
		cb(status, msg, ud);
}

/* Resolve an interface name to its IPv6 scope index (Windows interface index).
 * Avoids if_nametoindex() which is not consistently exported across MinGW
 * iphlpapi import libraries. */
static unsigned int ssh_ifname_to_index(const char *name)
{
	ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
	IP_ADAPTER_ADDRESSES *adapters = NULL, *a;
	ULONG len = 0;
	unsigned int index = 0;

	if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, NULL, &len) == ERROR_BUFFER_OVERFLOW)
		adapters = (IP_ADAPTER_ADDRESSES *)calloc(1, len);

	if (adapters &&
	    GetAdaptersAddresses(AF_UNSPEC, flags, NULL, adapters, &len) == NO_ERROR) {
		for (a = adapters; a; a = a->Next) {
			char aname[256] = "";

			if (a->FriendlyName && a->FriendlyName[0])
				WideCharToMultiByte(CP_ACP, 0, a->FriendlyName, -1, aname, sizeof(aname), NULL, NULL);
			if (_stricmp(aname, name) == 0) {
				index = a->Ipv6IfIndex ? a->Ipv6IfIndex : a->IfIndex;
				break;
			}
		}
	}

	free(adapters);
	return index;
}

/* Parse an IPv6/IPv4 literal or hostname and connect with a timeout.
 * scope_idx is applied as sin6_scope_id for IPv6 destinations, which is
 * required for link-local fe80:: addresses (equivalent to ssh user@fe80::x%idx). */
static SOCKET ssh_connect_socket(const char *host, unsigned short port,
                                 unsigned int if_index,
                                 char *errbuf, size_t errlen)
{
	char hostbuf[256];
	char portstr[16];
	char *pct;
	unsigned int scope = if_index;
	struct in6_addr a6;
	struct in_addr a4;
	SOCKET sock = INVALID_SOCKET;
	u_long nb = 1;
	int rc;

	snprintf(hostbuf, sizeof(hostbuf), "%s", host);

	/* Accept bracketed literals such as [fe80::1%12] */
	if (hostbuf[0] == '[') {
		char *end = strchr(hostbuf, ']');
		if (end) {
			*end = '\0';
			memmove(hostbuf, hostbuf + 1, strlen(hostbuf));
		}
	}

	/* Accept an explicit %scope suffix (numeric index or interface name) */
	pct = strchr(hostbuf, '%');
	if (pct) {
		*pct = '\0';
		if (pct[1] >= '0' && pct[1] <= '9')
			scope = (unsigned int)strtoul(pct + 1, NULL, 10);
		else
			scope = ssh_ifname_to_index(pct + 1);
	}

	if (!hostbuf[0]) {
		ssh_set_error(errbuf, errlen, "Empty SSH host");
		return INVALID_SOCKET;
	}

	snprintf(portstr, sizeof(portstr), "%u", (unsigned int)port);

	if (inet_pton(AF_INET6, hostbuf, &a6) == 1) {
		struct sockaddr_in6 addr;

		memset(&addr, 0, sizeof(addr));
		addr.sin6_family = AF_INET6;
		addr.sin6_port = htons(port);
		addr.sin6_addr = a6;
		addr.sin6_scope_id = scope;

		sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
		if (sock == INVALID_SOCKET) {
			ssh_set_error(errbuf, errlen, "socket(AF_INET6) failed: %d", WSAGetLastError());
			return INVALID_SOCKET;
		}

		ioctlsocket(sock, FIONBIO, &nb);
		rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
	} else if (inet_pton(AF_INET, hostbuf, &a4) == 1) {
		struct sockaddr_in addr;

		memset(&addr, 0, sizeof(addr));
		addr.sin_family = AF_INET;
		addr.sin_port = htons(port);
		addr.sin_addr = a4;

		sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (sock == INVALID_SOCKET) {
			ssh_set_error(errbuf, errlen, "socket(AF_INET) failed: %d", WSAGetLastError());
			return INVALID_SOCKET;
		}

		ioctlsocket(sock, FIONBIO, &nb);
		rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
	} else {
		struct addrinfo hints, *res = NULL, *rp;

		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;

		if (getaddrinfo(hostbuf, portstr, &hints, &res) != 0 || !res) {
			ssh_set_error(errbuf, errlen, "Cannot resolve host '%s'", hostbuf);
			return INVALID_SOCKET;
		}

		rc = SOCKET_ERROR;
		for (rp = res; rp; rp = rp->ai_next) {
			if (rp->ai_family == AF_INET6 && scope)
				((struct sockaddr_in6 *)rp->ai_addr)->sin6_scope_id = scope;

			sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
			if (sock == INVALID_SOCKET)
				continue;

			ioctlsocket(sock, FIONBIO, &nb);
			rc = connect(sock, rp->ai_addr, (int)rp->ai_addrlen);
			if (rc == 0 || WSAGetLastError() == WSAEWOULDBLOCK)
				break;

			closesocket(sock);
			sock = INVALID_SOCKET;
		}
		freeaddrinfo(res);

		if (sock == INVALID_SOCKET) {
			ssh_set_error(errbuf, errlen, "socket() failed for '%s': %d",
			              hostbuf, WSAGetLastError());
			return INVALID_SOCKET;
		}
	}

	if (rc == SOCKET_ERROR) {
		fd_set wset;
		struct timeval tv;
		int so_err = 0;
		int so_errlen = sizeof(so_err);

		FD_ZERO(&wset);
		FD_SET(sock, &wset);
		tv.tv_sec = SSH_CONNECT_TIMEOUT_MS / 1000;
		tv.tv_usec = (SSH_CONNECT_TIMEOUT_MS % 1000) * 1000;

		if (select(0, NULL, &wset, NULL, &tv) <= 0) {
			ssh_set_error(errbuf, errlen, "Connection to %s:%u timed out",
			              hostbuf, (unsigned int)port);
			closesocket(sock);
			return INVALID_SOCKET;
		}

		if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_errlen) != 0 ||
		    so_err != 0) {
			ssh_set_error(errbuf, errlen, "Connection to %s:%u failed: %d",
			              hostbuf, (unsigned int)port, so_err);
			closesocket(sock);
			return INVALID_SOCKET;
		}
	}

	/* Use blocking mode with socket timeouts during the libssh2 handshake */
	nb = 0;
	ioctlsocket(sock, FIONBIO, &nb);
	{
		DWORD timeout = SSH_IO_TIMEOUT_MS;
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
		setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout));
	}

	return sock;
}

static void ssh_kbd_callback(const char *name, int name_len,
                             const char *instruction, int instruction_len,
                             int num_prompts,
                             const LIBSSH2_USERAUTH_KBDINT_PROMPT *prompts,
                             LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
                             void **abstract)
{
	int i;

	(void)name;
	(void)name_len;
	(void)instruction;
	(void)instruction_len;
	(void)abstract;

	for (i = 0; i < num_prompts; i++) {
		char pwd[128] = "";
		const char *reply = pwd;
		const char *prompt = (prompts && prompts[i].text) ? prompts[i].text : "Password: ";

		if (i == 0 && !g_kbd_used_initial && g_kbd_initial_password &&
		    g_kbd_initial_password[0]) {
			reply = g_kbd_initial_password;
			g_kbd_used_initial = 1;
		} else if (g_kbd_password_cb) {
			char msg[512];

			if (g_kbd_attempts > 0)
				snprintf(msg, sizeof(msg), "Permission denied, please try again.\r\n%s", prompt);
			else
				snprintf(msg, sizeof(msg), "%s", prompt);

			if (g_kbd_password_cb(msg, pwd, sizeof(pwd), g_kbd_password_ud) != 0)
				reply = "";
		}

		responses[i].text = _strdup(reply);
		responses[i].length = (unsigned int)strlen(reply);
	}
	g_kbd_attempts++;
}

/* Returns 0 on success, 2 on authentication failure, -1 on other errors.
 * Up to SSH_MAX_AUTH_ATTEMPTS password attempts are allowed; subsequent
 * attempts are prompted through the terminal via cfg->password_cb. */
static int ssh_authenticate(LIBSSH2_SESSION *session, const ssh_conn_config_t *cfg,
                            char *errbuf, size_t errlen)
{
	const char *username = cfg->username;
	const char *initial = cfg->password;
	char *authlist;
	char *msg = NULL;
	char pwd[128];
	int len = 0;
	int errnum;
	int attempts = 0;
	int rc;

	if (libssh2_userauth_authenticated(session))
		return 0;

	/* libssh2_userauth_list() sends a "none" auth request first. Some servers
	 * (notably OpenWrt Dropbear with an empty root password) answer with
	 * SSH_MSG_USERAUTH_SUCCESS and return NULL, so authentication must be
	 * re-checked here before treating a NULL list as an error. */
	authlist = libssh2_userauth_list(session, username, (unsigned int)strlen(username));
	if (libssh2_userauth_authenticated(session))
		return 0;

	if (!authlist) {
		ssh_session_error(session, errbuf, errlen, "SSH authentication request failed");
		return -1;
	}

	if (strstr(authlist, "password")) {
		for (;;) {
			const char *pass;
			const char *prompt;

			if (attempts == 0 && initial[0]) {
				pass = initial;
			} else {
				if (!cfg->password_cb)
					break;
				if (attempts > 0)
					prompt = "Permission denied, please try again.\r\nPassword: ";
				else
					prompt = "Password: ";
				if (cfg->password_cb(prompt, pwd, sizeof(pwd), cfg->password_ud) != 0) {
					ssh_set_error(errbuf, errlen, "SSH authentication cancelled");
					return -1;
				}
				pass = pwd;
			}

			rc = libssh2_userauth_password_ex(session, username,
			                                  (unsigned int)strlen(username),
			                                  pass, (unsigned int)strlen(pass), NULL);
			if (rc == 0)
				return 0;

			attempts++;
			if (attempts >= SSH_MAX_AUTH_ATTEMPTS)
				break;
		}
	} else if (strstr(authlist, "keyboard-interactive")) {
		g_kbd_password_cb = cfg->password_cb;
		g_kbd_password_ud = cfg->password_ud;
		g_kbd_initial_password = initial;
		g_kbd_used_initial = 0;
		g_kbd_attempts = 0;

		rc = libssh2_userauth_keyboard_interactive_ex(session, username,
		                                             (unsigned int)strlen(username),
		                                             ssh_kbd_callback);
		attempts = g_kbd_attempts;
		g_kbd_password_cb = NULL;
		g_kbd_initial_password = NULL;
		if (rc == 0)
			return 0;
	}

	errnum = libssh2_session_last_errno(session);
	libssh2_session_last_error(session, &msg, &len, 0);
	if (msg && len > 0)
		ssh_set_error(errbuf, errlen,
		              "SSH authentication failed after %d attempt(s) for user '%s' "
		              "(methods: %s): %s",
		              attempts > 0 ? attempts : 1, username, authlist, msg);
	else
		ssh_set_error(errbuf, errlen,
		              "SSH authentication failed after %d attempt(s) for user '%s' "
		              "(methods: %s, libssh2 error %d)",
		              attempts > 0 ? attempts : 1, username, authlist, errnum);
	return 2;
}

static void ssh_flush_outbound(void)
{
	size_t off = 0;

	if (!g_ssh.channel || g_ssh.out_len == 0)
		return;

	while (off < g_ssh.out_len) {
		ssize_t n = libssh2_channel_write_ex(g_ssh.channel, 0,
		                                     (const char *)g_ssh.out_buf + off,
		                                     g_ssh.out_len - off);

		if (n == LIBSSH2_ERROR_EAGAIN || n == 0)
			break;
		if (n < 0) {
			g_ssh.out_len = 0;
			return;
		}
		off += (size_t)n;
	}

	if (off > 0) {
		g_ssh.out_len -= off;
		if (g_ssh.out_len > 0)
			memmove(g_ssh.out_buf, g_ssh.out_buf + off, g_ssh.out_len);
	}
}

static void ssh_apply_resize(void)
{
	if (!g_ssh.resize_pending || !g_ssh.channel)
		return;

	g_ssh.resize_pending = FALSE;
	libssh2_channel_request_pty_size(g_ssh.channel, g_ssh.cols, g_ssh.rows);
}

static DWORD WINAPI ssh_reader_thread(LPVOID lpParam)
{
	char buf[8192];
	int event = MT_STATUS_DISCONNECTED;
	char msg[256];

	(void)lpParam;

	while (g_ssh.active) {
		fd_set rset, wset;
		struct timeval tv;
		int dirs;
		int rc;

		EnterCriticalSection(&g_ssh.cs);
		dirs = g_ssh.session ? libssh2_session_block_directions(g_ssh.session) : 0;
		LeaveCriticalSection(&g_ssh.cs);

		FD_ZERO(&rset);
		FD_ZERO(&wset);
		FD_SET(g_ssh.sock, &rset);
		if ((dirs & LIBSSH2_SESSION_BLOCK_OUTBOUND) ||
		    (g_ssh.out_len > 0))
			FD_SET(g_ssh.sock, &wset);

		tv.tv_sec = 0;
		tv.tv_usec = 100000;
		rc = select(0, &rset, &wset, NULL, &tv);
		if (rc <= 0)
			continue;
		if (!g_ssh.active)
			break;

		EnterCriticalSection(&g_ssh.cs);
		if (!g_ssh.active || !g_ssh.channel || !g_ssh.session) {
			LeaveCriticalSection(&g_ssh.cs);
			break;
		}

		ssh_flush_outbound();
		ssh_apply_resize();

		for (;;) {
			ssize_t n = libssh2_channel_read_ex(g_ssh.channel, 0, buf, sizeof(buf));

			if (n > 0) {
				if (g_ssh.data_cb)
					g_ssh.data_cb((const unsigned char *)buf, (int)n, g_ssh.userdata);
				continue;
			}
			if (n == 0) {
				if (libssh2_channel_eof(g_ssh.channel)) {
					event = MT_STATUS_DISCONNECTED;
					snprintf(msg, sizeof(msg), "SSH connection closed");
					g_ssh.active = FALSE;
				}
				break;
			}
			if (n == LIBSSH2_ERROR_EAGAIN)
				break;
			event = MT_STATUS_ERROR;
			ssh_session_error(g_ssh.session, msg, sizeof(msg), "SSH read error");
			g_ssh.active = FALSE;
			break;
		}

		LeaveCriticalSection(&g_ssh.cs);
	}

	/* Notify the UI about the closed session before releasing resources */
	if (event == MT_STATUS_DISCONNECTED || event == MT_STATUS_ERROR)
		ssh_report_status(event, msg);

	EnterCriticalSection(&g_ssh.cs);
	ssh_cleanup_locked();
	g_ssh.thread_running = FALSE;
	LeaveCriticalSection(&g_ssh.cs);

	return 0;
}

int ssh_conn_connect(const ssh_conn_config_t *cfg,
                     mactelnet_data_cb_t data_cb,
                     mactelnet_status_cb_t status_cb,
                     void *userdata,
                     char *errbuf, size_t errlen)
{
	u_long nb = 1;
	int rc;

	if (errbuf && errlen)
		errbuf[0] = '\0';

	if (!g_ssh.cs_ready) {
		InitializeCriticalSection(&g_ssh.cs);
		g_ssh.cs_ready = TRUE;
	}

	if (!g_libssh2_ready) {
		if (libssh2_init(0) != 0) {
			ssh_set_error(errbuf, errlen, "libssh2_init failed");
			return -1;
		}
		g_libssh2_ready = TRUE;
	}

	ssh_conn_disconnect();

	if (!cfg || !cfg->host[0]) {
		ssh_set_error(errbuf, errlen, "No SSH host specified");
		return -1;
	}

	EnterCriticalSection(&g_ssh.cs);
	g_ssh.sock = ssh_connect_socket(cfg->host, cfg->port ? cfg->port : 22,
	                                cfg->if_index, errbuf, errlen);
	if (g_ssh.sock == INVALID_SOCKET) {
		LeaveCriticalSection(&g_ssh.cs);
		return -1;
	}

	g_ssh.session = libssh2_session_init_ex(NULL, NULL, NULL, NULL);
	if (!g_ssh.session) {
		ssh_set_error(errbuf, errlen, "libssh2_session_init failed");
		goto fail;
	}

	rc = libssh2_session_handshake(g_ssh.session, g_ssh.sock);
	if (rc != 0) {
		ssh_session_error(g_ssh.session, errbuf, errlen, "SSH handshake failed");
		goto fail;
	}

	{
		int auth_rc = ssh_authenticate(g_ssh.session, cfg, errbuf, errlen);
		g_kbd_password_cb = NULL;
		g_kbd_initial_password = NULL;
		if (auth_rc != 0) {
			rc = (auth_rc == 2) ? -2 : -1;
			goto fail;
		}
	}

	g_ssh.channel = libssh2_channel_open_session(g_ssh.session);
	if (!g_ssh.channel) {
		ssh_session_error(g_ssh.session, errbuf, errlen, "SSH channel open failed");
		goto fail;
	}

	rc = libssh2_channel_request_pty_ex(g_ssh.channel, "xterm", 5, NULL, 0,
	                                    cfg->cols > 0 ? cfg->cols : 80,
	                                    cfg->rows > 0 ? cfg->rows : 25,
	                                    0, 0);
	if (rc != 0) {
		ssh_session_error(g_ssh.session, errbuf, errlen, "SSH PTY request failed");
		goto fail;
	}

	rc = libssh2_channel_shell(g_ssh.channel);
	if (rc != 0) {
		ssh_session_error(g_ssh.session, errbuf, errlen, "SSH shell request failed");
		goto fail;
	}

	/* Switch to non-blocking I/O for the interactive session */
	libssh2_session_set_blocking(g_ssh.session, 0);
	ioctlsocket(g_ssh.sock, FIONBIO, &nb);

	g_ssh.data_cb = data_cb;
	g_ssh.status_cb = status_cb;
	g_ssh.userdata = userdata;
	g_ssh.active = TRUE;
	g_ssh.thread_running = TRUE;

	g_ssh.hThread = CreateThread(NULL, 0, ssh_reader_thread, NULL, 0, &g_ssh.thread_id);
	if (!g_ssh.hThread) {
		g_ssh.active = FALSE;
		g_ssh.thread_running = FALSE;
		ssh_set_error(errbuf, errlen, "Failed to create SSH reader thread");
		goto fail;
	}

	LeaveCriticalSection(&g_ssh.cs);
	return 0;

fail:
	ssh_cleanup_locked();
	LeaveCriticalSection(&g_ssh.cs);
	return -1;
}

int ssh_conn_send(const unsigned char *data, int len)
{
	if (!data || len <= 0)
		return 0;

	EnterCriticalSection(&g_ssh.cs);
	if (!g_ssh.active || !g_ssh.channel) {
		LeaveCriticalSection(&g_ssh.cs);
		return -1;
	}

	if (g_ssh.out_len + (size_t)len > g_ssh.out_cap) {
		size_t cap = g_ssh.out_cap ? g_ssh.out_cap : 4096;
		unsigned char *buf;

		while (cap < g_ssh.out_len + (size_t)len)
			cap *= 2;
		buf = (unsigned char *)realloc(g_ssh.out_buf, cap);
		if (!buf) {
			LeaveCriticalSection(&g_ssh.cs);
			return -1;
		}
		g_ssh.out_buf = buf;
		g_ssh.out_cap = cap;
	}

	memcpy(g_ssh.out_buf + g_ssh.out_len, data, (size_t)len);
	g_ssh.out_len += (size_t)len;
	LeaveCriticalSection(&g_ssh.cs);

	return len;
}

int ssh_conn_send_resize(int cols, int rows)
{
	EnterCriticalSection(&g_ssh.cs);
	if (g_ssh.active && g_ssh.channel) {
		g_ssh.cols = cols;
		g_ssh.rows = rows;
		g_ssh.resize_pending = TRUE;
	}
	LeaveCriticalSection(&g_ssh.cs);
	return 0;
}

int ssh_conn_run(int timeout_ms)
{
	Sleep(timeout_ms > 0 ? timeout_ms : 10);
	return ssh_conn_connected() ? 0 : -1;
}

int ssh_conn_connected(void)
{
	return g_ssh.active ? 1 : 0;
}

void ssh_conn_disconnect(void)
{
	HANDLE hThread = NULL;

	if (!g_ssh.cs_ready)
		return;

	EnterCriticalSection(&g_ssh.cs);
	if (!g_ssh.session && !g_ssh.channel && g_ssh.sock == INVALID_SOCKET) {
		LeaveCriticalSection(&g_ssh.cs);
		return;
	}

	g_ssh.active = FALSE;
	if (g_ssh.sock != INVALID_SOCKET)
		shutdown(g_ssh.sock, SD_BOTH);
	hThread = g_ssh.hThread;
	g_ssh.hThread = NULL;
	LeaveCriticalSection(&g_ssh.cs);

	if (hThread) {
		WaitForSingleObject(hThread, 3000);
		CloseHandle(hThread);
	}

	/* The reader thread normally performs cleanup on exit; handle the case
	 * where it was never started (failed connect) or did not finish in time. */
	EnterCriticalSection(&g_ssh.cs);
	if (!g_ssh.thread_running)
		ssh_cleanup_locked();
	LeaveCriticalSection(&g_ssh.cs);
}
