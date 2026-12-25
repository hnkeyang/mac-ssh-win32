/*
	MacConnect - SSH transport backed by libssh2
	Copyright (C) 2026

	This program is free software; you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at your option) any later version.
*/

#ifndef _SSH_CONN_H
#define _SSH_CONN_H

#include <winsock2.h>
#include "mactelnet_conn.h"

/* Display `message` (may be empty) and read a password line from the terminal.
 * Returns 0 on input, -1 if the user cancelled or closed the terminal. */
typedef int (*ssh_password_cb_t)(const char *message, char *password,
                                 size_t password_len, void *userdata);

typedef struct {
	char host[256];          /* IPv4, IPv6 (optionally with %scope), or hostname */
	char username[64];
	char password[128];
	unsigned short port;     /* 22 by default */
	unsigned int if_index;   /* IPv6 scope id / interface index, 0 = auto */
	int cols;
	int rows;
	ssh_password_cb_t password_cb;
	void *password_ud;
} ssh_conn_config_t;

/* Returns 0 on success, -1 on connection error, -2 on authentication failure. */
int ssh_conn_connect(const ssh_conn_config_t *cfg,
                     mactelnet_data_cb_t data_cb,
                     mactelnet_status_cb_t status_cb,
                     void *userdata,
                     char *errbuf, size_t errlen);
int ssh_conn_send(const unsigned char *data, int len);
int ssh_conn_send_resize(int cols, int rows);
int ssh_conn_run(int timeout_ms);
void ssh_conn_disconnect(void);
int ssh_conn_connected(void);

#endif /* _SSH_CONN_H */
