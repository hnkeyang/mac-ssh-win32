/*
	MacConnect - GUI MAC-Telnet Connect utility for Windows
	Copyright (C) 2024

	Based on MacSSH by Jo-Philipp Wich <jow@openwrt.org>

	This program is free software; you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at your option) any later version.
*/

#include <winsock2.h>
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <ipifcons.h>

#include "protocol.h"
#include "interfaces.h"
#include "utils.h"
#include "mndp.h"
#include "mactelnet_conn.h"
#include "ssh_conn.h"
#include "vterm.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

#define PROGRAM_NAME "MacConnect"
#ifndef PROGRAM_VERSION
#define PROGRAM_VERSION "1.0"
#endif

#define IDM_CONTEXT_COPY 4001
#define IDM_CONTEXT_CONNECT 4002
#define IDM_TERM_COPY 4101
#define IDM_TERM_PASTE 4102
#define IDM_TERM_SELECTALL 4103

#define IDC_MAC_ADDRESS 101
#define IDC_CONNECT_BTN 106
#define IDC_REFRESH_BTN 107
#define IDC_DEVICE_LIST 108
#define IDC_PROTO_COMBO 109
#define IDC_PORT_EDIT 110
#define IDC_USER_EDIT 111
#define IDC_PASS_EDIT 112
#define IDC_IFACE_COMBO 113

#define WM_MNDP_COMPLETE (WM_USER + 1)
#define WM_TERMINAL_DATA (WM_USER + 2)
#define WM_CONNECTION_STATUS (WM_USER + 3)

#define MAX_DEVICES 256
#define COL_LOCAL_IF 0
#define COL_MAC 1
#define COL_DEVICE_IF 2
#define COL_IP 3
#define COL_IPV6_LOCAL 4
#define COL_IDENTITY 5
#define COL_VERSION 6
#define COL_BOARD 7
#define COL_UPTIME 8

/* Terminal window defaults */
#define TERM_WIDTH 80
#define TERM_HEIGHT 25
#define CHAR_WIDTH 9
#define CHAR_HEIGHT 16
#define TERM_FONT_SIZE 14
#define CURSOR_BLINK_MS 500
#define SCROLLBACK_LINES 500
#define TERM_DEFAULT_TITLE "MacConnect Terminal"

enum connect_protocol {
	PROTO_MACTELNET = 0,
	PROTO_SSH = 1
};

/* Device info structure */
struct device_info {
	unsigned char mac[ETH_ALEN];
	unsigned int if_index;
	char mac_str[18];
	char ifname[MT_MNDP_MAX_STRING_LENGTH];
	char ip_str[16];
	char ipv6_local_str[INET6_ADDRSTRLEN];
	char ipv6_global_str[INET6_ADDRSTRLEN];
	char identity[MT_MNDP_MAX_STRING_LENGTH];
	char version[MT_MNDP_MAX_STRING_LENGTH];
	char platform[MT_MNDP_MAX_STRING_LENGTH];
	char hardware[MT_MNDP_MAX_STRING_LENGTH];
	unsigned int uptime;
};

/* One scrollback line captured from libvterm */
struct history_line {
	VTermScreenCell *cells;
	int cols;
};

/* Terminal structure: libvterm owns the screen state, GDI renders cells */
struct terminal {
	HWND hWnd;
	HANDLE hThread;
	VTerm *vt;
	VTermScreen *screen;
	VTermState *state;
	int rows;
	int cols;
	int cursor_x;
	int cursor_y;
	BOOL cursor_visible;
	BOOL cursor_blink;
	BOOL cursor_blink_on;
	int cursor_shape;
	BOOL mouse_mode;
	BOOL focus_report;
	BOOL altscreen;
	COLORREF default_fg;
	COLORREF default_bg;
	HFONT hFont;
	HFONT hFontBold;
	HFONT hFontItalic;
	HFONT hFontBoldItalic;
	HFONT hFontFallback;
	int char_w;
	int char_h;
	/* Scrollback ring buffer */
	struct history_line hist_lines[SCROLLBACK_LINES];
	int hist_head;
	int hist_count;
	unsigned long long hist_total;
	int scroll_offset;
	/* Selection state (logical line/column coordinates) */
	BOOL sel_active;
	BOOL sel_dragging;
	long long sel_anchor_line;
	int sel_anchor_col;
	long long sel_focus_line;
	int sel_focus_col;
	int sel_click_count;
	DWORD sel_last_click_time;
	long long sel_last_click_line;
	int sel_last_click_col;
	/* Window title fragments from OSC 0/2 */
	char title[256];
	int title_len;
	/* Input state */
	BOOL suppress_char;
	uint16_t pending_high;
	/* Interactive password prompt during SSH authentication */
	BOOL pwd_active;
	BOOL pwd_done;
	BOOL pwd_cancelled;
	char *pwd_buf;
	size_t pwd_buf_len;
	size_t pwd_pos;
	/* Responses / key bytes queued from libvterm output callback */
	char *out_buf;
	size_t out_len;
	size_t out_cap;
};

/* Connection context for callbacks */
struct conn_context {
	HWND hTerminal;
	HWND hStatus;
	mactelnet_conn_t *conn;
	int connected;
};

/* Global variables */
static HINSTANCE hInst;
static HWND hMainWnd;
static HWND hDeviceList;
static HWND hAddrEdit;
static HWND hConnectBtn;
static HWND hRefreshBtn;
static HWND hStatusBar;
static HWND hProtoCombo;
static HWND hPortEdit;
static HWND hUserEdit;
static HWND hPassEdit;
static HWND hIfaceCombo;
static HWND hAddrLabel;
static HWND hProtoLabel;
static HWND hPortLabel;
static HWND hUserLabel;
static HWND hPassLabel;
static HWND hIfaceLabel;
static int g_protocol = PROTO_MACTELNET;
static int g_active_protocol = PROTO_MACTELNET;
static int g_selected_device = -1;
static DWORD g_last_click_tick = 0;
static struct device_info devices[MAX_DEVICES];
static int device_count = 0;
static CRITICAL_SECTION device_cs;
static HANDLE hDiscoverThread = NULL;
static volatile BOOL discovering = FALSE;
static int g_clicked_column = 0;

/* Terminal window globals */
static struct terminal g_term = {0};
static struct conn_context g_conn_ctx = {0};
static mactelnet_conn_t g_conn;

/* Function prototypes */
static BOOL InitApplication(HINSTANCE hInstance);
static BOOL InitInstance(HINSTANCE hInstance, int nCmdShow);
static LRESULT CALLBACK MainWndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam);
static LRESULT CALLBACK TerminalWndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam);
static void CreateMainControls(HWND hWnd);
static void ResizeControls(HWND hWnd, int width, int height);
static void RefreshDeviceList(void);
static DWORD WINAPI DiscoverThreadProc(LPVOID lpParam);
static void AddDeviceToList(struct mndphost *host);
static void UpdateDeviceListView(void);
static void OnDeviceSelected(int index);
static void ApplyDeviceClick(int index, int column);
static void SetProtocol(int proto);
static int GetProtocol(void);
static unsigned int GetSelectedIfIndex(void);
static BOOL SelectInterfaceByIndex(unsigned int if_index);
static void PopulateInterfaceCombo(void);
static int ConnSend(const unsigned char *data, int len);
static int ConnResize(int cols, int rows);
static int ConnRun(int timeout_ms);
static void ConnDisconnect(void);
static int ConnConnected(void);
static void OnConnect(void);
static void FormatUptime(unsigned int uptime, char *buf, size_t buflen);
static void CopySelectedCellToClipboard(void);
static void CopySelectedRowToClipboard(void);

/* Terminal functions */
static BOOL CreateTerminalWindow(void);
static void TerminalPaint(HWND hWnd);
static void TerminalProcessData(const unsigned char *data, int len);
static void TerminalResetContent(void);
static void TerminalPasteClipboard(void);
static void TerminalCharInput(WPARAM wParam, VTermModifier mods);
static void TerminalFlushOutput(void);
static int TerminalPromptPassword(const char *message, char *password,
                                  size_t password_len, void *userdata);
static void TerminalResetScrollOnInput(void);
static void terminal_invalidate_cursor_cell(void);
static DWORD WINAPI TerminalThreadProc(LPVOID lpParam);

/* Connection callbacks */
static void OnDataReceived(const unsigned char *data, int len, void *userdata);
static void OnStatusChanged(int status, const char *msg, void *userdata);

/* WinMain entry point */
int APIENTRY WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow)
{
	MSG msg;
	WSADATA wsd;

	WSAStartup(MAKEWORD(2, 2), &wsd);

	INITCOMMONCONTROLSEX iccex;
	iccex.dwSize = sizeof(iccex);
	iccex.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
	InitCommonControlsEx(&iccex);

	InitializeCriticalSection(&device_cs);
	mactelnet_conn_init(&g_conn);

	if (!InitApplication(hInstance))
		return FALSE;

	if (!InitInstance(hInstance, nCmdShow))
		return FALSE;

	while (GetMessage(&msg, NULL, 0, 0)) {
		if (!IsDialogMessage(hMainWnd, &msg)) {
			TranslateMessage(&msg);
			DispatchMessage(&msg);
		}
	}

	DeleteCriticalSection(&device_cs);
	WSACleanup();

	return (int)msg.wParam;
}

/* Initialize application */
static BOOL InitApplication(HINSTANCE hInstance)
{
	WNDCLASSEX wcex;

	/* Main window class */
	wcex.cbSize = sizeof(WNDCLASSEX);
	wcex.style = CS_HREDRAW | CS_VREDRAW;
	wcex.lpfnWndProc = MainWndProc;
	wcex.cbClsExtra = 0;
	wcex.cbWndExtra = 0;
	wcex.hInstance = hInstance;
	wcex.hIcon = LoadIcon(hInstance, MAKEINTRESOURCE(1));
	wcex.hCursor = LoadCursor(NULL, IDC_ARROW);
	wcex.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
	wcex.lpszMenuName = NULL;
	wcex.lpszClassName = "MacConnectMainWnd";
	wcex.hIconSm = LoadIcon(hInstance, MAKEINTRESOURCE(1));

	if (!RegisterClassEx(&wcex))
		return FALSE;

	/* Terminal window class */
	wcex.lpfnWndProc = TerminalWndProc;
	wcex.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
	wcex.lpszClassName = "MacConnectTerminal";
	wcex.hCursor = LoadCursor(NULL, IDC_IBEAM);

	return RegisterClassEx(&wcex);
}

/* Initialize instance */
static BOOL InitInstance(HINSTANCE hInstance, int nCmdShow)
{
	hInst = hInstance;

	hMainWnd = CreateWindow(
		"MacConnectMainWnd",
		PROGRAM_NAME " v" PROGRAM_VERSION,
		WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME,
		CW_USEDEFAULT, 0, 900, 600,
		NULL, NULL, hInstance, NULL);

	if (!hMainWnd)
		return FALSE;

	ShowWindow(hMainWnd, nCmdShow);
	UpdateWindow(hMainWnd);

	return TRUE;
}

/* Create main window controls */
static void CreateMainControls(HWND hWnd)
{
	HFONT hFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

	/* Protocol selection (default MAC-Telnet) */
	hProtoLabel = CreateWindow("STATIC", "Protocol:",
		WS_VISIBLE | WS_CHILD | SS_LEFT,
		10, 12, 58, 20, hWnd, NULL, hInst, NULL);

	hProtoCombo = CreateWindow("COMBOBOX", "",
		WS_VISIBLE | WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
		70, 10, 105, 180, hWnd, (HMENU)IDC_PROTO_COMBO, hInst, NULL);

	SendMessage(hProtoCombo, CB_ADDSTRING, 0, (LPARAM)"MAC-Telnet");
	SendMessage(hProtoCombo, CB_ADDSTRING, 0, (LPARAM)"SSH");
	SendMessage(hProtoCombo, CB_SETCURSEL, PROTO_MACTELNET, 0);

	/* Address: MAC for MAC-Telnet, IPv4/IPv6/host for SSH */
	hAddrLabel = CreateWindow("STATIC", "MAC Address:",
		WS_VISIBLE | WS_CHILD | SS_LEFT,
		185, 12, 75, 20, hWnd, NULL, hInst, NULL);

	hAddrEdit = CreateWindow("EDIT", "",
		WS_VISIBLE | WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
		265, 10, 230, 20, hWnd, (HMENU)IDC_MAC_ADDRESS, hInst, NULL);

	/* SSH-only controls */
	hPortLabel = CreateWindow("STATIC", "Port:",
		WS_CHILD | SS_LEFT,
		505, 12, 34, 20, hWnd, NULL, hInst, NULL);

	hPortEdit = CreateWindow("EDIT", "22",
		WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_NUMBER,
		541, 10, 55, 20, hWnd, (HMENU)IDC_PORT_EDIT, hInst, NULL);

	hUserLabel = CreateWindow("STATIC", "User:",
		WS_CHILD | SS_LEFT,
		606, 12, 36, 20, hWnd, NULL, hInst, NULL);

	hUserEdit = CreateWindow("EDIT", "root",
		WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
		643, 10, 70, 20, hWnd, (HMENU)IDC_USER_EDIT, hInst, NULL);

	hPassLabel = CreateWindow("STATIC", "Password:",
		WS_CHILD | SS_LEFT,
		718, 12, 58, 20, hWnd, NULL, hInst, NULL);

	hPassEdit = CreateWindow("EDIT", "",
		WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
		778, 10, 102, 20, hWnd, (HMENU)IDC_PASS_EDIT, hInst, NULL);

	hIfaceLabel = CreateWindow("STATIC", "Interface:",
		WS_CHILD | SS_LEFT,
		10, 42, 65, 20, hWnd, NULL, hInst, NULL);

	hIfaceCombo = CreateWindow("COMBOBOX", "",
		WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
		78, 40, 270, 180, hWnd, (HMENU)IDC_IFACE_COMBO, hInst, NULL);

	PopulateInterfaceCombo();

	/* Connect button */
	hConnectBtn = CreateWindow("BUTTON", "Connect",
		WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
		360, 38, 100, 26, hWnd, (HMENU)IDC_CONNECT_BTN, hInst, NULL);

	/* Refresh button */
	hRefreshBtn = CreateWindow("BUTTON", "Refresh",
		WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
		470, 38, 100, 26, hWnd, (HMENU)IDC_REFRESH_BTN, hInst, NULL);

	/* Device list view */
	hDeviceList = CreateWindow(WC_LISTVIEW, "",
		WS_VISIBLE | WS_CHILD | WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
		10, 78, 860, 450, hWnd, (HMENU)IDC_DEVICE_LIST, hInst, NULL);
	
	ListView_SetExtendedListViewStyle(hDeviceList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
	
	/* Set up list view columns */
	LVCOLUMN lvc;
	lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
	
	lvc.iSubItem = COL_LOCAL_IF;
	lvc.pszText = "IfIdx";
	lvc.cx = 50;
	ListView_InsertColumn(hDeviceList, COL_LOCAL_IF, &lvc);
	
	lvc.iSubItem = COL_MAC;
	lvc.pszText = "MAC Address";
	lvc.cx = 115;
	ListView_InsertColumn(hDeviceList, COL_MAC, &lvc);
	
	lvc.iSubItem = COL_DEVICE_IF;
	lvc.pszText = "IfName";
	lvc.cx = 75;
	ListView_InsertColumn(hDeviceList, COL_DEVICE_IF, &lvc);
	
	lvc.iSubItem = COL_IP;
	lvc.pszText = "IP Address";
	lvc.cx = 105;
	ListView_InsertColumn(hDeviceList, COL_IP, &lvc);
	
	lvc.iSubItem = COL_IPV6_LOCAL;
	lvc.pszText = "IPv6";
	lvc.cx = 140;
	ListView_InsertColumn(hDeviceList, COL_IPV6_LOCAL, &lvc);
	
	lvc.iSubItem = COL_IDENTITY;
	lvc.pszText = "Identity";
	lvc.cx = 95;
	ListView_InsertColumn(hDeviceList, COL_IDENTITY, &lvc);
	
	lvc.iSubItem = COL_VERSION;
	lvc.pszText = "Version";
	lvc.cx = 70;
	ListView_InsertColumn(hDeviceList, COL_VERSION, &lvc);
	
	lvc.iSubItem = COL_BOARD;
	lvc.pszText = "Board";
	lvc.cx = 75;
	ListView_InsertColumn(hDeviceList, COL_BOARD, &lvc);
	
	lvc.iSubItem = COL_UPTIME;
	lvc.pszText = "Uptime";
	lvc.cx = 85;
	ListView_InsertColumn(hDeviceList, COL_UPTIME, &lvc);
	
	/* Status bar */
	hStatusBar = CreateWindow(STATUSCLASSNAME, NULL,
		WS_VISIBLE | WS_CHILD | SBARS_SIZEGRIP,
		0, 0, 0, 0, hWnd, NULL, hInst, NULL);
	
	int parts[] = { 300, 600, -1 };
	SendMessage(hStatusBar, SB_SETPARTS, 3, (LPARAM)parts);
	SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)"Ready");
	
	/* Set fonts */
	SendMessage(hProtoLabel, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hProtoCombo, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hAddrLabel, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hAddrEdit, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hPortLabel, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hPortEdit, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hUserLabel, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hUserEdit, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hPassLabel, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hPassEdit, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hIfaceLabel, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hIfaceCombo, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hConnectBtn, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hRefreshBtn, WM_SETFONT, (WPARAM)hFont, TRUE);
	SendMessage(hDeviceList, WM_SETFONT, (WPARAM)hFont, TRUE);
}

/* Resize controls */
static void ResizeControls(HWND hWnd, int width, int height)
{
	if (hDeviceList)
		SetWindowPos(hDeviceList, NULL, 10, 78, width - 40, height - 110, SWP_NOZORDER);

	if (hStatusBar)
		SendMessage(hStatusBar, WM_SIZE, 0, 0);
}

/* Format uptime */
static void FormatUptime(unsigned int uptime, char *buf, size_t buflen)
{
	int days = uptime / 86400;
	int hours = (uptime % 86400) / 3600;
	int mins = (uptime % 3600) / 60;
	int secs = uptime % 60;
	
	if (days > 0)
		snprintf(buf, buflen, "%dd %02d:%02d:%02d", days, hours, mins, secs);
	else
		snprintf(buf, buflen, "%02d:%02d:%02d", hours, mins, secs);
}

/* Add device to list */
static void AddDeviceToList(struct mndphost *host)
{
	if (device_count >= MAX_DEVICES)
		return;
	
	EnterCriticalSection(&device_cs);
	
	struct device_info *dev = &devices[device_count];
	memcpy(dev->mac, host->address, ETH_ALEN);
	dev->if_index = host->if_index;
	
	strncpy(dev->ifname, host->ifname ? host->ifname : "", sizeof(dev->ifname) - 1);
	dev->ifname[sizeof(dev->ifname) - 1] = '\0';
	
	snprintf(dev->mac_str, sizeof(dev->mac_str),
		"%02X:%02X:%02X:%02X:%02X:%02X",
		host->address[0], host->address[1], host->address[2],
		host->address[3], host->address[4], host->address[5]);
	
	if (host->has_ipv4 && host->ipv4_addr) {
		strncpy(dev->ip_str, inet_ntoa(*host->ipv4_addr), sizeof(dev->ip_str) - 1);
		dev->ip_str[sizeof(dev->ip_str) - 1] = '\0';
	} else {
		strcpy(dev->ip_str, "");
	}
	
	if (host->has_ipv6_local && host->ipv6_local) {
		inet_ntop(AF_INET6, host->ipv6_local, dev->ipv6_local_str, sizeof(dev->ipv6_local_str));
	} else {
		strcpy(dev->ipv6_local_str, "");
	}
	
	if (host->has_ipv6_global && host->ipv6_global) {
		inet_ntop(AF_INET6, host->ipv6_global, dev->ipv6_global_str, sizeof(dev->ipv6_global_str));
	} else {
		strcpy(dev->ipv6_global_str, "");
	}
	
	strncpy(dev->identity, host->identity ? host->identity : "", sizeof(dev->identity) - 1);
	dev->identity[sizeof(dev->identity) - 1] = '\0';
	
	strncpy(dev->version, host->version ? host->version : "", sizeof(dev->version) - 1);
	dev->version[sizeof(dev->version) - 1] = '\0';
	
	strncpy(dev->platform, host->platform ? host->platform : "", sizeof(dev->platform) - 1);
	dev->platform[sizeof(dev->platform) - 1] = '\0';
	
	strncpy(dev->hardware, host->hardware ? host->hardware : "", sizeof(dev->hardware) - 1);
	dev->hardware[sizeof(dev->hardware) - 1] = '\0';
	
	dev->uptime = host->uptime;
	
	device_count++;
	
	LeaveCriticalSection(&device_cs);
}

/* Update list view */
static void UpdateDeviceListView(void)
{
	char uptime_str[64];
	char if_str[16];
	
	EnterCriticalSection(&device_cs);
	
	ListView_DeleteAllItems(hDeviceList);
	
	for (int i = 0; i < device_count; i++) {
		LVITEM lvi;
		
		if (devices[i].if_index)
			snprintf(if_str, sizeof(if_str), "%u", devices[i].if_index);
		else
			if_str[0] = '\0';
		
		/* First column is the local interface index */
		lvi.mask = LVIF_TEXT | LVIF_PARAM;
		lvi.iItem = i;
		lvi.iSubItem = COL_LOCAL_IF;
		lvi.pszText = if_str;
		lvi.lParam = i;
		
		int item = ListView_InsertItem(hDeviceList, &lvi);
		
		ListView_SetItemText(hDeviceList, item, COL_MAC, devices[i].mac_str);
		ListView_SetItemText(hDeviceList, item, COL_DEVICE_IF, devices[i].ifname);
		ListView_SetItemText(hDeviceList, item, COL_IP, devices[i].ip_str);
		ListView_SetItemText(hDeviceList, item, COL_IPV6_LOCAL, devices[i].ipv6_local_str);
		ListView_SetItemText(hDeviceList, item, COL_IDENTITY, devices[i].identity);
		ListView_SetItemText(hDeviceList, item, COL_VERSION, devices[i].version);
		ListView_SetItemText(hDeviceList, item, COL_BOARD, devices[i].hardware);
		
		FormatUptime(devices[i].uptime, uptime_str, sizeof(uptime_str));
		ListView_SetItemText(hDeviceList, item, COL_UPTIME, uptime_str);
	}
	
	LeaveCriticalSection(&device_cs);
}

/* Discovery thread */
static DWORD WINAPI DiscoverThreadProc(LPVOID lpParam)
{
	struct mndphost *host;
	
	discovering = TRUE;
	
	mndp_free_hosts();
	net_enum_ifaces();
	
	int found = mndp_discover(3);
	
	if (found > 0) {
		list_for_each_entry(host, &mndphosts, list) {
			AddDeviceToList(host);
		}
	}
	
	PostMessage(hMainWnd, WM_MNDP_COMPLETE, (WPARAM)found, 0);
	
	discovering = FALSE;
	return 0;
}

/* Refresh device list */
static void RefreshDeviceList(void)
{
	if (discovering)
		return;
	
	/* Clear list immediately so the user sees a fresh start */
	ListView_DeleteAllItems(hDeviceList);
	EnterCriticalSection(&device_cs);
	device_count = 0;
	g_selected_device = -1;
	LeaveCriticalSection(&device_cs);
	
	SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)"Discovering devices...");
	EnableWindow(hRefreshBtn, FALSE);
	
	if (hDiscoverThread) {
		CloseHandle(hDiscoverThread);
	}
	
	hDiscoverThread = CreateThread(NULL, 0, DiscoverThreadProc, NULL, 0, NULL);
}

/* Insert an interface entry in ascending numeric ifindex order, keeping
 * "Auto" (0) at position 0. Returns the new or existing item index. */
static int InterfaceComboAddSorted(unsigned int if_index, const char *label)
{
	int count = (int)SendMessage(hIfaceCombo, CB_GETCOUNT, 0, 0);
	int i, pos;

	for (i = 1; i < count; i++) {
		unsigned int other = (unsigned int)SendMessage(hIfaceCombo, CB_GETITEMDATA, i, 0);

		if (other == if_index)
			return i;
		if (other > if_index)
			break;
	}

	pos = (int)SendMessage(hIfaceCombo, CB_INSERTSTRING, i, (LPARAM)label);
	if (pos >= 0)
		SendMessage(hIfaceCombo, CB_SETITEMDATA, pos, (LPARAM)if_index);
	return pos;
}

/* Populate the interface selector with local adapters (index + friendly name),
 * sorted by ifindex. The numeric index is stored as item data so it can be
 * used as the IPv6 sin6_scope_id for link-local fe80:: destinations. */
static void PopulateInterfaceCombo(void)
{
	ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
	IP_ADAPTER_ADDRESSES *adapters = NULL, *a;
	ULONG len = 0;
	int idx;

	SendMessage(hIfaceCombo, CB_RESETCONTENT, 0, 0);
	idx = (int)SendMessage(hIfaceCombo, CB_ADDSTRING, 0, (LPARAM)"Auto");
	if (idx >= 0)
		SendMessage(hIfaceCombo, CB_SETITEMDATA, idx, 0);

	if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, NULL, &len) == ERROR_BUFFER_OVERFLOW)
		adapters = (IP_ADAPTER_ADDRESSES *)calloc(1, len);

	if (adapters &&
	    GetAdaptersAddresses(AF_UNSPEC, flags, NULL, adapters, &len) == NO_ERROR) {
		for (a = adapters; a; a = a->Next) {
			unsigned int ifidx;
			char name[256] = "";
			char label[320];

			if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
				continue;

			ifidx = a->Ipv6IfIndex ? a->Ipv6IfIndex : a->IfIndex;
			if (!ifidx)
				continue;

			if (a->FriendlyName && a->FriendlyName[0]) {
				WideCharToMultiByte(CP_ACP, 0, a->FriendlyName, -1,
				                    name, sizeof(name), NULL, NULL);
			}

			snprintf(label, sizeof(label), "%u: %s", ifidx, name);
			InterfaceComboAddSorted(ifidx, label);
		}
	}

	free(adapters);
	SendMessage(hIfaceCombo, CB_SETCURSEL, 0, 0);
}

static int GetProtocol(void)
{
	return g_protocol;
}

static void SetProtocol(int proto)
{
	BOOL ssh = (proto == PROTO_SSH) ? TRUE : FALSE;
	int show = ssh ? SW_SHOW : SW_HIDE;

	g_protocol = proto;
	SendMessage(hProtoCombo, CB_SETCURSEL, proto, 0);
	SetWindowText(hAddrLabel, ssh ? "Host / IP:" : "MAC Address:");

	ShowWindow(hPortLabel, show);
	ShowWindow(hPortEdit, show);
	ShowWindow(hUserLabel, show);
	ShowWindow(hUserEdit, show);
	ShowWindow(hPassLabel, show);
	ShowWindow(hPassEdit, show);
	ShowWindow(hIfaceLabel, show);
	ShowWindow(hIfaceCombo, show);

	InvalidateRect(hMainWnd, NULL, TRUE);
}

static unsigned int GetSelectedIfIndex(void)
{
	int idx = (int)SendMessage(hIfaceCombo, CB_GETCURSEL, 0, 0);

	if (idx < 0)
		return 0;
	return (unsigned int)SendMessage(hIfaceCombo, CB_GETITEMDATA, idx, 0);
}

static BOOL SelectInterfaceByIndex(unsigned int if_index)
{
	int count, i;
	char label[64];

	if (!if_index) {
		SendMessage(hIfaceCombo, CB_SETCURSEL, 0, 0);
		return TRUE;
	}

	count = (int)SendMessage(hIfaceCombo, CB_GETCOUNT, 0, 0);
	for (i = 0; i < count; i++) {
		if ((unsigned int)SendMessage(hIfaceCombo, CB_GETITEMDATA, i, 0) == if_index) {
			SendMessage(hIfaceCombo, CB_SETCURSEL, i, 0);
			return TRUE;
		}
	}

	/* Keep the discovered interface selectable even if enumeration missed it */
	snprintf(label, sizeof(label), "%u", if_index);
	i = InterfaceComboAddSorted(if_index, label);
	if (i >= 0) {
		SendMessage(hIfaceCombo, CB_SETCURSEL, i, 0);
		return TRUE;
	}
	return FALSE;
}

/* Device selection */
static void ApplyDeviceClick(int index, int column)
{
	struct device_info *dev;

	if (index < 0 || index >= device_count)
		return;

	g_selected_device = index;
	dev = &devices[index];

	if (column == COL_MAC) {
		SetWindowText(hAddrEdit, dev->mac_str);
		SetProtocol(PROTO_MACTELNET);
	} else if (column == COL_IP && dev->ip_str[0]) {
		SetWindowText(hAddrEdit, dev->ip_str);
		SetProtocol(PROTO_SSH);
		SendMessage(hIfaceCombo, CB_SETCURSEL, 0, 0);
	} else if (column == COL_IPV6_LOCAL && dev->ipv6_local_str[0]) {
		SetWindowText(hAddrEdit, dev->ipv6_local_str);
		SetProtocol(PROTO_SSH);
		SelectInterfaceByIndex(dev->if_index);
	} else {
		/* Row selected via keyboard or another column: follow the active protocol */
		if (GetProtocol() == PROTO_MACTELNET) {
			SetWindowText(hAddrEdit, dev->mac_str);
		} else {
			if (dev->ipv6_local_str[0]) {
				SetWindowText(hAddrEdit, dev->ipv6_local_str);
				SelectInterfaceByIndex(dev->if_index);
			} else if (dev->ip_str[0]) {
				SetWindowText(hAddrEdit, dev->ip_str);
			}
		}
	}
}

static void OnDeviceSelected(int index)
{
	if (index < 0 || index >= device_count)
		return;

	/* NM_CLICK already handled the exact column that was clicked */
	if ((GetTickCount() - g_last_click_tick) < 200)
		return;

	ApplyDeviceClick(index, -1);
}

/* Copy functions */
static void CopySelectedCellToClipboard(void)
{
	int selected = ListView_GetNextItem(hDeviceList, -1, LVNI_SELECTED);
	if (selected < 0 || selected >= device_count)
		return;
	
	char buffer[256];
	LVITEM lvi;
	lvi.iItem = selected;
	lvi.iSubItem = g_clicked_column;
	lvi.mask = LVIF_TEXT;
	lvi.pszText = buffer;
	lvi.cchTextMax = sizeof(buffer);
	ListView_GetItem(hDeviceList, &lvi);
	
	if (!OpenClipboard(hMainWnd))
		return;
	
	EmptyClipboard();
	
	HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, strlen(buffer) + 1);
	if (hMem) {
		char *pMem = (char *)GlobalLock(hMem);
		if (pMem) {
			strcpy(pMem, buffer);
			GlobalUnlock(hMem);
			SetClipboardData(CF_TEXT, hMem);
		}
	}
	
	CloseClipboard();
}

static void CopySelectedRowToClipboard(void)
{
	int selected = ListView_GetNextItem(hDeviceList, -1, LVNI_SELECTED);
	if (selected < 0 || selected >= device_count)
		return;
	
	struct device_info *dev = &devices[selected];
	char buffer[512];
	char uptime_str[64];
	char if_str[16];
	
	if (dev->if_index)
		snprintf(if_str, sizeof(if_str), "%u", dev->if_index);
	else
		if_str[0] = '\0';
	
	FormatUptime(dev->uptime, uptime_str, sizeof(uptime_str));
	
	snprintf(buffer, sizeof(buffer),
		"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s",
		dev->mac_str, if_str, dev->ifname, dev->ip_str, dev->ipv6_local_str,
		dev->identity, dev->version, dev->hardware, uptime_str);
	
	if (!OpenClipboard(hMainWnd))
		return;
	
	EmptyClipboard();
	
	HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, strlen(buffer) + 1);
	if (hMem) {
		char *pMem = (char *)GlobalLock(hMem);
		if (pMem) {
			strcpy(pMem, buffer);
			GlobalUnlock(hMem);
			SetClipboardData(CF_TEXT, hMem);
		}
	}
	
	CloseClipboard();
}

/* Terminal window functions */

static void terminal_blank_cell(VTermScreenCell *cell)
{
	memset(cell, 0, sizeof(*cell));
	cell->width = 1;
	cell->chars[0] = ' ';
	cell->fg.type = VTERM_COLOR_DEFAULT_FG;
	cell->bg.type = VTERM_COLOR_DEFAULT_BG;
}

static void terminal_reset_selection_state(void)
{
	g_term.sel_active = FALSE;
	g_term.sel_dragging = FALSE;
	g_term.sel_anchor_line = 0;
	g_term.sel_anchor_col = 0;
	g_term.sel_focus_line = 0;
	g_term.sel_focus_col = 0;
	g_term.sel_click_count = 0;
	g_term.sel_last_click_time = 0;
	g_term.sel_last_click_line = 0;
	g_term.sel_last_click_col = 0;
}

static void terminal_clear_selection(void)
{
	BOOL had = g_term.sel_active || g_term.sel_dragging;

	g_term.sel_active = FALSE;
	g_term.sel_dragging = FALSE;
	if (had && g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
}

static void terminal_clear_history(void)
{
	int i;

	terminal_reset_selection_state();
	for (i = 0; i < SCROLLBACK_LINES; i++) {
		free(g_term.hist_lines[i].cells);
		g_term.hist_lines[i].cells = NULL;
		g_term.hist_lines[i].cols = 0;
	}
	g_term.hist_head = 0;
	g_term.hist_count = 0;
	g_term.hist_total = 0;
	g_term.scroll_offset = 0;
}

static void terminal_apply_default_colors(void)
{
	VTermColor fg, bg;

	if (!g_term.screen)
		return;

	vterm_color_rgb(&fg, GetRValue(g_term.default_fg), GetGValue(g_term.default_fg), GetBValue(g_term.default_fg));
	vterm_color_rgb(&bg, GetRValue(g_term.default_bg), GetGValue(g_term.default_bg), GetBValue(g_term.default_bg));
	vterm_screen_set_default_colors(g_term.screen, &fg, &bg);
}

static int terminal_history_push(int cols, const VTermScreenCell *cells)
{
	struct history_line *line;
	VTermScreenCell *copy = NULL;

	if (cols > 0 && cells) {
		copy = (VTermScreenCell *)malloc((size_t)cols * sizeof(VTermScreenCell));
		if (copy)
			memcpy(copy, cells, (size_t)cols * sizeof(VTermScreenCell));
	}

	line = &g_term.hist_lines[g_term.hist_head];
	free(line->cells);
	line->cells = copy;
	line->cols = copy ? cols : 0;

	g_term.hist_head = (g_term.hist_head + 1) % SCROLLBACK_LINES;
	if (g_term.hist_count < SCROLLBACK_LINES)
		g_term.hist_count++;
	g_term.hist_total++;

	/* Keep the viewport anchored while the user is scrolled back. */
	if (g_term.scroll_offset > 0) {
		if (g_term.scroll_offset < g_term.hist_count)
			g_term.scroll_offset++;
		else
			g_term.scroll_offset = g_term.hist_count;
	}

	return 1;
}

static int terminal_history_pop(int cols, VTermScreenCell *cells)
{
	struct history_line *line;
	int slot;
	int i;

	if (g_term.hist_count <= 0)
		return 0;

	slot = (g_term.hist_head - 1 + SCROLLBACK_LINES) % SCROLLBACK_LINES;
	line = &g_term.hist_lines[slot];

	for (i = 0; i < cols; i++) {
		if (line->cells && i < line->cols)
			cells[i] = line->cells[i];
		else
			terminal_blank_cell(&cells[i]);
	}

	free(line->cells);
	line->cells = NULL;
	line->cols = 0;
	g_term.hist_head = slot;
	g_term.hist_count--;
	if (g_term.hist_total > 0)
		g_term.hist_total--;
	if (g_term.scroll_offset > 0)
		g_term.scroll_offset--;
	terminal_reset_selection_state();

	return 1;
}

/* Fetch a cell for painting, either from the live screen or scrollback. */
static void terminal_get_paint_cell(int row, int col, VTermScreenCell *cell)
{
	if (g_term.scroll_offset > 0) {
		long long logical = (long long)g_term.hist_total + row - g_term.scroll_offset;

		if (logical < (long long)g_term.hist_total) {
			long long oldest = (long long)g_term.hist_total - (long long)g_term.hist_count;

			if (logical >= oldest) {
				int diff = (int)(g_term.hist_total - (unsigned long long)logical);
				int slot = (g_term.hist_head - diff) % SCROLLBACK_LINES;

				if (slot < 0)
					slot += SCROLLBACK_LINES;

				if (g_term.hist_lines[slot].cells && col < g_term.hist_lines[slot].cols) {
					*cell = g_term.hist_lines[slot].cells[col];
					return;
				}
			}

			terminal_blank_cell(cell);
			return;
		}

		{
			int live_row = row - g_term.scroll_offset;

			if (live_row >= 0 && live_row < g_term.rows && g_term.screen &&
			    vterm_screen_get_cell(g_term.screen, (VTermPos){ live_row, col }, cell))
				return;
		}

		terminal_blank_cell(cell);
		return;
	}

	if (g_term.screen &&
	    vterm_screen_get_cell(g_term.screen, (VTermPos){ row, col }, cell))
		return;

	terminal_blank_cell(cell);
}

static long long terminal_view_line(int view_row)
{
	return (long long)g_term.hist_total + (long long)view_row -
	       (long long)g_term.scroll_offset;
}

static int terminal_line_cols(long long line)
{
	if (line < (long long)g_term.hist_total) {
		long long oldest = (long long)g_term.hist_total - (long long)g_term.hist_count;

		if (line >= oldest) {
			long long diff = (long long)g_term.hist_total - line;
			int slot = (int)((g_term.hist_head - diff) % SCROLLBACK_LINES);

			if (slot < 0)
				slot += SCROLLBACK_LINES;
			if (g_term.hist_lines[slot].cells)
				return g_term.hist_lines[slot].cols;
		}
		return 0;
	}
	{
		long long live = line - (long long)g_term.hist_total;

		if (live >= 0 && live < g_term.rows)
			return g_term.cols;
	}
	return 0;
}

static void terminal_get_cell_by_line(long long line, int col, VTermScreenCell *cell)
{
	if (line < (long long)g_term.hist_total) {
		long long oldest = (long long)g_term.hist_total - (long long)g_term.hist_count;

		if (line >= oldest) {
			long long diff = (long long)g_term.hist_total - line;
			int slot = (int)((g_term.hist_head - diff) % SCROLLBACK_LINES);

			if (slot < 0)
				slot += SCROLLBACK_LINES;
			if (g_term.hist_lines[slot].cells && col >= 0 &&
			    col < g_term.hist_lines[slot].cols) {
				*cell = g_term.hist_lines[slot].cells[col];
				return;
			}
		}
		terminal_blank_cell(cell);
		return;
	}
	{
		int live_row = (int)(line - (long long)g_term.hist_total);

		if (live_row >= 0 && live_row < g_term.rows && g_term.screen &&
		    col >= 0 && col < g_term.cols &&
		    vterm_screen_get_cell(g_term.screen, (VTermPos){ live_row, col }, cell))
			return;
	}
	terminal_blank_cell(cell);
}

static BOOL terminal_selection_bounds(long long *sline, int *scol,
                                      long long *eline, int *ecol)
{
	if (!g_term.sel_active)
		return FALSE;

	if (g_term.sel_anchor_line < g_term.sel_focus_line ||
	    (g_term.sel_anchor_line == g_term.sel_focus_line &&
	     g_term.sel_anchor_col <= g_term.sel_focus_col)) {
		*sline = g_term.sel_anchor_line;
		*scol = g_term.sel_anchor_col;
		*eline = g_term.sel_focus_line;
		*ecol = g_term.sel_focus_col;
	} else {
		*sline = g_term.sel_focus_line;
		*scol = g_term.sel_focus_col;
		*eline = g_term.sel_anchor_line;
		*ecol = g_term.sel_anchor_col;
	}
	return TRUE;
}

static BOOL terminal_cell_selected(int view_row, int col)
{
	long long line, sline, eline;
	int scol, ecol;

	if (!terminal_selection_bounds(&sline, &scol, &eline, &ecol))
		return FALSE;

	line = terminal_view_line(view_row);
	if (line < sline || line > eline)
		return FALSE;
	if (sline == eline)
		return col >= scol && col <= ecol;
	if (line == sline)
		return col >= scol;
	if (line == eline)
		return col <= ecol;
	return TRUE;
}

static COLORREF terminal_resolve_color(VTermColor col, BOOL is_bg)
{
	if (col.type & VTERM_COLOR_DEFAULT_MASK)
		return is_bg ? g_term.default_bg : g_term.default_fg;

	if (VTERM_COLOR_IS_INDEXED(&col) && g_term.screen)
		vterm_screen_convert_color_to_rgb(g_term.screen, &col);

	if (VTERM_COLOR_IS_RGB(&col))
		return RGB(col.rgb.red, col.rgb.green, col.rgb.blue);

	return is_bg ? g_term.default_bg : g_term.default_fg;
}

static HFONT terminal_font_for_cell(const VTermScreenCell *cell, int width)
{
	if (width > 1 && g_term.hFontFallback)
		return g_term.hFontFallback;

	if (cell->attrs.bold && cell->attrs.italic && g_term.hFontBoldItalic)
		return g_term.hFontBoldItalic;
	if (cell->attrs.bold && g_term.hFontBold)
		return g_term.hFontBold;
	if (cell->attrs.italic && g_term.hFontItalic)
		return g_term.hFontItalic;
	return g_term.hFont;
}

static int terminal_cell_text(const VTermScreenCell *cell, wchar_t *out, int out_cap)
{
	int i;
	int n = 0;

	if (!cell || cell->chars[0] == 0 || cell->chars[0] == (uint32_t)-1)
		return 0;
	if (cell->chars[0] == ' ' && cell->chars[1] == 0)
		return 0;

	for (i = 0; i < VTERM_MAX_CHARS_PER_CELL && n < out_cap; i++) {
		uint32_t cp = cell->chars[i];

		if (cp == 0)
			break;
		if (cp == (uint32_t)-1)
			break;
		if (cp < 0x20 || cp == 0x7f)
			cp = ' ';

		if (cp <= 0xffff) {
			out[n++] = (wchar_t)cp;
		} else if (cp <= 0x10ffff && n + 1 < out_cap) {
			cp -= 0x10000;
			out[n++] = (wchar_t)(0xd800 + (cp >> 10));
			out[n++] = (wchar_t)(0xdc00 + (cp & 0x3ff));
		}
	}

	return n;
}

static void terminal_invalidate_cursor_cell(void)
{
	RECT r;

	if (!g_term.hWnd || g_term.scroll_offset > 0)
		return;
	if (g_term.char_w <= 0 || g_term.char_h <= 0)
		return;
	if (g_term.cursor_x < 0 || g_term.cursor_y < 0 ||
	    g_term.cursor_x >= g_term.cols || g_term.cursor_y >= g_term.rows)
		return;

	r.left = g_term.cursor_x * g_term.char_w;
	r.top = g_term.cursor_y * g_term.char_h;
	r.right = r.left + g_term.char_w;
	r.bottom = r.top + g_term.char_h;
	InvalidateRect(g_term.hWnd, &r, FALSE);
}

static void terminal_invalidate_cell_rect(int row, int col)
{
	RECT r;

	if (!g_term.hWnd || g_term.scroll_offset > 0)
		return;
	if (g_term.char_w <= 0 || g_term.char_h <= 0)
		return;
	if (row < 0 || col < 0 || row >= g_term.rows || col >= g_term.cols)
		return;

	r.left = col * g_term.char_w;
	r.top = row * g_term.char_h;
	r.right = r.left + g_term.char_w;
	r.bottom = r.top + g_term.char_h;
	InvalidateRect(g_term.hWnd, &r, FALSE);
}

static int terminal_cb_damage(VTermRect rect, void *user)
{
	RECT r;

	(void)user;

	if (!g_term.hWnd)
		return 1;
	if (g_term.scroll_offset > 0 || g_term.char_w <= 0 || g_term.char_h <= 0) {
		InvalidateRect(g_term.hWnd, NULL, FALSE);
		return 1;
	}

	r.left = rect.start_col * g_term.char_w;
	r.top = rect.start_row * g_term.char_h;
	r.right = rect.end_col * g_term.char_w;
	r.bottom = rect.end_row * g_term.char_h;
	InvalidateRect(g_term.hWnd, &r, FALSE);
	return 1;
}

static int terminal_cb_moverect(VTermRect dest, VTermRect src, void *user)
{
	(void)dest;
	(void)src;
	(void)user;

	if (g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
	return 1;
}

static int terminal_cb_movecursor(VTermPos pos, VTermPos oldpos, int visible, void *user)
{
	int old_x = g_term.cursor_x;
	int old_y = g_term.cursor_y;

	(void)oldpos;
	(void)user;

	g_term.cursor_x = pos.col;
	g_term.cursor_y = pos.row;
	g_term.cursor_visible = visible ? TRUE : FALSE;
	g_term.cursor_blink_on = TRUE;

	terminal_invalidate_cell_rect(old_y, old_x);
	terminal_invalidate_cursor_cell();
	return 1;
}

static int terminal_cb_settermprop(VTermProp prop, VTermValue *val, void *user)
{
	(void)user;

	switch (prop) {
	case VTERM_PROP_CURSORVISIBLE:
		g_term.cursor_visible = val->boolean ? TRUE : FALSE;
		terminal_invalidate_cursor_cell();
		break;

	case VTERM_PROP_CURSORBLINK:
		g_term.cursor_blink = val->boolean ? TRUE : FALSE;
		g_term.cursor_blink_on = TRUE;
		terminal_invalidate_cursor_cell();
		break;

	case VTERM_PROP_CURSORSHAPE:
		g_term.cursor_shape = val->number;
		terminal_invalidate_cursor_cell();
		break;

	case VTERM_PROP_ALTSCREEN:
		g_term.altscreen = val->boolean ? TRUE : FALSE;
		g_term.scroll_offset = 0;
		terminal_reset_selection_state();
		if (g_term.hWnd)
			InvalidateRect(g_term.hWnd, NULL, FALSE);
		break;

	case VTERM_PROP_TITLE:
		if (val->string.initial)
			g_term.title_len = 0;
		if (val->string.str && val->string.len > 0) {
			int n = (int)val->string.len;
			int room = (int)sizeof(g_term.title) - 1 - g_term.title_len;

			if (n > room)
				n = room;
			if (n > 0) {
				memcpy(g_term.title + g_term.title_len, val->string.str, (size_t)n);
				g_term.title_len += n;
			}
		}
		if (g_term.title_len >= 0 && g_term.title_len < (int)sizeof(g_term.title))
			g_term.title[g_term.title_len] = '\0';
		if (val->string.final && g_term.hWnd) {
			const char *title = g_term.title_len ? g_term.title : TERM_DEFAULT_TITLE;
			wchar_t wtitle[256];

			if (MultiByteToWideChar(CP_UTF8, 0, title, -1, wtitle, 256) > 0)
				SetWindowTextW(g_term.hWnd, wtitle);
			else
				SetWindowTextA(g_term.hWnd, title);
		}
		break;

	case VTERM_PROP_MOUSE:
		g_term.mouse_mode = (val->number != VTERM_PROP_MOUSE_NONE) ? TRUE : FALSE;
		break;

	case VTERM_PROP_FOCUSREPORT:
		g_term.focus_report = val->boolean ? TRUE : FALSE;
		break;

	case VTERM_PROP_REVERSE:
		if (g_term.hWnd)
			InvalidateRect(g_term.hWnd, NULL, FALSE);
		break;

	default:
		break;
	}

	return 1;
}

static int terminal_cb_bell(void *user)
{
	(void)user;
	MessageBeep(MB_OK);
	return 1;
}

static int terminal_cb_resize(int rows, int cols, void *user)
{
	(void)rows;
	(void)cols;
	(void)user;

	if (g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
	return 1;
}

static int terminal_cb_sb_pushline(int cols, const VTermScreenCell *cells, void *user)
{
	(void)user;
	return terminal_history_push(cols, cells);
}

static int terminal_cb_sb_popline(int cols, VTermScreenCell *cells, void *user)
{
	(void)user;
	return terminal_history_pop(cols, cells);
}

static int terminal_cb_sb_clear(void *user)
{
	(void)user;
	terminal_clear_history();
	if (g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
	return 1;
}

static void terminal_output_cb(const char *s, size_t len, void *user)
{
	(void)user;

	if (!s || len == 0)
		return;

	if (g_term.out_len + len > g_term.out_cap) {
		size_t new_cap = g_term.out_cap ? g_term.out_cap : 4096;
		char *new_buf;

		while (new_cap < g_term.out_len + len)
			new_cap *= 2;
		new_buf = (char *)realloc(g_term.out_buf, new_cap);
		if (!new_buf)
			return;
		g_term.out_buf = new_buf;
		g_term.out_cap = new_cap;
	}

	memcpy(g_term.out_buf + g_term.out_len, s, len);
	g_term.out_len += len;
}

static void TerminalFlushOutput(void)
{
	size_t off = 0;

	if (g_term.out_len == 0)
		return;

	if (g_conn_ctx.connected && ConnConnected()) {
		while (off < g_term.out_len) {
			size_t chunk = g_term.out_len - off;

			if (chunk > 1024)
				chunk = 1024;
			if (ConnSend((const unsigned char *)g_term.out_buf + off, (int)chunk) < 0)
				break;
			off += chunk;
		}
	}

	g_term.out_len = 0;
}

static void TerminalResetScrollOnInput(void)
{
	terminal_clear_selection();
	if (g_term.scroll_offset > 0) {
		g_term.scroll_offset = 0;
		if (g_term.hWnd)
			InvalidateRect(g_term.hWnd, NULL, FALSE);
	}
	if (!g_term.cursor_blink_on) {
		g_term.cursor_blink_on = TRUE;
		terminal_invalidate_cursor_cell();
	}
}

static BOOL TerminalCreateResources(void)
{
	HDC hdc;
	HFONT hOldFont;
	TEXTMETRIC tm;
	SIZE sz;

	g_term.default_fg = RGB(192, 192, 192);
	g_term.default_bg = RGB(0, 0, 0);
	g_term.rows = TERM_HEIGHT;
	g_term.cols = TERM_WIDTH;
	g_term.char_w = CHAR_WIDTH;
	g_term.char_h = CHAR_HEIGHT;

	g_term.hFont = CreateFont(
		-TERM_FONT_SIZE, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
		DEFAULT_CHARSET, OUT_OUTLINE_PRECIS, CLIP_DEFAULT_PRECIS,
		CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
	g_term.hFontBold = CreateFont(
		-TERM_FONT_SIZE, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
		DEFAULT_CHARSET, OUT_OUTLINE_PRECIS, CLIP_DEFAULT_PRECIS,
		CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
	g_term.hFontItalic = CreateFont(
		-TERM_FONT_SIZE, 0, 0, 0, FW_NORMAL, TRUE, FALSE, FALSE,
		DEFAULT_CHARSET, OUT_OUTLINE_PRECIS, CLIP_DEFAULT_PRECIS,
		CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
	g_term.hFontBoldItalic = CreateFont(
		-TERM_FONT_SIZE, 0, 0, 0, FW_BOLD, TRUE, FALSE, FALSE,
		DEFAULT_CHARSET, OUT_OUTLINE_PRECIS, CLIP_DEFAULT_PRECIS,
		CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
	g_term.hFontFallback = CreateFont(
		-TERM_FONT_SIZE, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
		DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
		CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Microsoft YaHei");

	if (!g_term.hFont)
		return FALSE;

	hdc = GetDC(g_term.hWnd);
	if (hdc) {
		hOldFont = (HFONT)SelectObject(hdc, g_term.hFont);
		if (GetTextMetrics(hdc, &tm)) {
			g_term.char_h = tm.tmHeight + tm.tmExternalLeading;
			g_term.char_w = tm.tmAveCharWidth;
			if (GetTextExtentPoint32W(hdc, L"MMMMMMMMMM", 10, &sz) && sz.cx > 0)
				g_term.char_w = (sz.cx + 5) / 10;
		}
		SelectObject(hdc, hOldFont);
		ReleaseDC(g_term.hWnd, hdc);
	}

	if (g_term.char_w <= 0)
		g_term.char_w = CHAR_WIDTH;
	if (g_term.char_h <= 0)
		g_term.char_h = CHAR_HEIGHT;

	g_term.vt = vterm_new(g_term.rows, g_term.cols);
	if (!g_term.vt)
		return FALSE;

	vterm_set_utf8(g_term.vt, 1);
	g_term.state = vterm_obtain_state(g_term.vt);
	g_term.screen = vterm_obtain_screen(g_term.vt);
	if (!g_term.screen)
		return FALSE;

	{
		static const VTermScreenCallbacks callbacks = {
			.damage = terminal_cb_damage,
			.moverect = terminal_cb_moverect,
			.movecursor = terminal_cb_movecursor,
			.settermprop = terminal_cb_settermprop,
			.bell = terminal_cb_bell,
			.resize = terminal_cb_resize,
			.sb_pushline = terminal_cb_sb_pushline,
			.sb_popline = terminal_cb_sb_popline,
			.sb_clear = terminal_cb_sb_clear,
		};
		vterm_screen_set_callbacks(g_term.screen, &callbacks, &g_term);
	}

	vterm_screen_enable_altscreen(g_term.screen, 1);
	vterm_screen_enable_reflow(g_term.screen, true);
	vterm_screen_set_damage_merge(g_term.screen, VTERM_DAMAGE_ROW);
	vterm_output_set_callback(g_term.vt, terminal_output_cb, &g_term);

	return TRUE;
}

static void TerminalDestroyResources(void)
{
	if (g_term.vt) {
		vterm_free(g_term.vt);
		g_term.vt = NULL;
		g_term.screen = NULL;
		g_term.state = NULL;
	}

	terminal_clear_history();
	free(g_term.out_buf);
	g_term.out_buf = NULL;
	g_term.out_len = 0;
	g_term.out_cap = 0;

	if (g_term.hFontBoldItalic) { DeleteObject(g_term.hFontBoldItalic); g_term.hFontBoldItalic = NULL; }
	if (g_term.hFontBold) { DeleteObject(g_term.hFontBold); g_term.hFontBold = NULL; }
	if (g_term.hFontItalic) { DeleteObject(g_term.hFontItalic); g_term.hFontItalic = NULL; }
	if (g_term.hFontFallback) { DeleteObject(g_term.hFontFallback); g_term.hFontFallback = NULL; }
	if (g_term.hFont) { DeleteObject(g_term.hFont); g_term.hFont = NULL; }
}

static void TerminalResetContent(void)
{
	terminal_clear_history();
	g_term.cursor_x = 0;
	g_term.cursor_y = 0;
	g_term.cursor_visible = TRUE;
	g_term.cursor_blink = TRUE;
	g_term.cursor_blink_on = TRUE;
	g_term.cursor_shape = VTERM_PROP_CURSORSHAPE_BLOCK;
	g_term.mouse_mode = FALSE;
	g_term.focus_report = FALSE;
	g_term.altscreen = FALSE;
	g_term.scroll_offset = 0;
	g_term.title_len = 0;
	g_term.title[0] = '\0';
	g_term.suppress_char = FALSE;
	g_term.pending_high = 0;
	g_term.out_len = 0;

	if (g_term.screen && g_term.state) {
		VTermValue val;
		/* Force the primary screen back if a previous session died in alt screen. */
		val.boolean = 0;
		vterm_state_set_termprop(g_term.state, VTERM_PROP_ALTSCREEN, &val);
		vterm_screen_reset(g_term.screen, 1);
		terminal_apply_default_colors();
	}

	g_term.cursor_x = 0;
	g_term.cursor_y = 0;
	g_term.cursor_blink_on = TRUE;
	g_term.scroll_offset = 0;

	if (g_term.hWnd) {
		SetWindowTextA(g_term.hWnd, TERM_DEFAULT_TITLE);
		InvalidateRect(g_term.hWnd, NULL, FALSE);
	}
}

static void TerminalPaint(HWND hWnd)
{
	PAINTSTRUCT ps;
	HDC hdc = BeginPaint(hWnd, &ps);
	RECT dirty = ps.rcPaint;
	HDC hdcMem;
	HBITMAP hBmp;
	HBITMAP hOldBmp;
	HBRUSH brush;
	RECT local;
	int dw, dh;
	int cw, ch;
	int row_start, row_end, col_start, col_end;
	int row, col;
	HFONT curFont = NULL;

	if (!g_term.vt || !g_term.screen || IsRectEmpty(&dirty)) {
		EndPaint(hWnd, &ps);
		return;
	}

	cw = g_term.char_w;
	ch = g_term.char_h;
	if (cw <= 0 || ch <= 0) {
		EndPaint(hWnd, &ps);
		return;
	}

	dw = dirty.right - dirty.left;
	dh = dirty.bottom - dirty.top;
	if (dw <= 0 || dh <= 0) {
		EndPaint(hWnd, &ps);
		return;
	}

	hdcMem = CreateCompatibleDC(hdc);
	hBmp = CreateCompatibleBitmap(hdc, dw, dh);
	hOldBmp = (HBITMAP)SelectObject(hdcMem, hBmp);

	brush = (HBRUSH)GetStockObject(DC_BRUSH);
	SetDCBrushColor(hdcMem, g_term.default_bg);
	local.left = 0;
	local.top = 0;
	local.right = dw;
	local.bottom = dh;
	FillRect(hdcMem, &local, brush);
	SetBkMode(hdcMem, TRANSPARENT);

	row_start = dirty.top / ch;
	if (row_start < 0)
		row_start = 0;
	row_end = (dirty.bottom + ch - 1) / ch;
	if (row_end > g_term.rows)
		row_end = g_term.rows;

	col_start = dirty.left / cw;
	if (col_start < 0)
		col_start = 0;
	col_end = (dirty.right + cw - 1) / cw;
	if (col_end > g_term.cols)
		col_end = g_term.cols;

	/* Do not start in the middle of a double-width character. */
	if (row_start < row_end && col_start > 0) {
		while (col_start > 0) {
			VTermScreenCell probe;
			terminal_get_paint_cell(row_start, col_start, &probe);
			if (probe.chars[0] == (uint32_t)-1)
				col_start--;
			else
				break;
		}
	}

	for (row = row_start; row < row_end; row++) {
		col = col_start;
		while (col < col_end) {
			VTermScreenCell cell;
			COLORREF fg, bg;
			int width;
			int x, y, w;
			wchar_t wbuf[64];
			int wlen;

			terminal_get_paint_cell(row, col, &cell);

			if (cell.chars[0] == (uint32_t)-1) {
				col++;
				continue;
			}

			width = cell.width >= 1 ? cell.width : 1;
			if (col + width > g_term.cols)
				width = g_term.cols - col;
			if (width < 1)
				width = 1;

			fg = terminal_resolve_color(cell.fg, FALSE);
			bg = terminal_resolve_color(cell.bg, TRUE);
			if (cell.attrs.reverse) {
				COLORREF tmp = fg;
				fg = bg;
				bg = tmp;
			}
			if (terminal_cell_selected(row, col)) {
				COLORREF tmp = fg;
				fg = bg;
				bg = tmp;
			}
			if (cell.attrs.conceal)
				fg = bg;

			x = col * cw - dirty.left;
			y = row * ch - dirty.top;
			w = width * cw;

			if (bg != g_term.default_bg) {
				RECT r;
				r.left = x;
				r.top = y;
				r.right = x + w;
				r.bottom = y + ch;
				SetDCBrushColor(hdcMem, bg);
				FillRect(hdcMem, &r, brush);
			}

			wlen = terminal_cell_text(&cell, wbuf, 64);
			if (wlen > 0 && !cell.attrs.conceal) {
				HFONT font = terminal_font_for_cell(&cell, width);
				if (font && font != curFont) {
					SelectObject(hdcMem, font);
					curFont = font;
				}
				SetTextColor(hdcMem, fg);
				ExtTextOutW(hdcMem, x, y, 0, NULL, wbuf, (UINT)wlen, NULL);
			}

			if (cell.attrs.underline && !cell.attrs.conceal) {
				RECT ur;
				SetDCBrushColor(hdcMem, fg);
				ur.left = x;
				ur.right = x + w;
				ur.bottom = y + ch;
				ur.top = ur.bottom - 1;
				FillRect(hdcMem, &ur, brush);
				if (cell.attrs.underline == VTERM_UNDERLINE_DOUBLE) {
					ur.bottom -= 1;
					ur.top = ur.bottom - 1;
					FillRect(hdcMem, &ur, brush);
				}
			}

			if (cell.attrs.strike && !cell.attrs.conceal) {
				RECT sr;
				SetDCBrushColor(hdcMem, fg);
				sr.left = x;
				sr.right = x + w;
				sr.top = y + ch / 2;
				sr.bottom = sr.top + 1;
				FillRect(hdcMem, &sr, brush);
			}

			col += width;
		}
	}

	if (g_term.scroll_offset == 0 && g_term.cursor_visible &&
	    (!g_term.cursor_blink || g_term.cursor_blink_on) &&
	    g_term.cursor_x >= 0 && g_term.cursor_y >= 0 &&
	    g_term.cursor_x < g_term.cols && g_term.cursor_y < g_term.rows) {
		RECT cur, inter;
		int cx = g_term.cursor_x * cw - dirty.left;
		int cy = g_term.cursor_y * ch - dirty.top;

		cur.left = cx;
		cur.top = cy;
		cur.right = cx + cw;
		cur.bottom = cy + ch;

		if (IntersectRect(&inter, &cur, &local)) {
			if (g_term.cursor_shape == VTERM_PROP_CURSORSHAPE_UNDERLINE) {
				RECT r;
				r.left = cx;
				r.right = cx + cw;
				r.bottom = cy + ch;
				r.top = r.bottom - 2;
				SetDCBrushColor(hdcMem, g_term.default_fg);
				FillRect(hdcMem, &r, brush);
			} else if (g_term.cursor_shape == VTERM_PROP_CURSORSHAPE_BAR_LEFT) {
				RECT r;
				r.left = cx;
				r.right = cx + 2;
				r.top = cy;
				r.bottom = cy + ch;
				SetDCBrushColor(hdcMem, g_term.default_fg);
				FillRect(hdcMem, &r, brush);
			} else {
				InvertRect(hdcMem, &cur);
			}
		}
	}

	BitBlt(hdc, dirty.left, dirty.top, dw, dh, hdcMem, 0, 0, SRCCOPY);

	SelectObject(hdcMem, hOldBmp);
	DeleteObject(hBmp);
	DeleteDC(hdcMem);
	EndPaint(hWnd, &ps);
}

static void TerminalPwdEcho(const char *s)
{
	TerminalProcessData((const unsigned char *)s, (int)strlen(s));
}

static void TerminalPwdChar(uint32_t cp)
{
	if (!g_term.pwd_active || !g_term.pwd_buf)
		return;
	if (cp < 0x20 || cp > 0x7e)
		return;
	if (g_term.pwd_pos + 1 >= g_term.pwd_buf_len)
		return;

	g_term.pwd_buf[g_term.pwd_pos++] = (char)cp;
	g_term.pwd_buf[g_term.pwd_pos] = '\0';
	TerminalPwdEcho("*");
}

/* Prompt for a password inside the terminal window during SSH authentication.
 * Runs a nested message loop restricted to the terminal so the main window
 * cannot be clicked while libssh2 is waiting for the reply. */
static int TerminalPromptPassword(const char *message, char *password,
                                  size_t password_len, void *userdata)
{
	MSG msg;

	(void)userdata;
	if (!g_term.vt || !g_term.hWnd)
		return -1;

	if (message && message[0])
		TerminalPwdEcho(message);

	g_term.pwd_active = TRUE;
	g_term.pwd_done = FALSE;
	g_term.pwd_cancelled = FALSE;
	g_term.pwd_buf = password;
	g_term.pwd_buf_len = password_len;
	g_term.pwd_pos = 0;
	password[0] = '\0';

	EnableWindow(hMainWnd, FALSE);
	SetForegroundWindow(g_term.hWnd);
	SetFocus(g_term.hWnd);

	while (!g_term.pwd_done && !g_term.pwd_cancelled) {
		if (!g_term.hWnd || !IsWindow(g_term.hWnd)) {
			g_term.pwd_cancelled = TRUE;
			break;
		}
		if (GetMessage(&msg, NULL, 0, 0) <= 0) {
			g_term.pwd_cancelled = TRUE;
			break;
		}
		if (msg.hwnd == g_term.hWnd || IsChild(g_term.hWnd, msg.hwnd)) {
			TranslateMessage(&msg);
			DispatchMessage(&msg);
		}
	}

	EnableWindow(hMainWnd, TRUE);
	g_term.pwd_active = FALSE;
	g_term.pwd_buf = NULL;
	return g_term.pwd_cancelled ? -1 : 0;
}

static void TerminalProcessData(const unsigned char *data, int len)
{
	const char *p;
	size_t remaining;

	if (!g_term.vt || !g_term.screen || !data || len <= 0)
		return;

	p = (const char *)data;
	remaining = (size_t)len;

	while (remaining > 0) {
		size_t used = vterm_input_write(g_term.vt, p, remaining);
		if (used == 0)
			break;
		p += used;
		remaining -= used;
	}

	vterm_screen_flush_damage(g_term.screen);
	TerminalFlushOutput();
}

static VTermModifier terminal_current_mods(void)
{
	VTermModifier mods = VTERM_MOD_NONE;

	if (GetKeyState(VK_SHIFT) & 0x8000)
		mods |= VTERM_MOD_SHIFT;
	if (GetKeyState(VK_CONTROL) & 0x8000)
		mods |= VTERM_MOD_CTRL;
	if (GetKeyState(VK_MENU) & 0x8000)
		mods |= VTERM_MOD_ALT;
	return mods;
}

static void TerminalCharInput(WPARAM wParam, VTermModifier mods)
{
	uint32_t cp = (uint32_t)wParam;

	if (!g_term.vt)
		return;

	if (cp >= 0xd800 && cp <= 0xdbff) {
		g_term.pending_high = (uint16_t)cp;
		return;
	}
	if (cp >= 0xdc00 && cp <= 0xdfff) {
		if (!g_term.pending_high) {
			g_term.pending_high = 0;
			return;
		}
		cp = 0x10000 + ((uint32_t)(g_term.pending_high - 0xd800) << 10) + (cp - 0xdc00);
		g_term.pending_high = 0;
	} else {
		g_term.pending_high = 0;
	}

	if (cp == 0)
		return;

	if (g_term.pwd_active) {
		TerminalPwdChar(cp);
		return;
	}

	TerminalResetScrollOnInput();
	vterm_keyboard_unichar(g_term.vt, cp, mods);
	TerminalFlushOutput();
}

static void TerminalPasteClipboard(void)
{
	HANDLE hData;
	const wchar_t *txt;
	const wchar_t *p;
	int batch = 0;

	if (!g_term.vt || !g_term.hWnd)
		return;
	if (!OpenClipboard(g_term.hWnd))
		return;

	hData = GetClipboardData(CF_UNICODETEXT);
	if (!hData) {
		CloseClipboard();
		return;
	}

	txt = (const wchar_t *)GlobalLock(hData);
	if (!txt) {
		CloseClipboard();
		return;
	}

	if (g_term.pwd_active) {
		for (p = txt; *p; p++) {
			if (*p == '\r' || *p == '\n')
				break;
			if (*p < 0x20 || *p > 0x7e)
				continue;
			TerminalPwdChar((uint32_t)*p);
		}
		GlobalUnlock(hData);
		CloseClipboard();
		return;
	}

	TerminalResetScrollOnInput();
	vterm_keyboard_start_paste(g_term.vt);

	for (p = txt; *p; p++) {
		uint32_t cp = (uint32_t)*p;

		if (cp >= 0xd800 && cp <= 0xdbff && p[1] >= 0xdc00 && p[1] <= 0xdfff) {
			cp = 0x10000 + ((cp - 0xd800) << 10) + ((uint32_t)p[1] - 0xdc00);
			p++;
		}

		if (cp == '\r') {
			if (p[1] == '\n')
				p++;
			cp = '\r';
		} else if (cp == '\n') {
			cp = '\r';
		}

		vterm_keyboard_unichar(g_term.vt, cp, VTERM_MOD_NONE);
		if (++batch >= 1024) {
			TerminalFlushOutput();
			batch = 0;
		}
	}

	vterm_keyboard_end_paste(g_term.vt);
	TerminalFlushOutput();
	GlobalUnlock(hData);
	CloseClipboard();
}

static BOOL terminal_wbuf_reserve(wchar_t **buf, size_t *len, size_t *cap, size_t need)
{
	if (*len + need > *cap) {
		size_t ncap = *cap ? *cap : 256;
		wchar_t *nb;

		while (ncap < *len + need)
			ncap *= 2;
		nb = (wchar_t *)realloc(*buf, ncap * sizeof(wchar_t));
		if (!nb)
			return FALSE;
		*buf = nb;
		*cap = ncap;
	}
	return TRUE;
}

static BOOL terminal_wbuf_add(wchar_t **buf, size_t *len, size_t *cap, wchar_t wc)
{
	if (!terminal_wbuf_reserve(buf, len, cap, 1))
		return FALSE;
	(*buf)[(*len)++] = wc;
	return TRUE;
}

static BOOL terminal_wbuf_add_cell(wchar_t **buf, size_t *len, size_t *cap,
                                   const VTermScreenCell *cell)
{
	int i;

	if (cell->chars[0] == 0)
		return terminal_wbuf_add(buf, len, cap, L' ');

	for (i = 0; i < VTERM_MAX_CHARS_PER_CELL; i++) {
		uint32_t cp = cell->chars[i];

		if (cp == 0 || cp == (uint32_t)-1)
			break;
		if (cp < 0x20 || cp == 0x7f)
			cp = ' ';
		if (cp <= 0xffff) {
			if (!terminal_wbuf_add(buf, len, cap, (wchar_t)cp))
				return FALSE;
		} else if (cp <= 0x10ffff) {
			cp -= 0x10000;
			if (!terminal_wbuf_add(buf, len, cap, (wchar_t)(0xd800 + (cp >> 10))) ||
			    !terminal_wbuf_add(buf, len, cap, (wchar_t)(0xdc00 + (cp & 0x3ff))))
				return FALSE;
		}
	}
	return TRUE;
}

static BOOL TerminalCopySelection(void)
{
	long long sline, eline, line;
	int scol, ecol;
	wchar_t *buf = NULL;
	size_t len = 0, cap = 0;
	HGLOBAL hMem;
	BOOL ok = TRUE;

	if (!g_term.hWnd || !terminal_selection_bounds(&sline, &scol, &eline, &ecol))
		return FALSE;

	for (line = sline; line <= eline && ok; line++) {
		int cols = terminal_line_cols(line);
		int first = (line == sline) ? scol : 0;
		int last = (line == eline) ? ecol : (cols > 0 ? cols - 1 : -1);
		size_t line_start = len;
		int col;

		if (first < 0)
			first = 0;
		if (cols > 0 && last >= cols)
			last = cols - 1;

		for (col = first; col <= last; ) {
			VTermScreenCell cell;
			int width;

			terminal_get_cell_by_line(line, col, &cell);
			if (cell.chars[0] == (uint32_t)-1) {
				col++;
				continue;
			}
			width = cell.width >= 1 ? cell.width : 1;
			if (!terminal_wbuf_add_cell(&buf, &len, &cap, &cell)) {
				ok = FALSE;
				break;
			}
			col += width;
		}

		while (len > line_start && buf[len - 1] == L' ')
			len--;

		if (ok && line < eline) {
			if (!terminal_wbuf_add(&buf, &len, &cap, L'\r') ||
			    !terminal_wbuf_add(&buf, &len, &cap, L'\n')) {
				ok = FALSE;
				break;
			}
		}
	}

	if (ok && !terminal_wbuf_reserve(&buf, &len, &cap, 1))
		ok = FALSE;
	if (!ok) {
		free(buf);
		return FALSE;
	}
	buf[len] = L'\0';

	if (!OpenClipboard(g_term.hWnd)) {
		free(buf);
		return FALSE;
	}

	EmptyClipboard();
	hMem = GlobalAlloc(GMEM_MOVEABLE, (len + 1) * sizeof(wchar_t));
	if (!hMem) {
		CloseClipboard();
		free(buf);
		return FALSE;
	}
	{
		wchar_t *dst = (wchar_t *)GlobalLock(hMem);

		if (!dst) {
			GlobalFree(hMem);
			CloseClipboard();
			free(buf);
			return FALSE;
		}
		memcpy(dst, buf, (len + 1) * sizeof(wchar_t));
		GlobalUnlock(hMem);
		if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
			GlobalFree(hMem);
			CloseClipboard();
			free(buf);
			return FALSE;
		}
	}

	CloseClipboard();
	free(buf);
	return TRUE;
}

static int terminal_normalize_view_col(int view_row, int col)
{
	VTermScreenCell cell;
	int cols = g_term.cols > 0 ? g_term.cols : 1;

	if (col < 0)
		col = 0;
	if (col >= cols)
		col = cols - 1;

	terminal_get_paint_cell(view_row, col, &cell);
	while (col > 0 && cell.chars[0] == (uint32_t)-1) {
		col--;
		terminal_get_paint_cell(view_row, col, &cell);
	}
	return col;
}

static BOOL terminal_cell_is_blank(long long line, int col)
{
	VTermScreenCell cell;

	terminal_get_cell_by_line(line, col, &cell);
	return cell.chars[0] == 0 ||
	       (cell.chars[0] == ' ' && cell.chars[1] == 0);
}

static void terminal_select_word_at(int view_row, int col)
{
	long long line = terminal_view_line(view_row);
	int cols = terminal_line_cols(line);
	int start, end;
	VTermScreenCell cell;

	if (cols <= 0) {
		terminal_clear_selection();
		return;
	}
	if (col < 0)
		col = 0;
	if (col >= cols)
		col = cols - 1;
	col = terminal_normalize_view_col(view_row, col);

	if (terminal_cell_is_blank(line, col)) {
		terminal_clear_selection();
		return;
	}

	start = col;
	while (start > 0) {
		VTermScreenCell probe;
		int w;

		terminal_get_cell_by_line(line, start - 1, &probe);
		if (probe.chars[0] == (uint32_t)-1) {
			start--;
			continue;
		}
		if (probe.chars[0] == 0 ||
		    (probe.chars[0] == ' ' && probe.chars[1] == 0))
			break;
		w = probe.width >= 1 ? probe.width : 1;
		start -= w;
		if (start < 0)
			start = 0;
	}

	terminal_get_cell_by_line(line, col, &cell);
	end = col + (cell.width >= 1 ? cell.width : 1) - 1;
	if (end >= cols)
		end = cols - 1;
	while (end + 1 < cols) {
		VTermScreenCell probe;
		int w;

		terminal_get_cell_by_line(line, end + 1, &probe);
		if (probe.chars[0] == (uint32_t)-1) {
			end++;
			continue;
		}
		if (probe.chars[0] == 0 ||
		    (probe.chars[0] == ' ' && probe.chars[1] == 0))
			break;
		w = probe.width >= 1 ? probe.width : 1;
		end += w;
		if (end >= cols)
			end = cols - 1;
	}

	g_term.sel_anchor_line = line;
	g_term.sel_anchor_col = start;
	g_term.sel_focus_line = line;
	g_term.sel_focus_col = end;
	g_term.sel_active = TRUE;
	g_term.sel_dragging = FALSE;
	if (g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
}

static void terminal_select_line_at(int view_row)
{
	long long line = terminal_view_line(view_row);
	int cols = terminal_line_cols(line);
	int end;

	if (cols <= 0)
		cols = g_term.cols;
	end = cols > 0 ? cols - 1 : 0;

	g_term.sel_anchor_line = line;
	g_term.sel_anchor_col = 0;
	g_term.sel_focus_line = line;
	g_term.sel_focus_col = end;
	g_term.sel_active = TRUE;
	g_term.sel_dragging = FALSE;
	if (g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
}

static void terminal_select_all(void)
{
	long long start = (long long)g_term.hist_total - (long long)g_term.hist_count;
	long long end = (long long)g_term.hist_total +
	                (g_term.rows > 0 ? g_term.rows - 1 : 0);

	g_term.sel_anchor_line = start;
	g_term.sel_anchor_col = 0;
	g_term.sel_focus_line = end;
	g_term.sel_focus_col = g_term.cols > 0 ? g_term.cols - 1 : 0;
	g_term.sel_active = TRUE;
	g_term.sel_dragging = FALSE;
	if (g_term.hWnd)
		InvalidateRect(g_term.hWnd, NULL, FALSE);
}

static void TerminalShowContextMenu(HWND hWnd, POINT screen_pt)
{
	HMENU hMenu = CreatePopupMenu();
	int cmd;

	if (!hMenu)
		return;

	AppendMenuA(hMenu, MF_STRING | (g_term.sel_active ? MF_ENABLED : MF_GRAYED),
	            IDM_TERM_COPY, "Copy\tCtrl+Shift+C");
	AppendMenuA(hMenu, MF_STRING, IDM_TERM_PASTE, "Paste\tShift+Insert");
	AppendMenuA(hMenu, MF_STRING, IDM_TERM_SELECTALL, "Select All\tCtrl+Shift+A");

	SetForegroundWindow(hWnd);
	cmd = TrackPopupMenu(hMenu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_TOPALIGN,
	                     screen_pt.x, screen_pt.y, 0, hWnd, NULL);
	DestroyMenu(hMenu);
	PostMessage(hWnd, WM_NULL, 0, 0);

	switch (cmd) {
	case IDM_TERM_COPY:
		TerminalCopySelection();
		break;
	case IDM_TERM_PASTE:
		TerminalPasteClipboard();
		break;
	case IDM_TERM_SELECTALL:
		terminal_select_all();
		break;
	default:
		break;
	}
}

static BOOL TerminalHandleSpecialKey(UINT vk, LPARAM lParam)
{
	VTermKey key = VTERM_KEY_NONE;
	VTermModifier mods;
	BOOL ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
	BOOL shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
	BOOL alt = (GetKeyState(VK_MENU) & 0x8000) != 0;

	if (!g_term.vt)
		return FALSE;

	if (g_term.pwd_active) {
		if (vk == VK_RETURN) {
			TerminalPwdEcho("\r\n");
			g_term.pwd_done = TRUE;
			g_term.suppress_char = TRUE;
			return TRUE;
		}
		if (vk == VK_BACK) {
			if (g_term.pwd_pos > 0) {
				g_term.pwd_pos--;
				g_term.pwd_buf[g_term.pwd_pos] = '\0';
				TerminalPwdEcho("\b \b");
			}
			g_term.suppress_char = TRUE;
			return TRUE;
		}
		if (vk == VK_ESCAPE || ((ctrl || alt) && vk == 'C')) {
			TerminalPwdEcho("\r\n");
			g_term.pwd_cancelled = TRUE;
			g_term.suppress_char = TRUE;
			return TRUE;
		}
		/* Let WM_CHAR deliver typed characters to TerminalPwdChar() */
		return FALSE;
	}

	if ((ctrl && shift && vk == 'C') || (ctrl && vk == VK_INSERT)) {
		/* Auto-repeat must not copy repeatedly. */
		if (!(lParam & (1 << 30)))
			TerminalCopySelection();
		g_term.suppress_char = TRUE;
		return TRUE;
	}
	if (ctrl && shift && vk == 'A') {
		if (!(lParam & (1 << 30)))
			terminal_select_all();
		g_term.suppress_char = TRUE;
		return TRUE;
	}
	if (ctrl && shift && vk == 'V') {
		/* Auto-repeat must not paste the clipboard repeatedly. */
		if (!(lParam & (1 << 30)))
			TerminalPasteClipboard();
		g_term.suppress_char = TRUE;
		return TRUE;
	}
	if (shift && vk == VK_INSERT) {
		if (!(lParam & (1 << 30)))
			TerminalPasteClipboard();
		g_term.suppress_char = TRUE;
		return TRUE;
	}
	if (alt && vk == VK_F4)
		return FALSE;

	switch (vk) {
	case VK_RETURN:
		key = (lParam & (1 << 24)) ? VTERM_KEY_KP_ENTER : VTERM_KEY_ENTER;
		break;
	case VK_TAB:
		key = VTERM_KEY_TAB;
		break;
	case VK_BACK:
		key = VTERM_KEY_BACKSPACE;
		break;
	case VK_ESCAPE:
		key = VTERM_KEY_ESCAPE;
		break;
	case VK_UP:
		key = VTERM_KEY_UP;
		break;
	case VK_DOWN:
		key = VTERM_KEY_DOWN;
		break;
	case VK_LEFT:
		key = VTERM_KEY_LEFT;
		break;
	case VK_RIGHT:
		key = VTERM_KEY_RIGHT;
		break;
	case VK_HOME:
		key = VTERM_KEY_HOME;
		break;
	case VK_END:
		key = VTERM_KEY_END;
		break;
	case VK_INSERT:
		key = VTERM_KEY_INS;
		break;
	case VK_DELETE:
		key = VTERM_KEY_DEL;
		break;
	case VK_PRIOR:
		key = VTERM_KEY_PAGEUP;
		break;
	case VK_NEXT:
		key = VTERM_KEY_PAGEDOWN;
		break;
	default:
		if (vk >= VK_F1 && vk <= VK_F12)
			key = VTERM_KEY_FUNCTION(vk - VK_F1 + 1);
		break;
	}

	if (key == VTERM_KEY_NONE)
		return FALSE;

	mods = terminal_current_mods();
	TerminalResetScrollOnInput();
	vterm_keyboard_key(g_term.vt, key, mods);
	TerminalFlushOutput();

	if (vk == VK_RETURN || vk == VK_TAB || vk == VK_BACK)
		g_term.suppress_char = TRUE;

	return TRUE;
}

static void TerminalMouseCell(LPARAM lParam, int *row, int *col)
{
	int x = GET_X_LPARAM(lParam);
	int y = GET_Y_LPARAM(lParam);
	int cw = g_term.char_w > 0 ? g_term.char_w : CHAR_WIDTH;
	int ch = g_term.char_h > 0 ? g_term.char_h : CHAR_HEIGHT;

	*col = x / cw;
	*row = y / ch;
	if (*col < 0) *col = 0;
	if (*row < 0) *row = 0;
	if (*col >= g_term.cols) *col = g_term.cols - 1;
	if (*row >= g_term.rows) *row = g_term.rows - 1;
}

static void TerminalMouseButton(int button, BOOL pressed)
{
	POINT pt;
	int row, col;
	VTermModifier mods;

	if (!g_term.vt || !g_term.mouse_mode)
		return;

	GetCursorPos(&pt);
	ScreenToClient(g_term.hWnd, &pt);
	TerminalMouseCell(MAKELPARAM(pt.x, pt.y), &row, &col);
	mods = terminal_current_mods();
	vterm_mouse_move(g_term.vt, row, col, mods);
	vterm_mouse_button(g_term.vt, button, pressed ? true : false, mods);
	TerminalFlushOutput();
}

static LRESULT CALLBACK TerminalWndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
	switch (message) {
	case WM_CREATE:
		g_term.hWnd = hWnd;
		if (!TerminalCreateResources()) {
			TerminalDestroyResources();
			return -1;
		}
		TerminalResetContent();

		/* Resize window to fit TERM_WIDTH x TERM_HEIGHT characters */
		{
			int client_w = TERM_WIDTH * g_term.char_w;
			int client_h = TERM_HEIGHT * g_term.char_h;
			RECT wr = { 0, 0, client_w, client_h };
			DWORD style = (DWORD)GetWindowLong(hWnd, GWL_STYLE);
			DWORD exstyle = (DWORD)GetWindowLong(hWnd, GWL_EXSTYLE);
			AdjustWindowRectEx(&wr, style, FALSE, exstyle);
			SetWindowPos(hWnd, NULL, 0, 0,
				wr.right - wr.left, wr.bottom - wr.top,
				SWP_NOMOVE | SWP_NOZORDER);
		}

		SetTimer(hWnd, 1, CURSOR_BLINK_MS, NULL);
		return 0;

	case WM_PAINT:
		TerminalPaint(hWnd);
		return 0;

	case WM_SIZE:
		if (wParam == SIZE_MINIMIZED || !g_term.vt)
			return 0;
		{
			int width = LOWORD(lParam);
			int height = HIWORD(lParam);
			int cw = g_term.char_w > 0 ? g_term.char_w : CHAR_WIDTH;
			int ch = g_term.char_h > 0 ? g_term.char_h : CHAR_HEIGHT;
			int cols = width / cw;
			int rows = height / ch;

			if (cols < 1) cols = 1;
			if (rows < 1) rows = 1;

			if (cols != g_term.cols || rows != g_term.rows) {
				g_term.cols = cols;
				g_term.rows = rows;
				g_term.scroll_offset = 0;
				terminal_reset_selection_state();
				vterm_set_size(g_term.vt, rows, cols);
				vterm_screen_flush_damage(g_term.screen);
				InvalidateRect(hWnd, NULL, FALSE);
				if (g_conn_ctx.connected && ConnConnected())
					ConnResize(cols, rows);
			}
		}
		return 0;

	case WM_GETMINMAXINFO:
		{
			MINMAXINFO *mmi = (MINMAXINFO *)lParam;
			int cw = g_term.char_w > 0 ? g_term.char_w : CHAR_WIDTH;
			int ch = g_term.char_h > 0 ? g_term.char_h : CHAR_HEIGHT;
			RECT wr = { 0, 0, cw * 20, ch * 5 };
			DWORD style = (DWORD)GetWindowLong(hWnd, GWL_STYLE);
			DWORD exstyle = (DWORD)GetWindowLong(hWnd, GWL_EXSTYLE);
			AdjustWindowRectEx(&wr, style, FALSE, exstyle);
			mmi->ptMinTrackSize.x = wr.right - wr.left;
			mmi->ptMinTrackSize.y = wr.bottom - wr.top;
		}
		return 0;

	case WM_SETFOCUS:
		if (g_term.vt && g_term.state) {
			vterm_state_focus_in(g_term.state);
			TerminalFlushOutput();
		}
		g_term.cursor_blink_on = TRUE;
		terminal_invalidate_cursor_cell();
		return 0;

	case WM_KILLFOCUS:
		if (g_term.vt && g_term.state) {
			vterm_state_focus_out(g_term.state);
			TerminalFlushOutput();
		}
		return 0;

	case WM_CHAR:
		if (g_term.suppress_char) {
			g_term.suppress_char = FALSE;
			return 0;
		}
		TerminalCharInput(wParam, VTERM_MOD_NONE);
		return 0;

	case WM_SYSCHAR:
		TerminalCharInput(wParam, VTERM_MOD_ALT);
		return 0;

	case WM_KEYDOWN:
		if (TerminalHandleSpecialKey((UINT)wParam, lParam))
			return 0;
		return DefWindowProc(hWnd, message, wParam, lParam);

	case WM_SYSKEYDOWN:
		if (TerminalHandleSpecialKey((UINT)wParam, lParam))
			return 0;
		return DefWindowProc(hWnd, message, wParam, lParam);

	case WM_KEYUP:
	case WM_SYSKEYUP:
		g_term.suppress_char = FALSE;
		return 0;

	case WM_LBUTTONDOWN:
		SetFocus(hWnd);
		if (g_term.mouse_mode && !(wParam & MK_SHIFT)) {
			SetCapture(hWnd);
			TerminalMouseButton(1, TRUE);
			return 0;
		}
		{
			int row, col;
			long long line;
			DWORD now = GetTickCount();

			TerminalMouseCell(lParam, &row, &col);
			col = terminal_normalize_view_col(row, col);
			line = terminal_view_line(row);

			if (line == g_term.sel_last_click_line &&
			    col == g_term.sel_last_click_col &&
			    (DWORD)(now - g_term.sel_last_click_time) <= GetDoubleClickTime()) {
				g_term.sel_click_count++;
				if (g_term.sel_click_count > 3)
					g_term.sel_click_count = 1;
			} else {
				g_term.sel_click_count = 1;
			}
			g_term.sel_last_click_time = now;
			g_term.sel_last_click_line = line;
			g_term.sel_last_click_col = col;

			if (g_term.sel_click_count == 2) {
				terminal_select_word_at(row, col);
			} else if (g_term.sel_click_count == 3) {
				terminal_select_line_at(row);
			} else {
				BOOL had = g_term.sel_active || g_term.sel_dragging;

				g_term.sel_active = FALSE;
				g_term.sel_anchor_line = line;
				g_term.sel_anchor_col = col;
				g_term.sel_focus_line = line;
				g_term.sel_focus_col = col;
				g_term.sel_dragging = TRUE;
				SetCapture(hWnd);
				if (had)
					InvalidateRect(hWnd, NULL, FALSE);
			}
		}
		return 0;

	case WM_RBUTTONDOWN:
		SetFocus(hWnd);
		if (g_term.mouse_mode && !(wParam & MK_SHIFT)) {
			SetCapture(hWnd);
			TerminalMouseButton(3, TRUE);
		}
		return 0;

	case WM_MBUTTONDOWN:
		SetFocus(hWnd);
		if (g_term.mouse_mode) {
			SetCapture(hWnd);
			TerminalMouseButton(2, TRUE);
		}
		return 0;

	case WM_LBUTTONUP:
		if (g_term.sel_dragging) {
			g_term.sel_dragging = FALSE;
			if (GetCapture() == hWnd)
				ReleaseCapture();
			return 0;
		}
		if (g_term.mouse_mode)
			TerminalMouseButton(1, FALSE);
		if (GetCapture() == hWnd)
			ReleaseCapture();
		return 0;

	case WM_RBUTTONUP:
		if (g_term.mouse_mode && GetCapture() == hWnd) {
			TerminalMouseButton(3, FALSE);
			ReleaseCapture();
			return 0;
		}
		if (GetCapture() == hWnd)
			ReleaseCapture();
		{
			POINT pt;

			pt.x = GET_X_LPARAM(lParam);
			pt.y = GET_Y_LPARAM(lParam);
			ClientToScreen(hWnd, &pt);
			TerminalShowContextMenu(hWnd, pt);
		}
		return 0;

	case WM_MBUTTONUP:
		if (g_term.mouse_mode)
			TerminalMouseButton(2, FALSE);
		if (GetCapture() == hWnd)
			ReleaseCapture();
		return 0;

	case WM_MOUSEMOVE:
		if (g_term.sel_dragging) {
			int row, col;
			long long line;

			TerminalMouseCell(lParam, &row, &col);
			col = terminal_normalize_view_col(row, col);
			line = terminal_view_line(row);
			if (line != g_term.sel_focus_line || col != g_term.sel_focus_col) {
				g_term.sel_focus_line = line;
				g_term.sel_focus_col = col;
				g_term.sel_active = (g_term.sel_anchor_line != line ||
				                     g_term.sel_anchor_col != col);
				InvalidateRect(hWnd, NULL, FALSE);
			}
			return 0;
		}
		if (g_term.vt && g_term.mouse_mode && !(wParam & MK_SHIFT)) {
			int row, col;
			TerminalMouseCell(lParam, &row, &col);
			vterm_mouse_move(g_term.vt, row, col, terminal_current_mods());
			TerminalFlushOutput();
		}
		return 0;

	case WM_CONTEXTMENU:
		if ((INT_PTR)lParam == -1 &&
		    !(g_term.mouse_mode && !(GetKeyState(VK_SHIFT) & 0x8000))) {
			RECT rc;
			POINT pt;

			GetWindowRect(hWnd, &rc);
			pt.x = rc.left + 20;
			pt.y = rc.top + 20;
			TerminalShowContextMenu(hWnd, pt);
		}
		return 0;

	case WM_MOUSEWHEEL:
		{
			int delta = GET_WHEEL_DELTA_WPARAM(wParam);

			if (!g_term.vt)
				return 0;

			if (g_term.mouse_mode && !(LOWORD(wParam) & MK_SHIFT)) {
				POINT pt;
				int row, col;
				int button = delta > 0 ? 4 : 5;
				int notches = abs(delta) / WHEEL_DELTA;
				int i;
				VTermModifier mods = terminal_current_mods();

				if (notches < 1)
					notches = 1;
				pt.x = GET_X_LPARAM(lParam);
				pt.y = GET_Y_LPARAM(lParam);
				ScreenToClient(hWnd, &pt);
				TerminalMouseCell(MAKELPARAM(pt.x, pt.y), &row, &col);
				vterm_mouse_move(g_term.vt, row, col, mods);
				for (i = 0; i < notches; i++)
					vterm_mouse_button(g_term.vt, button, true, mods);
				TerminalFlushOutput();
			} else if (!g_term.altscreen) {
				int lines = (delta / WHEEL_DELTA) * 3;
				if (lines == 0)
					lines = delta > 0 ? 3 : -3;
				g_term.scroll_offset += lines;
				if (g_term.scroll_offset < 0)
					g_term.scroll_offset = 0;
				if (g_term.scroll_offset > g_term.hist_count)
					g_term.scroll_offset = g_term.hist_count;
				InvalidateRect(hWnd, NULL, FALSE);
			}
		}
		return 0;

	case WM_TIMER:
		if (wParam == 1 && g_term.vt) {
			if (g_term.cursor_blink) {
				g_term.cursor_blink_on = !g_term.cursor_blink_on;
				terminal_invalidate_cursor_cell();
			} else if (!g_term.cursor_blink_on) {
				g_term.cursor_blink_on = TRUE;
				terminal_invalidate_cursor_cell();
			}
		}
		return 0;

	case WM_DESTROY:
		KillTimer(hWnd, 1);
		g_term.hWnd = NULL;
		TerminalDestroyResources();
		ConnDisconnect();
		g_conn_ctx.connected = 0;
		return 0;

	default:
		return DefWindowProc(hWnd, message, wParam, lParam);
	}
}

static DWORD WINAPI TerminalThreadProc(LPVOID lpParam)
{
	while (g_conn_ctx.connected && ConnConnected()) {
		if (ConnRun(10) < 0)
			break;
	}

	return 0;
}

static BOOL CreateTerminalWindow(void)
{
	if (g_term.hWnd && IsWindow(g_term.hWnd)) {
		/* Reuse the window but start from a blank screen so it cannot be
		 * mistaken for the previously connected device. */
		TerminalResetContent();
		SetForegroundWindow(g_term.hWnd);
		SetFocus(g_term.hWnd);
		return TRUE;
	}

	int width = TERM_WIDTH * CHAR_WIDTH + 20;
	int height = TERM_HEIGHT * CHAR_HEIGHT + 40;

	g_term.hWnd = CreateWindow(
		"MacConnectTerminal",
		TERM_DEFAULT_TITLE,
		WS_OVERLAPPEDWINDOW,
		CW_USEDEFAULT, CW_USEDEFAULT, width, height,
		NULL, NULL, hInst, NULL);
	
	if (!g_term.hWnd)
		return FALSE;
	
	ShowWindow(g_term.hWnd, SW_SHOW);
	UpdateWindow(g_term.hWnd);
	SetForegroundWindow(g_term.hWnd);
	SetFocus(g_term.hWnd);
	
	return TRUE;
}

/* Connection callbacks */
static void OnDataReceived(const unsigned char *data, int len, void *userdata)
{
	struct conn_context *ctx = (struct conn_context *)userdata;
	
	/* Post message to main thread to update terminal */
	(void)ctx;
	unsigned char *buf = malloc(len);
	if (buf) {
		memcpy(buf, data, len);
		PostMessage(hMainWnd, WM_TERMINAL_DATA, (WPARAM)buf, len);
	}
}

static void OnStatusChanged(int status, const char *msg, void *userdata)
{
	struct conn_context *ctx = (struct conn_context *)userdata;
	
	(void)ctx;
	PostMessage(hMainWnd, WM_CONNECTION_STATUS, (WPARAM)status, (LPARAM)_strdup(msg));
}

/* Transport dispatch: uses the protocol of the currently established session */
static int ConnSend(const unsigned char *data, int len)
{
	if (g_active_protocol == PROTO_SSH)
		return ssh_conn_send(data, len);
	return mactelnet_send(&g_conn, data, len);
}

static int ConnResize(int cols, int rows)
{
	if (g_active_protocol == PROTO_SSH)
		return ssh_conn_send_resize(cols, rows);
	return mactelnet_send_resize(&g_conn, cols, rows);
}

static int ConnRun(int timeout_ms)
{
	if (g_active_protocol == PROTO_SSH)
		return ssh_conn_run(timeout_ms);
	return mactelnet_run(&g_conn, timeout_ms);
}

static void ConnDisconnect(void)
{
	if (g_active_protocol == PROTO_SSH)
		ssh_conn_disconnect();
	else
		mactelnet_disconnect(&g_conn);
}

static int ConnConnected(void)
{
	if (g_active_protocol == PROTO_SSH)
		return ssh_conn_connected();
	return g_conn.connected;
}

static BOOL host_is_ipv6_linklocal(const char *host)
{
	struct in6_addr a6;
	char buf[256];
	const char *pct = strchr(host, '%');
	size_t n = pct ? (size_t)(pct - host) : strlen(host);

	if (n == 0 || n >= sizeof(buf))
		return FALSE;
	memcpy(buf, host, n);
	buf[n] = '\0';
	if (inet_pton(AF_INET6, buf, &a6) != 1)
		return FALSE;

	return (a6.s6_addr[0] == 0xfe && (a6.s6_addr[1] & 0xc0) == 0x80);
}

/* Handle connect */
static void OnConnect(void)
{
	char addr[256];
	int proto = GetProtocol();
	unsigned char mac[ETH_ALEN];
	unsigned int if_index = 0;
	struct in_addr server_addr;
	ssh_conn_config_t ssh_cfg;
	int i;

	addr[0] = '\0';
	GetWindowText(hAddrEdit, addr, sizeof(addr));

	if (proto == PROTO_MACTELNET) {
		if (!addr[0]) {
			MessageBox(hMainWnd, "Please select a device from the list.", "Error", MB_OK | MB_ICONWARNING);
			return;
		}
		if (!parse_mac(addr, mac)) {
			MessageBox(hMainWnd, "Invalid MAC address.", "Error", MB_OK | MB_ICONERROR);
			return;
		}

		/* Use the discovered interface and IPv4 unicast hint for this MAC
		 * when available. */
		server_addr.s_addr = 0;
		for (i = 0; i < device_count; i++) {
			if (memcmp(devices[i].mac, mac, ETH_ALEN) != 0)
				continue;
			if (!if_index)
				if_index = devices[i].if_index;
			if (!server_addr.s_addr && devices[i].ip_str[0]) {
				unsigned long a = inet_addr(devices[i].ip_str);
				if (a != INADDR_NONE)
					server_addr.s_addr = a;
			}
		}
	} else {
		char port_str[16];
		char *endptr = NULL;
		unsigned long port;

		GetWindowText(hPortEdit, port_str, sizeof(port_str));
		port = strtoul(port_str, &endptr, 10);

		if (!addr[0]) {
			MessageBox(hMainWnd, "Please enter an SSH host or select a device.", "Error", MB_OK | MB_ICONWARNING);
			return;
		}
		if (!port_str[0] || !endptr || *endptr != '\0' || port == 0 || port > 65535) {
			MessageBox(hMainWnd, "Invalid SSH port.", "Error", MB_OK | MB_ICONERROR);
			return;
		}

		if_index = GetSelectedIfIndex();
		/* A link-local fe80:: address requires a scope id; fall back to the
		 * interface the selected device was discovered on. */
		if (!if_index && !strchr(addr, '%') && host_is_ipv6_linklocal(addr) &&
		    g_selected_device >= 0 && g_selected_device < device_count)
			if_index = devices[g_selected_device].if_index;

		memset(&ssh_cfg, 0, sizeof(ssh_cfg));
		snprintf(ssh_cfg.host, sizeof(ssh_cfg.host), "%s", addr);
		ssh_cfg.port = (unsigned short)port;

		GetWindowText(hUserEdit, ssh_cfg.username, sizeof(ssh_cfg.username));
		if (!ssh_cfg.username[0])
			strcpy(ssh_cfg.username, "root");
		GetWindowText(hPassEdit, ssh_cfg.password, sizeof(ssh_cfg.password));
		ssh_cfg.if_index = if_index;
		ssh_cfg.password_cb = TerminalPromptPassword;
		ssh_cfg.password_ud = NULL;
	}

	/* Tear down the previous session first: end it on the device, stop the
	 * reader thread and discard output it already queued. Otherwise the new
	 * connection inherits the old terminal and looks like the device we
	 * connected to before. */
	g_conn_ctx.connected = 0;
	ConnDisconnect();

	if (g_term.hWnd && IsWindow(g_term.hWnd))
		DestroyWindow(g_term.hWnd);
	g_term.hWnd = NULL;

	if (g_term.hThread) {
		WaitForSingleObject(g_term.hThread, 2000);
		CloseHandle(g_term.hThread);
		g_term.hThread = NULL;
	}

	{
		MSG msg;
		while (PeekMessage(&msg, hMainWnd, WM_TERMINAL_DATA, WM_TERMINAL_DATA, PM_REMOVE))
			free((void *)msg.wParam);
		while (PeekMessage(&msg, hMainWnd, WM_CONNECTION_STATUS, WM_CONNECTION_STATUS, PM_REMOVE))
			free((void *)msg.lParam);
	}

	/* Create terminal window */
	if (!CreateTerminalWindow()) {
		MessageBox(hMainWnd, "Failed to create terminal window.", "Error", MB_OK | MB_ICONERROR);
		return;
	}

	/* Initialize connection */
	g_active_protocol = proto;
	mactelnet_conn_init(&g_conn);
	g_conn.server_ipv4 = server_addr;
	g_conn_ctx.connected = 1;
	g_conn_ctx.hTerminal = g_term.hWnd;
	g_conn_ctx.conn = &g_conn;

	/* Set callbacks */
	mactelnet_set_callbacks(OnDataReceived, OnStatusChanged, &g_conn_ctx);

	SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)"Connecting...");

	if (proto == PROTO_SSH) {
		char err[256];
		int ssh_rc;

		ssh_cfg.cols = g_term.cols;
		ssh_cfg.rows = g_term.rows;
		ssh_rc = ssh_conn_connect(&ssh_cfg, OnDataReceived, OnStatusChanged,
		                          &g_conn_ctx, err, sizeof(err));
		if (ssh_rc < 0) {
			if (g_term.hWnd) {
				DestroyWindow(g_term.hWnd);
				g_term.hWnd = NULL;
			}
			g_conn_ctx.connected = 0;
			SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)"Connection failed");
			MessageBox(hMainWnd, err, "SSH Connection Failed", MB_OK | MB_ICONERROR);
			if (ssh_rc == -2)
				SetFocus(hPassEdit);
			return;
		}
	} else {
		if (mactelnet_connect(&g_conn, mac, 5, if_index, g_term.cols, g_term.rows) < 0) {
			MessageBox(hMainWnd, "Failed to connect to device.\nPlease check the MAC address and try again.",
				"Connection Failed", MB_OK | MB_ICONERROR);
			if (g_term.hWnd) {
				DestroyWindow(g_term.hWnd);
				g_term.hWnd = NULL;
			}
			g_conn_ctx.connected = 0;
			SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)"Connection failed");
			return;
		}
	}

	/* Start terminal thread */
	g_term.hThread = CreateThread(NULL, 0, TerminalThreadProc, NULL, 0, NULL);

	if (if_index) {
		char status[64];
		snprintf(status, sizeof(status), "Connected (local if %u)", if_index);
		SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)status);
	} else {
		SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)"Connected");
	}
}

/* Main window procedure */
static LRESULT CALLBACK MainWndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
	switch (message) {
	case WM_CREATE:
		CreateMainControls(hWnd);
		PostMessage(hWnd, WM_COMMAND, IDC_REFRESH_BTN, 0);
		return 0;
	
	case WM_SIZE:
		ResizeControls(hWnd, LOWORD(lParam), HIWORD(lParam));
		return 0;
	
	case WM_COMMAND:
		switch (LOWORD(wParam)) {
		case IDC_CONNECT_BTN:
		case IDM_CONTEXT_CONNECT:
			OnConnect();
			return 0;

		case IDC_REFRESH_BTN:
			RefreshDeviceList();
			return 0;

		case IDC_PROTO_COMBO:
			if (HIWORD(wParam) == CBN_SELCHANGE)
				SetProtocol((int)SendMessage(hProtoCombo, CB_GETCURSEL, 0, 0));
			return 0;

		case IDM_CONTEXT_COPY:
			CopySelectedCellToClipboard();
			return 0;
		}
		return 0;

	case WM_NOTIFY:
		if (((LPNMHDR)lParam)->idFrom == IDC_DEVICE_LIST) {
			LPNMLISTVIEW pnmv = (LPNMLISTVIEW)lParam;
			if (pnmv->hdr.code == LVN_ITEMCHANGED) {
				if (pnmv->uNewState & LVIS_SELECTED) {
					OnDeviceSelected(pnmv->iItem);
				}
			}
			if (pnmv->hdr.code == NM_CLICK) {
				POINT pt;
				LVHITTESTINFO hit;

				GetCursorPos(&pt);
				ScreenToClient(hDeviceList, &pt);
				hit.pt = pt;
				ListView_SubItemHitTest(hDeviceList, &hit);
				if (hit.iItem >= 0) {
					g_last_click_tick = GetTickCount();
					ApplyDeviceClick(hit.iItem, hit.iSubItem);
				}
			}
			if (pnmv->hdr.code == NM_DBLCLK) {
				OnConnect();
			}
			if (pnmv->hdr.code == NM_RCLICK) {
				POINT pt;
				GetCursorPos(&pt);
				ScreenToClient(hDeviceList, &pt);

				LVHITTESTINFO hit;
				hit.pt = pt;
				ListView_SubItemHitTest(hDeviceList, &hit);

				if (hit.iItem >= 0) {
					ListView_SetItemState(hDeviceList, hit.iItem, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
					g_last_click_tick = GetTickCount();
					ApplyDeviceClick(hit.iItem, hit.iSubItem);

					g_clicked_column = hit.iSubItem;

					HMENU hMenu = CreatePopupMenu();
					AppendMenu(hMenu, MF_STRING, IDM_CONTEXT_COPY, "Copy");
					AppendMenu(hMenu, MF_STRING, IDM_CONTEXT_CONNECT, "Connect");

					GetCursorPos(&pt);
					TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hWnd, NULL);
					DestroyMenu(hMenu);
				}
			}
		}
		return 0;

	case WM_CHAR:
		/* Forward keyboard input to active terminal connection
		 * (handles case when main window has focus instead of terminal) */
		if (g_conn_ctx.connected && ConnConnected() && g_term.vt) {
			if (g_term.suppress_char)
				g_term.suppress_char = FALSE;
			else
				TerminalCharInput(wParam, VTERM_MOD_NONE);
		}
		return 0;
	
	case WM_MNDP_COMPLETE:
		/* Clear the flag here as well: the worker sets it right after
		 * posting, so a Refresh click that arrives in between would
		 * otherwise be ignored. */
		discovering = FALSE;
		UpdateDeviceListView();
		EnableWindow(hRefreshBtn, TRUE);
		
		char status[128];
		snprintf(status, sizeof(status), "Found %d device(s)", (int)wParam);
		SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)status);
		return 0;
	
	case WM_TERMINAL_DATA: {
		unsigned char *data = (unsigned char *)wParam;
		int len = (int)lParam;
		TerminalProcessData(data, len);
		free(data);
		return 0;
	}
	
	case WM_CONNECTION_STATUS: {
		char *msg = (char *)lParam;
		int status = (int)wParam;
		
		SendMessage(hStatusBar, SB_SETTEXT, 0, (LPARAM)msg);
		
		if (status == MT_STATUS_DISCONNECTED) {
			/* Clean disconnect (e.g. user typed 'exit') — close terminal silently */
			if (g_term.hWnd) {
				DestroyWindow(g_term.hWnd);
				g_term.hWnd = NULL;
			}
			g_conn_ctx.connected = 0;
		} else if (status == MT_STATUS_ERROR || status == MT_STATUS_TIMEOUT) {
			MessageBox(hMainWnd, msg, "Connection Error", MB_OK | MB_ICONERROR);
			if (g_term.hWnd) {
				DestroyWindow(g_term.hWnd);
				g_term.hWnd = NULL;
			}
			g_conn_ctx.connected = 0;
		}
		
		free(msg);
		return 0;
	}
	
	case WM_DESTROY:
		if (hDiscoverThread) {
			CloseHandle(hDiscoverThread);
		}
		ConnDisconnect();
		PostQuitMessage(0);
		return 0;
	
	default:
		return DefWindowProc(hWnd, message, wParam, lParam);
	}
}
