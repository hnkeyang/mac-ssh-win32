MAC SSH client for Windows
==============================

This is a MAC-SSH client for Windows based on
[MAC-Telnet](https://github.com/aouyar/MAC-Telnet) from
[aouyar](https://github.com/aouyar) (_Ali Onur Uyar_) which is an SSH-enabled
version of the original MAC-Telnet implementation from
[haakonnessjoen](https://github.com/haakonnessjoen) (_Håkon Nessjøen_).

The code handles the layer 2 UDP connection and MNDP discovery portion of the
MAC-Telnet protocol to allow tunneling SSH connections to an SSH enabled
MAC-Telnet server.

The GUI `macConnect.exe` supports both MAC-Telnet and SSH; its SSH transport is
provided by the [libssh2](https://github.com/libssh2/libssh2) submodule (WinCNG
crypto backend, statically linked). The CLI `mactelnet.exe` still uses the
embedded PuTTY "plink.exe" utility for SSH tunneling.

Parts of the code are taken from the 
[OpenWrt libubox project](http://git.openwrt.org/?p=project/libubox.git).

Command line processing is provided by a portable variant of a free IBM getopt()
implementation, see pgetopt.c for licensing details.


Licensing
---------

See the _LICENSE_ file for licensing information on the MAC-SSH code in
macssh.c, protocol.c, interfaces.c and mndp.c .

The libubox routines in utils.c are available under a MIT style license, see
the source file for details.

Portable getopt is provided as-is and free of use, see pgetopt.c for details.


Building
--------

Compiling MAC-SSH has been tested on Debian 7 using the "gcc-mingw32" package.
If you intend to build it on other distributions or with other variants of the
MinGW toolchain you might need to change the TOOLPATH variable in Makefile to
suit your needs.

apt-get install gcc-mingw-w64 cmake

Clone with submodules and execute "make":

    git clone --recurse-submodules <this-repo>
    make

This produces `macConnect.exe` (GUI with MAC-Telnet and SSH) and
`mactelnet.exe` (CLI). The first build configures and compiles the `libssh2`
submodule into `libssh2/build/src/libssh2.a` using CMake and the WinCNG crypto
backend (no external crypto library required).

In `macConnect.exe`, choose the protocol from the dropdown (default
MAC-Telnet). With SSH, enter the host/IP, port (default 22), user (default
root), optional password and the local network interface when connecting to a
link-local IPv6 address (`fe80::...`). Clicking a discovered device's MAC,
IPv4 or IPv6 cell fills the corresponding address and selects the protocol;
clicking IPv6 also selects the interface from the IfIdx column.


Download
--------

You can find a precompiled version of "macssh.exe" on
[subsignal.org](http://luci.subsignal.org/~jow/mac-ssh-win32/).
