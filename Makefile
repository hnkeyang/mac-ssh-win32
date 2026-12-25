TOOLPATH?=/usr/bin/i686-w64-mingw32-

CC=$(TOOLPATH)gcc
AR=$(TOOLPATH)ar
WINDRES=$(TOOLPATH)windres
#VERSION=\"git-$(shell git log -1 --format="%h" HEAD)\"
VERSION=\"0.2.1\"
CFLAGS+=-DWINVER=0x0600 -D_WIN32_WINNT=0x0600 -DPROGRAM_VERSION=$(VERSION)
LIBS_TELNET?=-L. -liphlpapi -lws2_32
LIBS_CONNECT?=-L. -liphlpapi -lws2_32 -lcomctl32 -mwindows
LIBS_SSH?=-lcrypt32 -lbcrypt

# Common object files
COMMON_OBJS=protocol.o interfaces.o mndp.o utils.o mactelnet_conn.o

# Bundled libvterm 0.3.3 core, compiled statically into macConnect.exe
LIBVTERM_DIR=libvterm
LIBVTERM_CFLAGS=-I$(LIBVTERM_DIR)/include
LIBVTERM_OBJS=$(patsubst $(LIBVTERM_DIR)/src/%.c,$(LIBVTERM_DIR)/src/%.o,$(wildcard $(LIBVTERM_DIR)/src/*.c))

# Bundled libssh2 submodule, built statically with the WinCNG crypto backend
LIBSSH2_DIR=libssh2
LIBSSH2_BUILD=$(LIBSSH2_DIR)/build
LIBSSH2_LIB=$(LIBSSH2_BUILD)/src/libssh2.a
LIBSSH2_CFLAGS=-I$(LIBSSH2_DIR)/include

all: mactelnet.exe macConnect.exe

macconnect.res: macconnect.rc macConnect.ico
	$(WINDRES) macconnect.rc -O coff -o macconnect.res

clean:
	rm -f *.a *.o *.exe *.res $(LIBVTERM_OBJS)

distclean: clean
	rm -rf $(LIBSSH2_BUILD)

%.o: %.c
	$(CC) -Wall -I. $(CFLAGS) -o $@ -c $<

macssh.o: macssh.c
	$(CC) -Wall -I. $(CFLAGS) -DNO_SSH -o $@ -c $<

ssh_conn.o: ssh_conn.c ssh_conn.h $(LIBSSH2_LIB)
	$(CC) -Wall -I. $(LIBSSH2_CFLAGS) $(CFLAGS) -o $@ -c $<

macconnect.o: macconnect.c
	$(CC) -Wall -I. $(LIBVTERM_CFLAGS) $(LIBSSH2_CFLAGS) $(CFLAGS) -o $@ -c $<

$(LIBVTERM_DIR)/src/%.o: $(LIBVTERM_DIR)/src/%.c
	$(CC) -Wall -Wno-attributes -O2 $(LIBVTERM_CFLAGS) $(CFLAGS) -o $@ -c $<

$(LIBSSH2_LIB):
	mkdir -p $(LIBSSH2_BUILD)
	cd $(LIBSSH2_BUILD) && cmake .. \
		-DCMAKE_SYSTEM_NAME=Windows \
		-DCMAKE_C_COMPILER=$(CC) \
		-DCMAKE_RC_COMPILER=$(WINDRES) \
		-DCRYPTO_BACKEND=WinCNG \
		-DENABLE_ECDSA_WINCNG=ON \
		-DBUILD_SHARED_LIBS=OFF \
		-DBUILD_STATIC_LIBS=ON \
		-DBUILD_TESTING=OFF \
		-DBUILD_EXAMPLES=OFF \
		-DENABLE_ZLIB_COMPRESSION=OFF \
		-DCMAKE_BUILD_TYPE=Release
	$(MAKE) -C $(LIBSSH2_BUILD)

# Command-line mactelnet tool
mactelnet.exe: macssh.o pgetopt.o $(COMMON_OBJS)
	$(CC) $(LDFLAGS) -s -o mactelnet.exe macssh.o pgetopt.o $(COMMON_OBJS) $(LIBS_TELNET)

# GUI macconnect tool (integrated terminal backed by libvterm and libssh2)
macConnect.exe: macconnect.o macconnect.res ssh_conn.o $(COMMON_OBJS) $(LIBVTERM_OBJS) $(LIBSSH2_LIB)
	$(CC) $(LDFLAGS) -s -o macConnect.exe macconnect.o macconnect.res ssh_conn.o $(COMMON_OBJS) $(LIBVTERM_OBJS) $(LIBSSH2_LIB) $(LIBS_CONNECT) $(LIBS_SSH)
