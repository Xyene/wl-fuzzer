# Build: make -C harness/testclient
XDG := /usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml
CFLAGS ?= -O1 -g -Wall
WL := $(shell pkg-config --cflags --libs wayland-client)

wlfz-testclient: testclient.c xdg-shell-client-protocol.h xdg-shell-protocol.c
	$(CC) $(CFLAGS) -I. -o $@ testclient.c xdg-shell-protocol.c $(WL)

xdg-shell-client-protocol.h:
	wayland-scanner client-header $(XDG) $@

xdg-shell-protocol.c:
	wayland-scanner private-code $(XDG) $@
