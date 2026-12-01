# sway target for the client build (included by client/Makefile).
TARGET_SRCS = ../targets/sway/ctl.c ../targets/sway/ctl_policy.c
# With SWAY_SRC set, the exact XMLs of that sway checkout and its
# subprojects are used first, matching its versions.
TARGET_XML = $(if $(SWAY_SRC),$(SWAY_SRC)/subprojects/wayland/protocol/wayland.xml \
	$(SWAY_SRC)/subprojects/wayland-protocols \
	$(SWAY_SRC)/subprojects/wlroots/protocol $(SWAY_SRC)/protocols)
TARGET_GLOBALS = ../targets/sway/globals.txt
