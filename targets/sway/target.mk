# sway target for the client build (included by client/Makefile).
TARGET_SRCS = ../targets/sway/ctl.c ../targets/sway/ctl_policy.c
# With SWAY_SRC set, the exact XMLs of that sway checkout and its
# subprojects are used first, matching its versions. Without it, those a
# sway build installed (build.sh: wayland and wayland-protocols, under
# $WLFZ_SWAY_BUILDS/inst-*/opt/sway/share), if there is one: the system's
# may be older than what that sway advertises.
SWAY_BUILDS ?= $(or $(WLFZ_SWAY_BUILDS),../targets/sway/build)
SWAY_SHARE ?= $(firstword $(wildcard $(SWAY_BUILDS)/inst-*/opt/sway/share))
TARGET_XML = $(if $(SWAY_SRC),$(SWAY_SRC)/subprojects/wayland/protocol/wayland.xml \
	$(SWAY_SRC)/subprojects/wayland-protocols \
	$(SWAY_SRC)/subprojects/wlroots/protocol $(SWAY_SRC)/protocols,\
	$(if $(SWAY_SHARE),$(wildcard $(SWAY_SHARE)/wayland/wayland.xml) \
	$(wildcard $(SWAY_SHARE)/wayland-protocols)))
TARGET_GLOBALS = ../targets/sway/globals.txt
