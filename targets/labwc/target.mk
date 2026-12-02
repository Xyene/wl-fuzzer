# labwc target for the client build (included by client/Makefile).
# No ctl transport: labwc has no IPC (see README.md).
TARGET_SRCS = ../targets/labwc/ctl.c
# With LABWC_SRC set (a source tree from build.sh, wlroots as its
# subproject), that tree's exact XMLs are used first.
TARGET_XML = $(if $(LABWC_SRC),$(LABWC_SRC)/subprojects/wayland/protocol/wayland.xml \
	$(LABWC_SRC)/subprojects/wayland-protocols \
	$(LABWC_SRC)/subprojects/wlroots/protocol $(LABWC_SRC)/protocols)
TARGET_GLOBALS = ../targets/labwc/globals.txt
