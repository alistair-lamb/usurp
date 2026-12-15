# usurp - install/uninstall
# Portable across GNU make (Linux) and BSD make (macOS).

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
INSTALL ?= install
NAME     = usurp

.PHONY: all help install uninstall deps check

all: help

help:
	@echo "usurp - available targets:"
	@echo "  make install     install $(NAME) to $(BINDIR)/$(NAME)  (run with sudo)"
	@echo "  make uninstall   remove $(BINDIR)/$(NAME)              (run with sudo)"
	@echo "  make deps        install prerequisites via ./install-deps.sh"
	@echo "  make check       bash syntax check of the scripts"
	@echo ""
	@echo "  override the location with PREFIX=... or BINDIR=... (e.g. make PREFIX=\$$HOME/.local install)"

install:
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)"
	$(INSTALL) -m 0755 usurp.sh "$(DESTDIR)$(BINDIR)/$(NAME)"
	@echo "installed $(DESTDIR)$(BINDIR)/$(NAME)"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/$(NAME)"
	@echo "removed $(DESTDIR)$(BINDIR)/$(NAME)"

deps:
	./install-deps.sh

check:
	bash -n usurp.sh install-deps.sh && echo "syntax OK"
