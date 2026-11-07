# housekeepd: see README.md.
#   make test      run the tests (python3 -m pytest -q tests)
#   make fuzz      random turns and restarts against the fake CLI, one run per core, 40 s each; FUZZ= passes options
#   make install   copy housekeepd into its fixed layout, then reload systemd and restart housekeepd if it runs
# DESTDIR only stages the files (the tests use it); the runtime paths stay fixed, and nothing is reloaded or
# restarted when it is set.
.POSIX:
.PHONY: help test fuzz install

LIB = $(DESTDIR)/usr/local/lib/housekeepd
BIN = $(DESTDIR)/usr/local/bin
UNIT = $(DESTDIR)/etc/systemd/system
ETC = $(DESTDIR)/etc/housekeepd

help:
	@echo "make test     run the tests"
	@echo "make fuzz     random turns and restarts against the fake CLI (not part of make test)"
	@echo "make install  install housekeepd, hk and hwstat, the unit and (only when absent) the example config"

test:
	python3 -m pytest -q tests

fuzz:
	python3 tests/fuzz_turns.py $(FUZZ)

install:
	rm -rf $(LIB).new $(LIB).old
	mkdir -p $(LIB).new
	cp -R hkcore tools web bin $(LIB).new/
	find $(LIB).new -name __pycache__ -prune -exec rm -rf {} +
	v=$$(git log -1 --format=%H -- . 2>/dev/null || true); \
	if [ -z "$$v" ]; then v=unknown; \
	elif [ -n "$$(git status --porcelain --untracked-files=no -- . 2>/dev/null || true)" ]; then v="$$v dirty"; fi; \
	echo "$$v" > $(LIB).new/VERSION
	if [ -d $(LIB) ]; then mv -f $(LIB) $(LIB).old; fi
	mv -f $(LIB).new $(LIB)
	rm -rf $(LIB).old
	mkdir -p $(BIN) $(UNIT)
	cp bin/hk $(BIN)/hk
	cp bin/hk $(BIN)/hwstat
	chmod 0755 $(BIN)/hk $(BIN)/hwstat
	cp systemd/housekeepd.service $(UNIT)/housekeepd.service
	chmod 0644 $(UNIT)/housekeepd.service
	mkdir -p $(ETC)
	chmod 0700 $(ETC)
	if [ ! -e $(ETC)/housekeepd.toml ]; then cp housekeepd.toml.example $(ETC)/housekeepd.toml; \
	chmod 0600 $(ETC)/housekeepd.toml; fi
	if [ ! -e $(ETC)/hosts.toml ]; then cp hosts.toml.example $(ETC)/hosts.toml; chmod 0644 $(ETC)/hosts.toml; fi
	if [ -z "$(DESTDIR)" ]; then systemctl daemon-reload && systemctl try-restart housekeepd.service; fi
