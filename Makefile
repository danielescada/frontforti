APP_ID = io.github.frontforti.FrontForti
ROOT = $(DESTDIR)/usr
LIB = $(ROOT)/lib/frontforti
SHARE = $(ROOT)/share
MODULES = __main__.py commands.py config.py diagnostics.py linux_security.py design.py dialogs.py session.py storage.py window.py
VERSION ?= $(shell python3 -IB frontforti/__init__.py)

.PHONY: test test-loopback test-commands test-client test-stage run version install uninstall
test: export QT_QPA_PLATFORM := offscreen
test: export DBUS_SESSION_BUS_ADDRESS := disabled:
test:
	python3 -B -c "from frontforti.__main__ import QApplication, Settings, Window, init_style; \
		app = QApplication([]); init_style(app); window = Window(Settings()); \
		window.show(); app.processEvents(); assert window.isVisible()"
	python3 -B -m unittest discover -s tests -t . -v

test-commands:
	python3 -B -m tests.check_commands

CLIENT ?= /usr/bin/openfortivpn
test-client:
	python3 -B -m tests.test_compatibility "$(CLIENT)"

test-stage:
	tests/check-stage.sh

test-loopback:
	tests/check-loopback.sh "$(CLIENT)"

run:
	python3 -B -m frontforti

version:
	@python3 -IB frontforti/__init__.py

install:
	@printf '%s\n' "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*$$'
	install -d -m755 "$(LIB)"
	printf '__version__ = "%s"\n' "$(VERSION)" | install -m644 /dev/stdin "$(LIB)/__init__.py"
	install -m644 $(addprefix frontforti/,$(MODULES)) "$(LIB)/"
	install -m755 frontforti/bridge.py "$(LIB)/bridge.py"
	install -Dm755 packaging/frontforti "$(ROOT)/bin/frontforti"
	install -Dm644 packaging/$(APP_ID).desktop "$(SHARE)/applications/$(APP_ID).desktop"
	install -Dm644 packaging/$(APP_ID).svg "$(SHARE)/icons/hicolor/scalable/apps/$(APP_ID).svg"
	install -Dm644 packaging/$(APP_ID).policy "$(SHARE)/polkit-1/actions/$(APP_ID).policy"
	install -Dm644 LICENSE "$(SHARE)/licenses/frontforti/LICENSE"

uninstall:
	$(RM) "$(ROOT)/bin/frontforti" "$(SHARE)/applications/$(APP_ID).desktop"
	$(RM) "$(SHARE)/icons/hicolor/scalable/apps/$(APP_ID).svg" "$(SHARE)/polkit-1/actions/$(APP_ID).policy"
	$(RM) "$(SHARE)/licenses/frontforti/LICENSE"
	$(RM) $(addprefix $(LIB)/,$(MODULES)) "$(LIB)/__init__.py" "$(LIB)/bridge.py"
	-rmdir "$(LIB)" "$(SHARE)/licenses/frontforti"
