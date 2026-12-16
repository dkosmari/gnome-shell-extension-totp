JQ := jq

ifeq (, $(shell which $(JQ)))
$(error "$(JQ)" executable not found)
endif


GETTEXT_DOMAIN := $(shell $(JQ) -r '.["gettext-domain"]' metadata.json)
PACKAGE := $(shell $(JQ) -r ".name" metadata.json)
SETTINGS_SCHEMA := $(shell $(JQ) -r '.["settings-schema"]' metadata.json)
URL	:= $(shell $(JQ) -r '.url' metadata.json)
UUID	:= $(shell $(JQ) -r ".uuid" metadata.json)


ZIP_FILE := $(UUID).shell-extension.zip

POT_FILE := po/$(GETTEXT_DOMAIN).pot
PO_FILES := $(wildcard po/*.po)

SOURCES := extension.js prefs.js
EXTRA_SOURCES := \
	base32.js \
	indicator.js \
	myAlertDialog.js \
	myEntryRow.js \
	myFileDialog.js \
	mySpinRow.js \
	secretUtils.js \
	hotp.js \
	otp.js \
	totp.js \
	importers.js \
	pins.js \
	yaotp.js


GRESOURCE_XML := icons.gresource.xml
GRESOURCE_FILE := $(GRESOURCE_XML:.xml=)
GSCHEMA_XML_FILE := schemas/$(SETTINGS_SCHEMA).gschema.xml
USER_SCHEMA_DIR := $(HOME)/.local/share/glib-2.0/schemas

EXTRA_DIST := \
	$(GRESOURCE_FILE) \
	AUTHORS \
	COPYING \
	prefs.css \
	README.md \
	steam.md \
	yaotp.md


.PHONY: all clean install update-po install-gschema uninstall-gschema


all: $(ZIP_FILE)


clean:
	$(RM) $(ZIP_FILE)
	$(RM) $(GRESOURCE_FILE)
	$(RM) po/*.mo
	$(RM) schemas/gschema.compiled


install: $(ZIP_FILE)
	gnome-extensions install --force $(ZIP_FILE)


$(ZIP_FILE):	$(EXTRA_DIST) \
		$(EXTRA_SOURCES) \
		$(GSCHEMA_XML_FILE) \
		$(PO_FILES) \
		$(SOURCES) \
		Makefile
	gnome-extensions pack --force \
		$(patsubst %,--extra-source=%,$(EXTRA_SOURCES)) \
		$(patsubst %,--extra-source=%,$(EXTRA_DIST))


%.gresource:	%.gresource.xml \
		$(shell glib-compile-resources --generate-dependencies $(GRESOURCE_XML))
	glib-compile-resources $< --target=$@


$(POT_FILE): $(SOURCES) $(EXTRA_SOURCES)
	xgettext --from-code=UTF-8 \
		--copyright-holder="Daniel K. O." \
		--package-name="$(PACKAGE)" \
		--msgid-bugs-address="$(URL)" \
		--output=$@ \
		$^


update-po: $(PO_FILES)


%.po: $(POT_FILE)
	msgmerge --update $@ $^
	touch $@



install-gschema:
	install -D -m 0644 "$(GSCHEMA_XML_FILE)" "$(USER_SCHEMA_DIR)/$(notdir $(GSCHEMA_XML_FILE))"
	glib-compile-schemas "$(USER_SCHEMA_DIR)"

uninstall-gschema:
	$(RM) "$(USER_SCHEMA_DIR)/$(notdir $(GSCHEMA_XML_FILE))"
	@if [ -d "$(USER_SCHEMA_DIR)" ]; then \
		glib-compile-schemas "$(USER_SCHEMA_DIR)" || true; \
	fi
