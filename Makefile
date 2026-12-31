# EasyCore-HA: the module's own build targets. The packages are a library;
# the only binary is cmd/easycore-ha: the ePDG pair's controller, or, built
# with -X main.productName=agw, the EasyAGW pair's.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
DIST    ?= dist
EPDG_NAME = easycore-ha-epdg-$(VERSION)-linux-amd64
AGW_NAME  = easycore-ha-agw-$(VERSION)-linux-amd64

.PHONY: all test vet epdg-dist agw-dist clean

all: vet test

vet:
	go vet ./...

test:
	go test ./...

# epdg-dist builds the static binary and bundles it with packaging/epdg into
# $(DIST)/$(EPDG_NAME).tar.gz.
epdg-dist:
	rm -rf $(DIST)/$(EPDG_NAME)
	mkdir -p $(DIST)/$(EPDG_NAME)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" \
		-o $(DIST)/$(EPDG_NAME)/easycore-ha ./cmd/easycore-ha
	cp -r packaging/epdg/. $(DIST)/$(EPDG_NAME)/
	tar -C $(DIST) --owner=0 --group=0 -czf $(DIST)/$(EPDG_NAME).tar.gz $(EPDG_NAME)
	rm -rf $(DIST)/$(EPDG_NAME)
	@echo $(DIST)/$(EPDG_NAME).tar.gz

# agw-dist builds the EasyAGW controller and bundles it with packaging/agw
# into $(DIST)/$(AGW_NAME).tar.gz.
agw-dist:
	rm -rf $(DIST)/$(AGW_NAME)
	mkdir -p $(DIST)/$(AGW_NAME)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION) -X main.productName=agw" \
		-o $(DIST)/$(AGW_NAME)/easycore-ha ./cmd/easycore-ha
	cp -r packaging/agw/. $(DIST)/$(AGW_NAME)/
	tar -C $(DIST) --owner=0 --group=0 -czf $(DIST)/$(AGW_NAME).tar.gz $(AGW_NAME)
	rm -rf $(DIST)/$(AGW_NAME)
	@echo $(DIST)/$(AGW_NAME).tar.gz

clean:
	rm -rf $(DIST)
