BINARY  := cryptarch
PLUGIN  := check_cryptarch
NAME    := nagios-plugins-cryptarch
VERSION := $(shell sed -n 's/^Version:[[:space:]]*//p' packaging/rpm/$(NAME).spec)
LDFLAGS := -s -w -X main.version=$(VERSION)
DIST    := dist

.PHONY: build plugin test race fmt vet lint clean tarball rpm rpm-docker

build:
	go build -o $(BINARY) ./cmd/cryptarch

plugin:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(PLUGIN) ./cmd/check_cryptarch

test:
	go test -cover ./...

race:
	go test -race ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

lint: vet
	@test -z "$$(gofmt -l .)" || (echo "run 'make fmt'"; gofmt -l .; exit 1)

# Source tarball in the layout the spec file expects.
tarball:
	mkdir -p $(DIST)
	tar --exclude-vcs --exclude=./$(DIST) --exclude=./$(BINARY) --exclude=./$(PLUGIN) \
	    --transform 's,^\.,$(NAME)-$(VERSION),' \
	    -czf $(DIST)/$(NAME)-$(VERSION).tar.gz .

# Build the RPMs on an RPM-based host (e.g. AlmaLinux 9). RPMBUILD_OPTS can
# carry e.g. "--without system_go" to use the go in PATH.
rpm: tarball
	rpmbuild -ba $(RPMBUILD_OPTS) \
	    --define "_topdir $(CURDIR)/$(DIST)/rpmbuild" \
	    --define "_sourcedir $(CURDIR)/$(DIST)" \
	    packaging/rpm/$(NAME).spec
	find $(DIST)/rpmbuild -name '*.rpm' -exec cp {} $(DIST)/ \;
	@ls -l $(DIST)/*.rpm

# Build the RPMs inside an AlmaLinux 9 container (needs docker or podman).
rpm-docker:
	./packaging/rpm/build-in-container.sh

clean:
	rm -rf $(BINARY) $(PLUGIN) $(DIST) *.cbom.json *.sarif.json
