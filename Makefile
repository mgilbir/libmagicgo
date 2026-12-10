# FILE_REF selects the upstream file(1) version the magic database and the
# conformance tests are taken from. "latest" resolves to the newest
# FILE<major>_<minor> release tag; any upstream tag, branch or commit works,
# e.g.
#
#   make update-magic FILE_REF=FILE5_46
#   make update-magic FILE_REF=master
FILE_REF ?= latest

GO ?= go

.PHONY: all build test vet update-magic golden diagrams

all: vet test build

build:
	$(GO) build ./...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

update-magic:
	./scripts/update-magic.sh $(FILE_REF)

# Regenerate testdata/golden from the C libmagic (see scripts/golden).
golden:
	./scripts/golden/generate.sh

# Check the Mermaid diagrams in the docs and draw them into docs/img
# (needs Graphviz).
diagrams:
	./scripts/docs/diagrams.py
