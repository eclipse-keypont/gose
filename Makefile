# SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
# SPDX-License-Identifier: MIT

.PHONY: all build vet test lint lint-fix gosec govulncheck coverage notices check-notices reuse clean version release

SRCS := $(wildcard *.go) $(wildcard jose/*.go)

all: clean build vet lint gosec govulncheck coverage

# ── Tool preconditions ───────────────────────────────────────────────────────
# $(call require,<binary>,<how to install it>) — fail early with an install hint.
#
# Probes by running the tool, not `command -v`: a goenv shim stays on PATH even
# when the tool is not installed for the active Go version, so `command -v` says
# yes and the build dies later. Exit 127 (missing binary or dead shim) is the
# only status treated as missing; tools without --version exit 1 or 2 and pass.
#
# A hint must not contain a comma — make would read it as another $(call) argument.
define require
@$(1) --version >/dev/null 2>&1; \
if [ $$? -eq 127 ]; then \
    echo "$(1) not found. Install it with:"; \
    echo "  $(2)"; \
    exit 1; \
fi
endef

# ── Build ────────────────────────────────────────────────────────────────────
build:
	go build ./...

# ── Vet ──────────────────────────────────────────────────────────────────────
vet:
	go vet ./...

# ── Tests ────────────────────────────────────────────────────────────────────
test:
	go test -gcflags=-l -short -race ./...

coverage: coverage.out

coverage.out: $(SRCS)
	go test -gcflags=-l -coverprofile coverage.out ./...

# ── Lint ─────────────────────────────────────────────────────────────────────
# Runs golangci-lint (v2) against .golangci.yml — the same checks as the CI
# Lint workflow, so you can catch issues before pushing.
#
# Install the linter (v2, matching CI's `version: latest`):
#   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
# Ensure $(go env GOPATH)/bin is on your PATH, then `golangci-lint version`.
GOLANGCI_LINT ?= golangci-lint
GOLANGCI_LINT_INSTALL_HINT := go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

lint:
	$(call require,$(GOLANGCI_LINT),$(GOLANGCI_LINT_INSTALL_HINT))
	$(GOLANGCI_LINT) run ./...

# Auto-fix the mechanically-fixable findings (formatting, some conversions):
lint-fix:
	$(call require,$(GOLANGCI_LINT),$(GOLANGCI_LINT_INSTALL_HINT))
	$(GOLANGCI_LINT) run --fix ./...

# ── Vulnerability scan ───────────────────────────────────────────────────────
# Runs govulncheck (reachability-aware, cross-checked against the Go vuln DB) —
# the same check as the CI govulncheck workflow (.github/workflows/govulncheck.yml).
#
# Install govulncheck:
#   go install golang.org/x/vuln/cmd/govulncheck@latest
GOVULNCHECK ?= govulncheck

govulncheck:
	$(call require,$(GOVULNCHECK),go install golang.org/x/vuln/cmd/govulncheck@latest)
	$(GOVULNCHECK) -show verbose ./...

# ── Security scan ─────────────────────────────────────────────────────────────
# Runs gosec (https://github.com/securego/gosec) — a static-analysis security
# scanner for Go code. Complements govulncheck (dependency CVEs) by flagging
# insecure code patterns in this module itself.
#
# Install gosec (same version as CI):
#   go install github.com/securego/gosec/v2/cmd/gosec@71577268350e1e0f2f1491de1ef53f1227b43c1f
#
# Pinned to gosec master (x/tools v0.52.0) instead of the v2.29.0 release:
# v2.29.0 links x/tools v0.49.0, which cannot decode the go1.27.5 export data
# (version 5 > maximum supported 4) and fails the scan. Move back to a tagged
# release once one ships x/tools >= v0.50.0.
GOSEC ?= gosec

gosec:
	$(call require,$(GOSEC),go install github.com/securego/gosec/v2/cmd/gosec@71577268350e1e0f2f1491de1ef53f1227b43c1f)
	$(GOSEC) ./...

# ── REUSE compliance ─────────────────────────────────────────────────────────
# Every file declares its copyright holder and SPDX licence under the FSFE REUSE
# specification v3.3 (https://reuse.software) — the same check as the CI REUSE
# workflow. The licence text lives in LICENSES/, and the files that cannot carry
# a comment header (go.sum, .go-version, softhsmv2.config.json and the two CBOM assets) are
# declared in REUSE.toml.
#
# Install the linter:
#   pipx install reuse
REUSE ?= reuse

reuse:
	$(call require,$(REUSE),pipx install reuse)
	@cmp -s LICENSE LICENSES/MIT.txt || { \
	    echo "LICENSES/MIT.txt has drifted from LICENSE."; \
	    echo "REUSE reads LICENSES/, humans and Debian read LICENSE:"; \
	    echo "  cp LICENSE LICENSES/MIT.txt"; \
	    exit 1; \
	}
	$(REUSE) lint

# NOTICE.md drift, without go-licenses: the released tool (v1.6.0, what `@latest`
# installs) fails when the package graph reaches the standard library's `weak`
# package (google/go-licenses#128), so `make notices` needs a build carrying that
# fix while this check needs nothing but the go command. The CI REUSE workflow
# runs it.
check-notices:
	./scripts/check-notices.sh

## Licenses
# Generated via a temp file: redirecting straight into NOTICE.md truncates it
# to zero bytes whenever go-licenses fails, destroying the committed file before
# anyone sees the error. Write, then move only on success.
#
# Runtime dependencies are listed first. Test-only dependencies are listed in a
# separate "Test-only dependencies" section, computed as the set difference
# between the --include_tests report and the runtime report.
GO_LICENSES ?= go-licenses

notices:
	$(call require,$(GO_LICENSES),go install github.com/google/go-licenses@latest)
	@{ $(GO_LICENSES) report ./... --ignore github.com/eclipse-keypont/gose --template go-licenses.tpl > NOTICE.md.tmp && \
	   $(GO_LICENSES) report ./... --include_tests --ignore github.com/eclipse-keypont/gose --template go-licenses.tpl > NOTICE.md.all.tmp && \
	   ( grep -vxF -f NOTICE.md.tmp NOTICE.md.all.tmp || true ) > NOTICE.md.test.tmp && \
	   cat NOTICE.md.tmp > NOTICE.md.new && \
	   { [ ! -s NOTICE.md.test.tmp ] || { printf '\n## Test-only dependencies\n\nThe following modules are used only by the test suite. They are not compiled into the released artifact and are therefore not part of what consumers link against.\n\n| Package | License | License URL |\n|---------|---------|-------------|\n' >> NOTICE.md.new && cat NOTICE.md.test.tmp >> NOTICE.md.new; }; } && \
	   mv NOTICE.md.new NOTICE.md; } || { rm -f NOTICE.md.tmp NOTICE.md.all.tmp NOTICE.md.test.tmp NOTICE.md.new; exit 1; }
	@rm -f NOTICE.md.tmp NOTICE.md.all.tmp NOTICE.md.test.tmp
	@echo "NOTICE.md generated"

# ── Clean ────────────────────────────────────────────────────────────────────
clean:
	go clean
	rm -f coverage.out

# ── Release ───────────────────────────────────────────────────────────────────
# Versioning is git-tag only — there is no in-repo version file/const to bump
# (unlike pkcs11-go, which derives its tag from cryptoki/version.go).
#
#   * Run: make release VERSION=0.14.0   (tags v0.14.0, signed, and pushes)
#   * Or:  make version                   (prints the most recent tag)
#
# The tag is created with `git tag -s` (GPG/SSH-signed, per your git signing
# config) so consumers can `git verify-tag v$VERSION`. `go get` consumers still
# rely on go.sum + sum.golang.org, not on any release assets.
version:
	@git describe --tags --abbrev=0 2>/dev/null || echo "no tags yet"

release:
	@if [ -z "$(VERSION)" ]; then \
	    echo ""; \
	    echo "Error: VERSION is not set."; \
	    echo ""; \
	    echo "Example:"; \
	    echo "  make release VERSION=0.14.0"; \
	    echo ""; \
	    exit 1; \
	fi
	git tag -s "v$(VERSION)" -m "Release v$(VERSION)"
	git push --tags
	@echo "Released v$(VERSION)"
