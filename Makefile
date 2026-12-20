.PHONY: all core preflight test vet race tui tui-deps tui-test stage stage-core clean
all: core tui

preflight:
	@command -v go >/dev/null || (echo 'Missing Go: install golang-go'; exit 1)
	@command -v cc >/dev/null || (echo 'Missing C compiler: install build-essential'; exit 1)
	@command -v pkg-config >/dev/null || (echo 'Missing pkg-config'; exit 1)
	@pkg-config --exists sqlite3 || (echo 'Missing SQLite development files: sudo apt install libsqlite3-dev'; exit 1)
	@printf '#include <sqlite3.h>\n' | cc $$(pkg-config --cflags sqlite3) -E -x c - >/dev/null || (echo 'Missing sqlite3.h: install libsqlite3-dev'; exit 1)

core: preflight
	mkdir -p bin
	CGO_ENABLED=1 go build -trimpath -o bin/en-horatiusd ./cmd/en-horatiusd
	CGO_ENABLED=1 go build -trimpath -o bin/en-horatiusctl ./cmd/en-horatiusctl
	CGO_ENABLED=1 go build -trimpath -o bin/en-horatius-helper ./cmd/en-horatius-helper

test: preflight
	CGO_ENABLED=1 go test ./...

vet: preflight
	CGO_ENABLED=1 go vet ./...

race: preflight
	CGO_ENABLED=1 go test -race ./...

# Build the core and TUI from their respective module files. Editors can
# still use go.work to resolve both modules from the repository root.
export GOWORK := off

tui-deps:
	cd tui && go mod download
	cd tui && set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
		cp go.mod "$$tmp/verify.mod"; cp go.sum "$$tmp/verify.sum"; \
		go mod edit -modfile="$$tmp/verify.mod" -droprequire=en-horatius -dropreplace=en-horatius; \
		go mod verify -modfile="$$tmp/verify.mod"

tui: preflight
	mkdir -p bin
	cd tui && CGO_ENABLED=1 go build -mod=readonly -trimpath -o ../bin/en-horatius-tui .

tui-test:
	cd tui && CGO_ENABLED=1 go test -mod=readonly ./... && go vet -mod=readonly ./...

stage: all stage-core
	install -Dm755 bin/en-horatius-tui "$(DESTDIR)/usr/local/bin/en-horatius-tui"

stage-core: core
	@test -n "$(DESTDIR)" || (echo 'Set DESTDIR to a staging directory'; exit 1)
	install -Dm755 bin/en-horatiusd "$(DESTDIR)/usr/local/sbin/en-horatiusd"
	install -Dm755 bin/en-horatiusctl "$(DESTDIR)/usr/local/bin/en-horatiusctl"
	install -Dm644 packaging/systemd/en-horatiusd.service "$(DESTDIR)/etc/systemd/system/en-horatiusd.service"
	install -Dm644 packaging/systemd/en-horatius-lab.service "$(DESTDIR)/etc/systemd/system/en-horatius-lab.service"
	install -d -m750 "$(DESTDIR)/etc/en-horatius" "$(DESTDIR)/etc/en-horatius/models"
	@set -eu; choices=$$(bin/en-horatiusctl models models); for entry in $$choices; do \
	  case "$$entry" in *@*) name=$${entry%@*}; install -m640 "models/$$name" "$(DESTDIR)/etc/en-horatius/models/$$name";; esac; done
	install -Dm755 bin/en-horatius-helper "$(DESTDIR)/usr/local/libexec/en-horatius-helper"
	install -Dm644 packaging/systemd/en-horatius-helper.socket "$(DESTDIR)/etc/systemd/system/en-horatius-helper.socket"
	install -Dm644 packaging/systemd/en-horatius-helper.service "$(DESTDIR)/etc/systemd/system/en-horatius-helper.service"
	install -Dm644 packaging/sysusers/en-horatius.conf "$(DESTDIR)/usr/lib/sysusers.d/en-horatius.conf"
	@test -e "$(DESTDIR)/etc/en-horatius/en-horatius.conf" || (umask 027; bin/en-horatiusctl defaults > "$(DESTDIR)/etc/en-horatius/en-horatius.conf")

clean:
	rm -rf bin

.PHONY: model-trainer
model-trainer:
	mkdir -p bin
	CGO_ENABLED=1 go build -trimpath -o bin/en-horatius-model ./cmd/en-horatius-model

.PHONY: dataset-importer
dataset-importer:
	mkdir -p bin
	CGO_ENABLED=1 go build -trimpath -o bin/en-horatius-dataset ./cmd/en-horatius-dataset


.PHONY: automation-trainer
automation-trainer:
	mkdir -p bin
	CGO_ENABLED=1 go build -trimpath -o bin/en-horatius-automation ./cmd/en-horatius-automation

.PHONY: beta-check
beta-check:
	$(MAKE) tui-deps
	$(MAKE) all test vet race tui-test
	cd tui && go test -race -mod=readonly ./...
	cd models && sha256sum -c SHA256SUMS
	@set -eu; for file in scripts/*.sh; do bash -n "$$file"; done
	@set -eu; for check in setup-terminal catalogue guided-deploy reinstall upgrade-preflight gen2; do python3 scripts/$$check-test.py; done
	python3 scripts/gen1-check.py
	python3 scripts/gen2-check.py
	@set -eu; for check in setup-plan detection inference gen1 learning policy probing sequence metadata; do bash ./scripts/$$check-test.sh; done
