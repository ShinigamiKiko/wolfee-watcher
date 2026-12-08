MODULES := \
	anomaly audit-runner central cert-server forensic-watcher honey-operator \
	kvisior scanner-agent sensor sentry-audit tracee-bridge \
	pkg/alerts pkg/alerts/runtimewire pkg/auditrules pkg/authz pkg/certgen pkg/env pkg/httputil pkg/logging \
	pkg/mtls pkg/policy

UI_DIR := kvisior
GOLANGCI_LINT ?= golangci-lint

export GOWORK := off

.PHONY: all ci build test vet lint fmt fmt-check tidy embed-stub \
	ui-install ui-lint ui-format-check ui-build images

all: ci

ci: fmt-check vet lint test ui-lint ui-format-check ui-build

embed-stub:
	@test -d $(UI_DIR)/dist || { mkdir -p $(UI_DIR)/dist && touch $(UI_DIR)/dist/.keep; }

build: ui-build
	@for m in $(MODULES); do echo "==> build $$m"; (cd $$m && go build ./...) || exit 1; done

test: embed-stub
	@for m in $(MODULES); do echo "==> test $$m"; (cd $$m && go test ./...) || exit 1; done

vet: embed-stub
	@for m in $(MODULES); do echo "==> vet $$m"; (cd $$m && go vet ./...) || exit 1; done

lint: embed-stub
	@for m in $(MODULES); do echo "==> lint $$m"; (cd $$m && $(GOLANGCI_LINT) run --config $(CURDIR)/.golangci.yml ./...) || exit 1; done

fmt:
	@gofmt -w $(MODULES)

fmt-check:
	@out=$$(gofmt -l $(MODULES)); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	@for m in $(MODULES); do echo "==> tidy $$m"; (cd $$m && go mod tidy) || exit 1; done

ui-install:
	cd $(UI_DIR) && npm ci

ui-lint:
	cd $(UI_DIR) && npm run lint

ui-format-check:
	cd $(UI_DIR) && npm run format:check

ui-build:
	cd $(UI_DIR) && npm run build

images:
	./deploy/build-images.sh
