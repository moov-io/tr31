PLATFORM=$(shell uname -s | tr '[:upper:]' '[:lower:]')
ifndef VERSION
	VERSION := $(shell git describe --tags --abbrev=0 2>/dev/null || echo dev)
endif

.PHONY: check
check:
ifeq ($(OS),Windows_NT)
	go test ./...
	go test -tags=tinygo.wasm ./pkg/tr31
else
	@wget -O lint-project.sh https://raw.githubusercontent.com/moov-io/infra/master/go/lint-project.sh
	@chmod +x ./lint-project.sh
	COVER_THRESHOLD=50.0 ./lint-project.sh
	go test -count=1 -tags=tinygo.wasm ./pkg/tr31
endif

dist: clean
ifeq ($(OS),Windows_NT)
	CGO_ENABLED=1 GOOS=windows go build -ldflags "-X github.com/moov-io/tr31.Version=$(VERSION)" -o bin/tr31.exe github.com/moov-io/tr31/cmd/tr31
else
	CGO_ENABLED=1 GOOS=$(PLATFORM) go build -ldflags "-X github.com/moov-io/tr31.Version=$(VERSION)" -o bin/tr31-$(PLATFORM)-amd64 github.com/moov-io/tr31/cmd/tr31
endif

.PHONY: setup
setup:
	docker compose up -d --force-recreate --remove-orphans
	@id=$$(docker compose ps -aq setup); \
	if [ -z "$$id" ]; then echo "setup container not found"; exit 1; fi; \
	rc=$$(docker wait "$$id") || exit 1; \
	exit $$rc

.PHONY: teardown
teardown:
	-docker compose down --remove-orphans

.PHONY: clean
clean:
	@rm -rf ./bin/ ./tmp/ coverage.txt misspell* staticcheck lint-project.sh

.PHONY: cover-test cover-web
cover-test:
	go test -coverprofile=cover.out ./...
cover-web:
	go tool cover -html=cover.out

.PHONY: bench
bench:
	go test ./pkg/tr31 -count=6 -cpu=2 -run '^$$' -bench '^BenchmarkUnwrap' -benchmem > output.raw.txt
	python3 scripts/bench-median.py output.raw.txt | tee output.txt
