SHELL := /bin/bash
GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)
IMAGE ?= ghcr.io/rogerbergling/hook
TAG ?= dev

.PHONY: all build test race vet fmt run clean docker docker-run

all: test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/hook .

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

run:
	$(GO) run .

clean:
	rm -rf bin

docker:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(IMAGE):$(TAG) .

docker-run: docker
	docker run --rm -p 8080:8080 -p 127.0.0.1:9090:9090 \
		-e ADMIN_PASSWORD=dev-password-123 \
		-e DB_PATH=/data/hook.db \
		-v hook-data:/data \
		$(IMAGE):$(TAG)
