ifeq ($(OS),Windows_NT)
  SHELL := bash.exe
  GOBIN := $(shell cygpath -u '$(shell go env GOPATH)')/bin
  GOLANGCI_LINT := $(shell command -v golangci-lint || echo "$(GOBIN)/golangci-lint.exe")
  GOVULNCHECK := $(shell command -v govulncheck || echo "$(GOBIN)/govulncheck.exe")
else
  SHELL := /bin/sh
  GOBIN := $(shell go env GOPATH)/bin
  export PATH := $(GOBIN):$(PATH)
  GOLANGCI_LINT := $(shell PATH="$(GOBIN):$$PATH" command -v golangci-lint || echo "$(GOBIN)/golangci-lint")
  GOVULNCHECK := $(shell PATH="$(GOBIN):$$PATH" command -v govulncheck || echo "$(GOBIN)/govulncheck")
endif

GO_PKGS := ./cmd/... ./internal/... ./scripts/...

.PHONY: bootstrap build build-all test-unit verify

# Tải và xác minh SHA-256 nhị phân Squawk v2.75.0 vào bộ đệm cục bộ .bin/subtools/
bootstrap:
	go run ./scripts

# Biên dịch tĩnh binary nilgate cho nền tảng hiện tại
build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./bin/nilgate ./cmd/nilgate

# Biên dịch chéo tĩnh 5 nền tảng chuẩn (10-setup-and-ops-guide §4)
build-all:
	mkdir -p ./dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./dist/nilgate-linux-amd64 ./cmd/nilgate
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./dist/nilgate-linux-arm64 ./cmd/nilgate
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./dist/nilgate-darwin-amd64 ./cmd/nilgate
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./dist/nilgate-darwin-arm64 ./cmd/nilgate
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./dist/nilgate-windows-amd64.exe ./cmd/nilgate

# Chạy nhanh bộ kiểm thử đơn vị ngắn kèm -race
test-unit:
	go test -short -race $(GO_PKGS)

# Cổng kiểm chứng bắt buộc toàn kho (05-tech-spec §8)
verify:
	@unformatted=$$(gofmt -s -l cmd internal scripts); \
	if [ -n "$$unformatted" ]; then \
		echo "Các tệp Go chưa được gofmt -s:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	go vet $(GO_PKGS)
	"$(GOLANGCI_LINT)" run $(GO_PKGS)
	"$(GOVULNCHECK)" $(GO_PKGS)
	go test -count=1 -race -cover $(GO_PKGS)
