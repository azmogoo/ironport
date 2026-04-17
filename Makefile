BINARY := ironport
MODULE := github.com/azmogoo/ironport
CMD := ./cmd/ironport

.PHONY: build test clean run fmt vet

build:
	go build -o bin/$(BINARY) $(CMD)

test:
	go test ./...

fmt:
	go fmt ./...

vet:
	go vet ./...

clean:
	rm -rf bin/

run: build
	./bin/$(BINARY) -hosts 127.0.0.1 -ports 22,80,443
