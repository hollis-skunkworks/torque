.PHONY: build lint test

build:
	go build -o bin/torque ./cmd/torque

lint:
	go vet ./...

test:
	go test -race ./...
