.PHONY: certs build test race bench-pqc bench-load pprof docker-up docker-down chaos clean

COMPOSE := docker compose -f deploy/docker-compose.yml
BIN_DIR := bin

certs:
	./scripts/gen_certs.sh

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/coordinator ./cmd/coordinator
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/node ./cmd/node

test:
	go test -v ./...

race:
	go test -race -count=1 ./...

bench-pqc:
	go test -bench=. -benchmem ./internal/crypto/...

bench-load:
	go run ./tests/bench_load.go -url http://127.0.0.1:8080 -workers 50 -size 1048576 -ops 200

pprof:
	go tool pprof -http=:8081 http://127.0.0.1:6060/debug/pprof/heap

docker-up:
	$(COMPOSE) up -d --build

docker-down:
	$(COMPOSE) down -v

chaos:
	./tests/test_cluster.sh

clean:
	rm -rf $(BIN_DIR) deploy/certs
