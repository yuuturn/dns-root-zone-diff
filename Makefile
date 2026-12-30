.PHONY: build build-linux test lint fmt vet secrets ci clean deploy vps-deploy frontend-install frontend-build frontend-check worker-test worker-deploy backup-deploy

BINARY       := dns-root-diff
FRONTEND_DIR := web/frontend

build:
	go build -o bin/$(BINARY) ./cmd/dns-root-diff

build-linux:
	GOOS=linux GOARCH=amd64 go build -o bin/$(BINARY)-linux-amd64 ./cmd/dns-root-diff

test:
	go test -race -cover ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -w -s .

vet:
	go vet ./...

secrets:
	gitleaks detect --source . --verbose

ci: secrets vet lint test build

clean:
	rm -rf bin/

# フロントエンド (成果物は internal/web/static に出力され go:embed で埋め込まれる。
# フロントエンド変更時は frontend-build して internal/web/static を含めてコミットする)
frontend-install:
	cd $(FRONTEND_DIR) && npm ci

frontend-build:
	cd $(FRONTEND_DIR) && npm run build

frontend-check:
	cd $(FRONTEND_DIR) && npm run typecheck

# deploy.sh がクロスコンパイル・scp・restorecon・daemon-reload・restart を行う。
# 接続先は deploy/deploy.env (gitignore 済み) か環境変数で指定する。
vps-deploy:
	./deploy/deploy.sh

# VPS の Go バイナリと Cloudflare Workers 予備系をまとめてデプロイする。
deploy: vps-deploy worker-deploy

worker-test:
	node --test web/worker/test/*.test.mjs

worker-deploy:
	npx wrangler deploy --config web/worker/wrangler.toml

# R2 バックアップ用スクリプトと systemd unit を VPS に配置する (deploy/deploy.env を使用)
backup-deploy:
	./deploy/backup-deploy.sh
