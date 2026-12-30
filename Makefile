.PHONY: dev api build test rust-test train dashboard clean

dev:
	npm run dev

api:
	python3 -m ai_engine.main

build:
	npm run build
	cargo build --release --workspace

test:
	python3 -m pytest tests/python -q
	cargo test --workspace

rust-test:
	cargo test --workspace

train:
	python3 -m ai_engine.train --dataset $(DATASET)

dashboard:
	mkdir -p blood_dashboard/dist
	cd blood_dashboard && blood build ai_nids.dashboard.root -o dist/ai-nids-dashboard.wasm --cdylib --target wasm32-unknown-unknown

clean:
	rm -rf dist node_modules/.vite data/*.db data/*.db-*
	cargo clean
