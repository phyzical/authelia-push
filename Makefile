# Convenience targets. Secrets/config come from .env (see README).

.PHONY: install build start dev test genkeys enroll-code

install:
	npm install

build:
	npm run build

start:
	npm start

dev:
	npm run dev

test:
	npm test

genkeys:
	npm run genkeys

# Mint a short-lived enrollment code: make enroll-code USERNAME=someuser
# Reads ENROLL_TOKEN and SHIM_BASE_URL from .env.
USERNAME ?=
enroll-code:
	@test -n "$(USERNAME)" || (echo "Usage: make enroll-code USERNAME=<authelia-username>" && exit 1)
	npm run enroll-code -- $(USERNAME)