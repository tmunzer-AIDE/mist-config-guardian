DOCKER_REGISTRY ?= docker.io
DOCKERHUB_NAMESPACE ?= tmunzer
CURRENT_VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' backend-rs/Cargo.toml | head -n 1)
VERSION ?= $(CURRENT_VERSION)
PLATFORMS ?= linux/amd64,linux/arm64
PUBLISH_LATEST ?= true
GIT_REMOTE ?= origin
export NG_CLI_ANALYTICS := false

# The guardian service: the Rust backend, also serving the Angular application (backend-rs/Dockerfile, with-ui).
IMAGE ?= $(DOCKER_REGISTRY)/$(DOCKERHUB_NAMESPACE)/mist-config-guardian-rs

IMAGE_TAGS = --tag $(IMAGE):$(VERSION)
ifeq ($(PUBLISH_LATEST),true)
IMAGE_TAGS += --tag $(IMAGE):latest
endif

.PHONY: install check backend frontend compose image publish publish-images publish-preflight set-version version-check

install:
	cd backend-rs && cargo fetch --locked
	cd frontend && npm ci

# The MongoDB tests run too when GUARDIAN_TEST_MONGODB_URL is set, e.g. mongodb://localhost:27017.
check:
	cd backend-rs && scripts/check.sh $(if $(GUARDIAN_TEST_MONGODB_URL),--mongo)
	cd frontend && npm test -- --watch=false && npm run build

backend:
	cd backend-rs && cargo run --locked -p guardian-server -- serve

frontend:
	cd frontend && npm start

compose:
	docker compose up --build

version-check:
	@test -n "$(VERSION)" || (echo "VERSION could not be determined" >&2; exit 1)
	@test "$(VERSION)" = "$(CURRENT_VERSION)" || \
		(echo "VERSION does not match backend-rs/Cargo.toml" >&2; exit 1)
	@test "$(VERSION)" = "$$(node -p "require('./frontend/package.json').version")" || \
		(echo "VERSION does not match frontend/package.json" >&2; exit 1)
	@test "$(VERSION)" = "$$(sed -n 's/^appVersion: "\(.*\)"/\1/p' helm/mist-config-guardian/Chart.yaml)" || \
		(echo "VERSION does not match the Helm appVersion" >&2; exit 1)
	@test "$(VERSION)" = "$$(awk '/^  tag:/ {gsub(/"/, "", $$2); print $$2; exit}' helm/mist-config-guardian/values.yaml)" || \
		(echo "VERSION does not match the Helm image tag" >&2; exit 1)
	@python3 scripts/set-version.py --check "$(VERSION)"

publish-images: version-check
	@docker info >/dev/null
	@docker buildx version >/dev/null
	docker buildx build --platform "$(PLATFORMS)" $(IMAGE_TAGS) --push -f backend-rs/Dockerfile --target with-ui .
	@echo "Published $(IMAGE):$(VERSION)"

# The image alone, outside a release, tagged with the commit: make image
# Then run it with: helm upgrade ... --set image.tag=<the printed tag>
COMMIT_TAG = sha-$(shell git rev-parse --short=12 HEAD)
image:
	@docker buildx version >/dev/null
	@test -z "$$(git status --porcelain)" || (echo "The Git working tree must be clean" >&2; exit 1)
	docker buildx build --platform "$(PLATFORMS)" --tag $(IMAGE):$(COMMIT_TAG) --push -f backend-rs/Dockerfile --target with-ui .
	@echo "Published $(IMAGE):$(COMMIT_TAG)"

publish-preflight:
	@test "$(origin VERSION)" = "command line" || \
		(echo "VERSION is required; use: make publish VERSION=x.y.z" >&2; exit 1)
	@printf '%s\n' "$(VERSION)" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' || \
		(echo "VERSION must use major.minor.patch format, such as 1.2.3" >&2; exit 1)
	@git rev-parse --is-inside-work-tree >/dev/null
	@git rev-parse --verify HEAD >/dev/null
	@test -z "$$(git status --porcelain)" || \
		(echo "The Git working tree must be clean before publishing" >&2; exit 1)
	@test "$(VERSION)" != "$(CURRENT_VERSION)" || \
		(echo "VERSION must differ from the current version $(CURRENT_VERSION)" >&2; exit 1)
	@git remote get-url "$(GIT_REMOTE)" >/dev/null 2>&1 || \
		(echo "Git remote '$(GIT_REMOTE)' is not configured" >&2; exit 1)
	@git ls-remote "$(GIT_REMOTE)" >/dev/null
	@! git rev-parse --verify "refs/tags/v$(VERSION)" >/dev/null 2>&1 || \
		(echo "Git tag v$(VERSION) already exists" >&2; exit 1)
	@test -z "$$(git ls-remote --tags "$(GIT_REMOTE)" "refs/tags/v$(VERSION)")" || \
		(echo "Git tag v$(VERSION) already exists on $(GIT_REMOTE)" >&2; exit 1)
	@docker info >/dev/null
	@docker buildx version >/dev/null

set-version:
	cd frontend && npm version "$(VERSION)" --no-git-tag-version --allow-same-version --ignore-scripts
	python3 scripts/set-version.py "$(VERSION)"

publish: publish-preflight
	$(MAKE) set-version VERSION="$(VERSION)"
	$(MAKE) check
	helm lint helm/mist-config-guardian
	helm template mist-config-guardian helm/mist-config-guardian >/dev/null
	git add backend-rs/Cargo.toml backend-rs/Cargo.lock \
		frontend/package.json frontend/package-lock.json \
		helm/mist-config-guardian/Chart.yaml \
		helm/mist-config-guardian/values.yaml
	git --no-pager diff --cached --check
	git commit -m "chore: release v$(VERSION)" \
		-m "Co-authored-by: Copilot App <223556219+Copilot@users.noreply.github.com>"
	$(MAKE) publish-images VERSION="$(VERSION)" PUBLISH_LATEST="$(PUBLISH_LATEST)"
	git tag -a "v$(VERSION)" -m "Mist Config Guardian $(VERSION)"
	git push --atomic "$(GIT_REMOTE)" HEAD "refs/tags/v$(VERSION)"
	@echo "Published Mist Config Guardian v$(VERSION)"
