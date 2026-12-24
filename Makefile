# Local development only. Deployment is handled by .github/workflows/jekyll-gh-pages.yml,
# which runs its own Jekyll build and does not use this file.

BUNDLE ?= bundle
HOST   ?= 0.0.0.0
PORT   ?= 4000
DEST   ?= _site

JEKYLL := $(BUNDLE) exec jekyll

.DEFAULT_GOAL := help
.PHONY: help install serve build clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

install: ## Install gems into vendor/bundle
	$(BUNDLE) config set --local path vendor/bundle
	$(BUNDLE) install

serve: ## Serve with drafts and live reload (HOST=0.0.0.0 PORT=4000)
	$(JEKYLL) serve --drafts --livereload --host $(HOST) --port $(PORT)

build: ## Production build into _site (DEST=_site)
	JEKYLL_ENV=production $(JEKYLL) build --strict_front_matter --destination $(DEST)

clean: ## Remove build output and caches (keeps installed gems)
	$(JEKYLL) clean
