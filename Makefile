IMAGE ?= crypt-charm
TEST_IMAGE ?= crypt-charm-test
PY ?= python

.PHONY: image test-image test compose-test diagrams test-local env up down devstack docs clean

image:           ## Build the service image
	docker build -f docker/Dockerfile --target app -t $(IMAGE) .

test-image:
	docker build -f docker/Dockerfile --target test -t $(TEST_IMAGE) .

test: test-image ## Run all tests inside Docker
	docker run --rm --memory 2g --memory-swap 2g -v "$(CURDIR)":/work -e PYTHONPATH=/work/src $(TEST_IMAGE) python -m pytest -q

diagrams:        ## TikZ docs/hinh/*.tex -> SVG (needs LuaLaTeX + dvisvgm)
	scripts/build_diagrams.sh

compose-test:    ## Phase 3: tests against docker compose + packet capture check
	scripts/compose_test.sh

test-local:      ## Run all tests with a local Charm install
	PYTHONPATH=src $(PY) -m pytest -q

env:             ## Create .env with random secrets (keeps an existing one)
	@test -f .env || $(PY) scripts/gen_env.py > .env

up: env          ## Start the system with docker compose
	docker compose up --build

down:
	docker compose down

devstack:        ## Run every service in one local process (no Docker)
	PYTHONPATH=src $(PY) -m cryptcharm.services.devstack

docs:            ## Build the Sphinx documentation into docs/_build/html
	sphinx-build -W -b html docs docs/_build/html

clean:
	rm -rf docs/_build .pytest_cache .devstack
