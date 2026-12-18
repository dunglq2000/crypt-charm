BASE_IMAGE ?= crypt-charm-base
TEST_IMAGE ?= crypt-charm-test

.PHONY: base test-image test-unit docs clean

base:            ## Build the shared base image (PBC + Charm + cryptcharm)
	docker build -f docker/base.Dockerfile --target base -t $(BASE_IMAGE) .

test-image:
	docker build -f docker/base.Dockerfile --target test -t $(TEST_IMAGE) .

test-unit: test-image   ## Run unit tests inside Docker
	docker run --rm -v "$(CURDIR)":/work -e PYTHONPATH=/work/src $(TEST_IMAGE) python -m pytest -q tests/unit

docs:            ## Build the Sphinx documentation into docs/_build/html
	sphinx-build -b html docs docs/_build/html

clean:
	rm -rf docs/_build .pytest_cache
