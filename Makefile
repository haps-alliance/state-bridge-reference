# The State Bridge reference software. Run `make setup` once, then `make check`.
PY := .venv/bin/python
TOOLS_PATH := PYTHONPATH=tools

# The specification this software implements: state-bridge-spec at the tag of this release.
SPEC_URL ?= https://github.com/haps-alliance/state-bridge-spec
SPEC_TAG := v$(shell sed -n 's/^SPEC_VERSION = "\(.*\)"$$/\1/p' tools/sbtools/constants.py)
CODE_COMPONENTS := schemas api examples test-vectors

.PHONY: setup spec-text text check schemas vectors tools reference

setup:
	test -d .venv || /usr/bin/env python3.12 -m venv .venv
	$(PY) -m pip install --require-hashes -r tools/requirements.txt
	$(MAKE) spec-text

# The specification's text is not part of this repository: it is under the specification's
# licence, in state-bridge-spec. The tests check the code against it, so this fetches it at
# this release's tag into the paths .gitignore keeps out of Git, after checking that the Code
# Components copied here are that tag's, byte for byte.
spec-text:
	rm -rf .spec
	git -c advice.detachedHead=false clone --quiet --depth 1 --branch $(SPEC_TAG) $(SPEC_URL) .spec
	for d in $(CODE_COMPONENTS); do diff -r -q .spec/spec/$$d spec/$$d || { echo "spec/$$d differs from $(SPEC_TAG)"; exit 1; }; done
	cp .spec/spec/[0-9][0-9]-*.md .spec/spec/glossary.md spec/
	rm -rf spec/traceability && cp -R .spec/spec/traceability spec/traceability
	@echo "spec-text: the specification's text at $(SPEC_TAG), outside Git"

text:
	@test -f spec/00-introduction.md || { echo "the specification's text is missing: run make spec-text"; exit 1; }

check: text schemas vectors tools reference

# Schemas, the OpenAPI file, the examples and the fixtures: valid, and every signature verifies.
schemas:
	$(TOOLS_PATH) $(PY) -m checks.schemas

# Regenerates the vectors in memory, compares them with the specification's, then runs the verifier. Example: make vectors SUITE=aq
vectors:
	$(TOOLS_PATH) $(PY) -m checks.vectors $(if $(SUITE),--suite $(SUITE))

tools:
	$(TOOLS_PATH) $(PY) -m pytest -q tools/tests

# The reference implementation: its own tests, then every test vector, strict.
reference:
	PYTHONPATH=reference $(PY) -m pytest -q reference/tests
	PYTHONPATH=reference $(PY) -m sbref.conformance --strict
