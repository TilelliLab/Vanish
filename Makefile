.PHONY: help install install-demo doctor selftest test demo serve clean

PY ?= python3
PORT ?= 8088
LOG ?= vanish-log.jsonl

help:           ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install:        ## pip install (core, zero deps)
	$(PY) -m pip install -e .

install-demo:   ## pip install with the GPT-2 demo extras
	$(PY) -m pip install -e '.[demo]'

doctor:         ## environment / capability checkup
	$(PY) -m vanish doctor

selftest:       ## prove the install works (instant)
	$(PY) -m vanish selftest

test:           ## run the full stdlib test suite
	@set -e; for t in tests/test_*.py; do echo "== $$t =="; $(PY) "$$t"; done

demo:           ## run the end-to-end GPT-2 unlearning demo (needs [demo] extras + model cache)
	$(PY) demo_gpt2.py

serve:          ## run the transparency-log HTTP service
	$(PY) -m vanish serve --log $(LOG) --port $(PORT)

clean:          ## remove caches / build artifacts
	rm -rf build dist *.egg-info vanish/__pycache__ tests/__pycache__ artifacts .venv
