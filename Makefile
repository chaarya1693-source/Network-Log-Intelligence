PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
PORT ?= 8000
COLLECTORS ?= file

.PHONY: help test lint migrate collectstatic train-live

help:
	@echo "Targets: test, lint, migrate, collectstatic, train-live"

test:
	$(PYTEST) tests/ -v --tb=short

lint:
	$(RUFF) check collectors/ processing/ evidence/ forensics_core/ api_app/ database/ database_app/ dashboard/

migrate:
	$(PYTHON) manage.py migrate --noinput

collectstatic:
	$(PYTHON) manage.py collectstatic --noinput

train-live:
	$(PYTHON) -m ml.train_live --device all

