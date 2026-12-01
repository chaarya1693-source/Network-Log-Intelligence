PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
PORT ?= 8000
COLLECTORS ?= file

.PHONY: help install test lint run run-prod migrate collectstatic

help:
	@echo "Targets: install, test, lint, run, run-prod, migrate, collectstatic"

install:
	./scripts/install_requirements.sh

test:
	$(PYTEST) tests/ -v --tb=short

lint:
	$(RUFF) check collectors/ processing/ evidence/ forensics_core/ api_app/ database/ database_app/ dashboard/

migrate:
	$(PYTHON) manage.py migrate --noinput

collectstatic:
	$(PYTHON) manage.py collectstatic --noinput

run:
	./scripts/run_project.sh dev

run-prod:
	./scripts/run_project.sh prod
