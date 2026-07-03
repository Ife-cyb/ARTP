PYTHON ?= $(if $(wildcard venv/bin/python),venv/bin/python,$(if $(wildcard .venv/bin/python),.venv/bin/python,python))
PIP ?= $(PYTHON) -m pip
DOCKER_COMPOSE ?= docker compose

.PHONY: install test lint check run docker-up docker-down docker-logs docker-test docker-reset

install:
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check .

check: lint test

run:
	$(PYTHON) -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

docker-up:
	$(DOCKER_COMPOSE) up --build

docker-down:
	$(DOCKER_COMPOSE) down

docker-logs:
	$(DOCKER_COMPOSE) logs -f

docker-test:
	$(DOCKER_COMPOSE) run --rm --no-deps -e WAIT_FOR_DB=0 -e WAIT_FOR_REDIS=0 artp-api python -m pytest

docker-reset:
	$(DOCKER_COMPOSE) down -v --remove-orphans
