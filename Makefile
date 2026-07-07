# =============================================================================
# ZT-MicroSeg — Makefile
# =============================================================================
#
# Quick reference:
#   make setup              Copy .env.example → .env  (first-time setup)
#   make up                 Start core Docker services in the background
#   make down               Stop core Docker services
#   make logs               Tail logs from all running containers
#   make train-classifier   Train/refresh the Random Forest model
#   make verify-audit       Verify hash-chain integrity of the audit log
#   make clean              Stop services AND destroy all data volumes
#
# ⚠  Linux-only targets (require Linux host + root privileges):
#   make fingerprint-live   Capture live traffic on INTERFACE (default: eth0)
#   make fingerprint-pcap   Replay a .pcap file — set PCAP_FILE=<path>
#   make topology           Launch Mininet SDN topology + Ryu controller
#
# fingerprint-agent and enforcement-sim use raw sockets / Linux kernel modules
# and CANNOT run inside Docker on macOS or Windows. Run them natively on a
# Linux host or inside a Linux VM.
# =============================================================================

# Shell and default goal
SHELL          := /bin/bash
.DEFAULT_GOAL  := help

# Configurable variables (override on the command line, e.g. INTERFACE=ens3)
INTERFACE      ?= eth0
PCAP_FILE      ?= capture.pcap
COMPOSE_FILE   := docker-compose.yml

# Colours for pretty help output
BOLD   := \033[1m
RESET  := \033[0m
GREEN  := \033[32m
YELLOW := \033[33m
CYAN   := \033[36m

# =============================================================================
# PHONY targets
# =============================================================================
.PHONY: help setup up down logs \
        train-classifier verify-audit \
        fingerprint-live fingerprint-pcap topology \
        clean

# =============================================================================
# help  — default target, prints usage
# =============================================================================
help:
	@echo ""
	@echo "$(BOLD)ZT-MicroSeg — available make targets$(RESET)"
	@echo "──────────────────────────────────────────────────────────────"
	@echo ""
	@echo "$(CYAN)Setup & Lifecycle$(RESET)"
	@echo "  $(GREEN)setup$(RESET)               Copy .env.example → .env  (run once)"
	@echo "  $(GREEN)up$(RESET)                  docker compose up -d  (core services)"
	@echo "  $(GREEN)down$(RESET)                docker compose down"
	@echo "  $(GREEN)logs$(RESET)                docker compose logs -f"
	@echo "  $(GREEN)clean$(RESET)               docker compose down -v  (destroys volumes)"
	@echo ""
	@echo "$(CYAN)ML / Audit$(RESET)"
	@echo "  $(GREEN)train-classifier$(RESET)    Train / refresh the Random Forest model"
	@echo "  $(GREEN)verify-audit$(RESET)        Verify hash-chain integrity of audit log"
	@echo ""
	@echo "$(CYAN)Linux-only (run natively — NOT via Docker)$(RESET)"
	@echo "  $(YELLOW)fingerprint-live$(RESET)    Capture live traffic on INTERFACE (root required)"
	@echo "                      Override: make fingerprint-live INTERFACE=ens3"
	@echo "  $(YELLOW)fingerprint-pcap$(RESET)    Replay offline .pcap  (set PCAP_FILE=<path>)"
	@echo "                      Override: make fingerprint-pcap PCAP_FILE=/tmp/cap.pcap"
	@echo "  $(YELLOW)topology$(RESET)            Launch Mininet + Ryu SDN topology (root required)"
	@echo ""
	@echo "$(BOLD)⚠  fingerprint-agent and enforcement-sim require a Linux host$(RESET)"
	@echo "   with raw-socket privileges and Mininet kernel modules."
	@echo ""

# =============================================================================
# setup — copy the example env file (idempotent)
# =============================================================================
setup:
	@if [ -f .env ]; then \
		echo ".env already exists — skipping copy. Edit it manually if needed."; \
	else \
		cp .env.example .env; \
		echo "✔  .env created from .env.example. Edit it before running 'make up'."; \
	fi

# =============================================================================
# Core Docker Compose operations
# =============================================================================
up:
	@echo "→ Starting core ZT-MicroSeg services…"
	docker compose -f $(COMPOSE_FILE) up -d --build
	@echo "✔  Services started. Dashboard → http://localhost:3000"
	@echo "   Policy Engine → http://localhost:8000"
	@echo "   Classification Service → http://localhost:8001"

down:
	@echo "→ Stopping ZT-MicroSeg services…"
	docker compose -f $(COMPOSE_FILE) down
	@echo "✔  Services stopped."

logs:
	docker compose -f $(COMPOSE_FILE) logs -f

# =============================================================================
# train-classifier — build / refresh the Random Forest model
# =============================================================================
train-classifier:
	@echo "→ Training device classifier…"
	@if [ ! -d classification-service/.venv ]; then \
		echo "  Creating virtualenv in classification-service/.venv…"; \
		python3 -m venv classification-service/.venv; \
	fi
	@( \
		source classification-service/.venv/bin/activate && \
		pip install -q --upgrade pip && \
		pip install -q -r classification-service/requirements.txt && \
		cd classification-service && \
		python -c "\
from classifier.ml_classifier import DeviceClassifier; \
c = DeviceClassifier(); \
c.load_or_create_model('models/rf_classifier.joblib')" \
	)
	@echo "✔  Model written to classification-service/models/rf_classifier.joblib"

# =============================================================================
# verify-audit — run the chain-integrity check SQL against Postgres
# =============================================================================
verify-audit:
	@echo "→ Verifying audit-log hash chain…"
	@docker compose -f $(COMPOSE_FILE) exec -T postgres \
		psql -U $${DB_USER:-postgres} -d $${DB_NAME:-ztmicroseg} \
		-f /docker-entrypoint-initdb.d/verify_chain.sql \
		2>/dev/null || \
	psql \
		-h $${DB_HOST:-localhost} \
		-p $${DB_PORT:-5432} \
		-U $${DB_USER:-postgres} \
		-d $${DB_NAME:-ztmicroseg} \
		-f policy-engine/db/verify_chain.sql
	@echo "✔  Audit chain verification complete."

# =============================================================================
# fingerprint-live — passive live capture (Linux + root ONLY)
# =============================================================================
fingerprint-live:
	@echo "→ Starting live fingerprint capture on interface $(INTERFACE)…"
	@echo "  ⚠  This target must be run as root on a Linux host."
	@cd fingerprint-agent && \
		python main.py --interface $(INTERFACE)

# =============================================================================
# fingerprint-pcap — offline pcap replay (Linux ONLY)
# =============================================================================
fingerprint-pcap:
	@if [ -z "$(PCAP_FILE)" ]; then \
		echo "ERROR: PCAP_FILE is not set. Usage: make fingerprint-pcap PCAP_FILE=/path/to/capture.pcap"; \
		exit 1; \
	fi
	@echo "→ Replaying pcap file: $(PCAP_FILE)"
	@cd fingerprint-agent && \
		python main.py --pcap-file $(PCAP_FILE)

# =============================================================================
# topology — Mininet SDN topology (Linux + Mininet + Ryu ONLY)
# =============================================================================
topology:
	@echo "→ Launching Mininet + Ryu ZT-MicroSeg topology…"
	@echo "  ⚠  This target must be run as root on a Linux host with Mininet"
	@echo "     and Ryu installed. See enforcement-sim/README.md for setup."
	@cd enforcement-sim && \
		sudo python topology.py

# =============================================================================
# clean — nuclear option: remove containers, networks, AND volumes
# =============================================================================
clean:
	@echo "⚠  This will DESTROY all database volumes (pgdata). Continue? [y/N] " && \
		read ans && [ $${ans:-N} = y ] || (echo "Aborted."; exit 1)
	docker compose -f $(COMPOSE_FILE) down -v --remove-orphans
	@echo "✔  All containers, networks, and volumes removed."
