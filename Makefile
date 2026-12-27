# OSCP Atlas — build, check and deploy.

.ONESHELL:
#
# `make deploy` refuses to ship unless `make check` passes. That exists because
# a bad command in this tool is read under exam pressure and trusted.

SHELL   := /bin/bash
PY      := python3 -I
HOST    := root@atlas
V4_APP  := /opt/oscp-atlas-v4
LIVE_APP:= /opt/oscp-atlas
FILES   := index.html app.js style.css curriculum.js curriculum.json favicon.svg \
           server.py custom-methodology.js build-curriculum.py \
           paths/parser.js paths/graph.js paths/queries.js paths/icons.js paths/ui.js \
           paths/state-adapter.js paths/rules.js paths/rules.json paths/next-ui.js paths/probe-import.js \
           vendor/jszip.min.js vendor/cytoscape.min.js
# folders FILES lives in on the box - created before the copy
DIRS    := paths vendor
V4_URL  := https://10.10.10.187:8444/
LIVE_URL:= https://10.10.10.187:8443/

.PHONY: help build check check-quick audit test test-fast test-browser test-paths verify verify-affected deploy screenshots setup-git \
        pipeline coverage clean promote

help:
	@echo "make build       regenerate curriculum.js from curriculum.json"
	@echo "make check       lint, schema, resources, tokens, links, shell parsing"
	@echo "make test        check + both browser suites against the V4 instance"
	@echo "make verify      EVERYTHING in parallel (static gate, paths unit, all browser suites, phase2) -> VERIFY PASS/FAIL"
	@echo "make verify-affected  only the suites this branch's changes can break"
	@echo "make test-browser  playwright suites against a local server on :8897 (serial, slow)"
	@echo "make deploy      check, then deploy to the V4 dev instance (:8444)"
	@echo "make pipeline    full curriculum regeneration in the CORRECT order"
	@echo "make screenshots regenerate docs screenshots from a throwaway instance"
	@echo "make promote     deploy to the LIVE instance (:8443) - asks first"

build:
	@$(PY) build-curriculum.py

coverage:
	@$(PY) coverage-report.py | head -12

# All real checking lives in check.py - inline python in a Makefile recipe is
# mangled by make's own $ expansion, which is how this was first written.
check:
	@$(PY) check.py

check-quick:
	@$(PY) check.py --quick

audit:
	@$(PY) audit-curriculum.py | head -6

test: check
	@$(PY) tests/test_v4_acceptance.py
	@bash tests/run_phase2.sh

test-fast: check
	@$(PY) tests/test_v4_acceptance.py

# Playwright suites. Kali's python3-playwright pairs a 1.55 Python package
# with a 1.38 Node driver and dies before launching a browser, so these run
# from a venv holding a matched pair, against the chromium already on the box.
# They need a server on $(PW_URL) - they do not start one.
PW      := /home/mark/.venvs/atlas-pw/bin/python
PW_URL  := http://127.0.0.1:8897/
PW_TESTS:= tests/test_search_collapsed.py tests/test_service_split.py tests/test_service_in_adset.py \
           tests/test_service_panel.py tests/test_breach_flow.py tests/test_dc_hosts_help.py tests/test_nmap_import.py \
           tests/test_nmap_duplicate_target.py tests/test_substitution_tokens.py \
           tests/test_service_port_order.py tests/test_instances_and_gating.py \
           tests/test_decision_paths.py tests/test_exam_rules.py tests/test_loose_ends.py tests/test_postex_workflow.py tests/test_find_next_host_order.py tests/test_cred_evidence.py tests/test_workflow_row_identity.py tests/test_drag_edit.py tests/test_tab_drag.py tests/test_tab_sections.py tests/test_loot.py tests/test_loot_spray.py tests/test_loot_catalog.py tests/test_crack_ladder.py tests/test_cred_groups.py tests/test_smb_tiers.py tests/test_nxcplus_loot.py tests/test_paths_ui.py tests/test_paths_snapshot.py tests/test_next_moves.py tests/test_method_picker.py tests/test_password_hunt_visibility.py tests/test_winpeas_shell.py tests/test_ad_landing_checklist.py tests/test_lsa_unknown_secrets.py tests/test_findings.py

# The fast way to test: every suite on its own throwaway server, in parallel,
# ending on one VERIFY PASS / VERIFY FAIL line. See tests/run_all.py.
verify:
	@$(PY) tests/run_all.py

verify-affected:
	@$(PY) tests/run_all.py --affected

# Atlas Paths unit tests (parser / graph / queries) - plain node, no browser
test-paths:
	@node --test tests/paths/*.test.js

test-browser: test-paths
	@for t in $(PW_TESTS); do echo "== $$t"; ATLAS_URL=$(PW_URL) $(PW) $$t || exit 1; done

# The order matters: the recon phase is rebuilt AFTER the slice merge, because
# the recon slice was converted from the pre-restructure tasks and merging it
# reverts the seven-step workflow's content.
pipeline:
	@$(PY) merge-v4-slices.py
	@$(PY) rebuild-recon.py
	@$(PY) fix-web-links.py
	@$(PY) assign-scope-ports.py
	@$(PY) fix-integrity.py
	@$(PY) audit-executables.py --fix
	@$(PY) fix-shell-syntax.py | tail -2
	@$(PY) build-curriculum.py
	@$(MAKE) --no-print-directory check

deploy: check
	@ssh $(HOST) 'cd $(V4_APP) && mkdir -p $(DIRS)'
	@for f in $(FILES); do scp -q $$f $(HOST):$(V4_APP)/$$f; done
	@ssh $(HOST) 'chmod -R a+rX $(V4_APP) && systemctl restart oscp-atlas-v4'
	@sleep 2
	@curl -sk -o /dev/null -w "  V4   :8444 -> HTTP %{http_code}\n" $(V4_URL)
	@curl -sk -o /dev/null -w "  live :8443 -> HTTP %{http_code} (untouched)\n" $(LIVE_URL)
	@echo "Remember to bump ?v= in index.html when JS or CSS changed."

screenshots:
	@rm -rf /tmp/atlas-shotdata && mkdir -p /tmp/atlas-shotdata
	@($(PY) server.py --bind 127.0.0.1 --port 8899 --data /tmp/atlas-shotdata &) ; sleep 2
	@$(PY) tests/make_screenshots.py ; \
	  PID=$$(ss -lptn 'sport = :8899' | grep -oP 'pid=\K[0-9]+' | head -1); \
	  [ -n "$$PID" ] && kill $$PID || true
	@rm -rf /tmp/atlas-shotdata

promote: test
	@echo "This deploys V4 over the LIVE instance on :8443."
	@read -p "Type PROMOTE to continue: " a; [ "$$a" = PROMOTE ] || { echo aborted; exit 1; }
	@ssh $(HOST) 'cd $(LIVE_APP) && mkdir -p $(DIRS)'
	@for f in $(FILES); do scp -q $$f $(HOST):$(LIVE_APP)/$$f; done
	@ssh $(HOST) 'chmod -R a+rX $(LIVE_APP) && systemctl restart oscp-atlas'
	@curl -sk -o /dev/null -w "  live :8443 -> HTTP %{http_code}\n" $(LIVE_URL)

clean:
	@rm -rf v4work/out/*.tmp __pycache__

# One-time per clone. curriculum.js is generated from curriculum.json, so a
# merge should never fight over it: take ours and rebuild. The driver name is
# in .gitattributes; git refuses to run a driver it has not been told about.
setup-git:
	git config merge.ours.driver true
	@echo "curriculum.js merges as ours; run 'make build' after any merge"
