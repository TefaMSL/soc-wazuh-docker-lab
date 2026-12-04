#!/usr/bin/env bash
# Safely send synthetic SOC alerts to test the Python alert responder & deduplication.
set -Eeuo pipefail

ENDPOINT="${1:-http://127.0.0.1:8088/webhook}"

send_event() {
  local label="$1" payload="$2"
  echo "==> Sending: ${label}"
  curl -fsS -X POST -H "Content-Type: application/json" -d "${payload}" "${ENDPOINT}"
  echo ""
}

send_event "Cisco IOS Config Change (Rule 100100)" \
  '{"rule":{"id":"100100","level":7,"description":"Cisco IOS: Running configuration modified"},"agent":{"name":"core-sw-01"},"srcip":"192.0.2.10"}'

send_event "Cisco SSH Brute Force (Rule 100102)" \
  '{"rule":{"id":"100102","level":12,"description":"Cisco IOS: Possible SSH/VTY brute-force attack"},"agent":{"name":"edge-rtr-01"},"srcip":"198.51.100.77"}'

send_event "Duplicate Brute Force (should be deduplicated)" \
  '{"rule":{"id":"100102","level":12,"description":"Cisco IOS: Possible SSH/VTY brute-force attack"},"agent":{"name":"edge-rtr-01"},"srcip":"198.51.100.77"}'

send_event "Low Severity Noise (should be ignored)" \
  '{"rule":{"id":"5001","level":3,"description":"Routine informational event"},"agent":{"name":"lab-web-01"},"srcip":"203.0.113.5"}'
