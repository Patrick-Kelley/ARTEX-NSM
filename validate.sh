#!/usr/bin/env bash
set -euo pipefail
set -eu
root=$(dirname "$0")
bash "$root/tests/replay-local.sh"
ruby "$root/tests/hunt-http.rb"
ruby "$root/tests/hunt-shared.rb"
ruby "$root/tests/hunt-fanout.rb"
ruby "$root/tests/hunt-sap-saml.rb"
bash "$root/tests/replay-console-lab.sh"
bash "$root/tests/replay-nemesiis.sh"
bash "$root/tests/replay-sap-saml.sh"
bash "$root/tests/replay-agentic.sh"
exec bash "$root/tests/replay-campaign.sh"