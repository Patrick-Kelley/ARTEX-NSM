#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
zeek -r "$root/tests/console.pcap" "$root/campaign-http.zeek" LogAscii::use_json=T
jq -es 'map([.["id.orig_h"], .sub]) | sort == [["192.0.2.1","console description and asset"],["192.0.2.2","console description and asset"]]' notice.log
suricata -r "$root/tests/console.pcap" -S "$root/campaign.rules" -l .
jq -es 'map(select(.event_type=="alert")|[.dest_ip,.alert.signature_id]) | sort == [["192.0.2.1",1004828],["192.0.2.2",1004828]]' eve.json
mkdir lab
cd lab
pcap="$root/tests/artex-norma-lab-sample.pcap"
printf '%s  %s\n' cac4402ee00821b97716871fd6012ddc8bbfccb0ece3eaaeb6826e582ca15af0 "$pcap" | shasum -a 256 -c -
zeek -C -r "$pcap" "$root/campaign-http.zeek" LogAscii::use_json=T
jq -es 'map([.note,.sub]) == [["LocalNSM::Campaign_HTTP_Marker","client identifier"]]' notice.log
suricata -k none -r "$pcap" -S "$root/campaign.rules" -l .
jq -es 'map(select(.event_type=="alert")|.alert.signature_id) == [1004810,1004810]' eve.json