#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
pcap="$root/tests/agentic.pcap"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

mkdir default configured
(cd default && zeek -r "$pcap" "$root/agentic.zeek" LogAscii::use_json=T)
jq -es 'map(select(.note == "LocalNSM::Decoy_Path_Hit")) == []' default/notice.log
cd configured
zeek -r "$pcap" "$root/agentic.zeek" "$root/agentic-reports-intel.zeek" LogAscii::use_json=T \
  -e 'redef LocalNSM::decoy_paths += { "/internal/build", "/hidden-admin/*" };
      redef Site::private_address_space_is_local=F; redef Site::local_nets += {198.51.100.0/24};'
jq -es 'map([.note, .["id.orig_h"], .sub]) | sort == ([
  ["LocalNSM::Agentic_Client_Name","192.0.2.1","artex in User-Agent"],
  ["LocalNSM::Agentic_Canary_Input","192.0.2.2","canary input in URI"],
  ["LocalNSM::Agentic_Canary_Input","192.0.2.3","canary input in body"],
  ["LocalNSM::Agentic_Canary_Input","192.0.2.4","canary input in header"],
  ["LocalNSM::Decoy_Path_Hit","192.0.2.5","/internal/build"],
  ["LocalNSM::Decoy_Path_Hit","192.0.2.6","/hidden-admin/panel"]] | sort)' notice.log
jq -es 'map([.["seen.indicator"], (.sources | join(","))]) | unique == [
  ["103.158.45.246","FBI-PSA261205-ARTEX"],["185.152.181.15","FBI-PSA261205-ARTEX"],
  ["82.29.129.54","Unit42-CL-STA-1238-Cairn"]]' intel.log
cd "$work"
zeek -a "$root/campaign.zeek"

suricata -V
mkdir suricata
cat "$root/local-agentic.rules" "$root/local-agentic-ip.rules" > agentic.rules
suricata -T -S agentic.rules -l suricata --set 'vars.address-groups.HOME_NET=[198.51.100.0/24]'
suricata -r "$pcap" -S agentic.rules -l suricata --set 'vars.address-groups.HOME_NET=[198.51.100.0/24]'
jq -es 'map(select(.event_type == "alert") | [.alert.signature_id, .src_ip, .dest_ip]) | sort == [
  [1004886,"192.0.2.1","198.51.100.70"],
  [1004887,"192.0.2.2","198.51.100.70"],[1004887,"192.0.2.3","198.51.100.70"],[1004887,"192.0.2.4","198.51.100.70"],
  [1004888,"185.152.181.15","198.51.100.72"],[1004888,"198.51.100.71","103.158.45.246"],
  [1004889,"198.51.100.73","82.29.129.54"]]' suricata/eve.json
echo 'PASS: agentic client name, canary input, decoy paths and reported addresses'
