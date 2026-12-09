#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
pcap="$root/tests/nemesiis.pcap"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

zeek -r "$pcap" "$root/nemesiis.zeek" LogAscii::use_json=T
jq -es '
  map(select(.note | startswith("LocalNSM::NemesIIS_")) |
      [.note, .["id.orig_h"]]) |
  sort |
  any(. == ["LocalNSM::NemesIIS_Exploit_URI","192.0.2.40"]) and
  any(. == ["LocalNSM::NemesIIS_Marker_Header","192.0.2.41"]) and
  any(. == ["LocalNSM::NemesIIS_WinSxS_Path","192.0.2.42"]) and
  any(. == ["LocalNSM::NemesIIS_WinSxS_Burst","192.0.2.42"]) and
  any(. == ["LocalNSM::NemesIIS_Payload_Body","192.0.2.43"]) and
  any(. == ["LocalNSM::NemesIIS_Output_File_GET","192.0.2.44"]) and
  any(. == ["LocalNSM::NemesIIS_Padding_URI","192.0.2.45"]) and
  any(. == ["LocalNSM::NemesIIS_Code_Injection_Path","192.0.2.46"]) and
  any(. == ["LocalNSM::NemesIIS_Code_Injection_Path","192.0.2.47"]) and
  any(. == ["LocalNSM::NemesIIS_Cookieless_Traversal","192.0.2.48"]) and
  any(. == ["LocalNSM::NemesIIS_Inspection_Limit","192.0.2.50"]) and
  any(. == ["LocalNSM::NemesIIS_Suspicious_Path","192.0.2.51"]) and
  any(. == ["LocalNSM::NemesIIS_Code_Injection_Path","192.0.2.52"]) and
  any(. == ["LocalNSM::NemesIIS_Cookieless_Traversal","192.0.2.53"])
' notice.log
jq -es 'all(.[]; .["id.orig_h"] != "192.0.2.49" or
  (.note | test("NemesIIS_(Suspicious_Path|Code_Injection_Path|Cookieless_Traversal)") | not))' notice.log
jq -es 'all(.[]; .["id.orig_h"] != "192.0.2.54" or
  .note != "LocalNSM::NemesIIS_Marker_Header")' notice.log
jq -es '[.[] | select(.note == "LocalNSM::NemesIIS_WinSxS_Burst" and
  .["id.orig_h"] == "192.0.2.42")] | length == 1' notice.log
mkdir path-limit
cd path-limit
zeek -r "$pcap" "$root/nemesiis.zeek" LogAscii::use_json=T \
  -e 'redef LocalNSM::max_path_bytes = 250;'
jq -es 'any(.[]; .note == "LocalNSM::NemesIIS_Inspection_Limit" and
  .["id.orig_h"] == "192.0.2.45")' notice.log
echo 'PASS: NemesIIS Zeek replay'
