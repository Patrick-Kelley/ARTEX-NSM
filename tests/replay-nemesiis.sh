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
  any(. == ["LocalNSM::NemesIIS_Padding_URI","192.0.2.45"])
' notice.log
echo 'PASS: NemesIIS Zeek replay'
