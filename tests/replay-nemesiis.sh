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
# CVE-2026-105519: the request shape, including the NemesIIS requests that share it, the encoded query mark
# and a lower-case probe; nothing for an ordinary cookieless session, plain traversal or a token in the query.
jq -es '
  (map(select(.note == "LocalNSM::IIS_Path_Equivalence")) as $found |
   ($found | map(.["id.orig_h"]) | unique) ==
     (["192.0.2.48","192.0.2.53","192.0.2.60","192.0.2.61","192.0.2.77","192.0.2.78","192.0.2.79",
       "192.0.2.80","192.0.2.81","192.0.2.100","192.0.2.101","192.0.2.102","192.0.2.103","198.51.100.20"] | sort) and
   ($found | map(select(.msg | contains("probe shape")) | .["id.orig_h"]) | unique) == ["192.0.2.101"] and
   all($found[]; .msg | startswith("HTTP request 1 showed an IIS CVE-2026-105519 network marker"))) and
  all(.[]; .["id.orig_h"] | test("^192\\.0\\.2\\.10[4-6]$") | not)
' notice.log
suricata -V
mkdir suricata
home='vars.address-groups.HOME_NET=[198.51.100.0/24]'
cat "$root/local-nemesiis.rules" "$root/local-nemesiis-ip.rules" > "$work/nemesiis.rules"
suricata -T -S "$work/nemesiis.rules" -l "$work/suricata" --set "$home"
suricata -T -S "$root/optional/nemesiis-ja3.rules" -l "$work/suricata" --set "$home"
suricata -r "$pcap" -S "$work/nemesiis.rules" -l "$work/suricata" --set "$home"
jq -s 'map(select(.event_type == "alert") |
  [.alert.signature_id, (if .src_port == 80 then .dest_ip else .src_ip end)])' \
  "$work/suricata/eve.json" > "$work/alerts.json"
jq -e '
  map(select(.[1] | test("^192\\.0\\.2\\.(4[0-9]|5[0-5])$"))) |
  unique | sort ==
  [[1004840,"192.0.2.46"],[1004840,"192.0.2.47"],
   [1004840,"192.0.2.51"],[1004840,"192.0.2.52"],
   [1004841,"192.0.2.46"],[1004841,"192.0.2.47"],
   [1004841,"192.0.2.52"],
   [1004842,"192.0.2.48"],[1004842,"192.0.2.53"],
   [1004843,"192.0.2.42"],
   [1004844,"192.0.2.41"],[1004844,"192.0.2.54"],
   [1004845,"192.0.2.41"],[1004846,"192.0.2.44"],
   [1004847,"192.0.2.43"],[1004848,"192.0.2.55"],
   [1004849,"192.0.2.40"],
   [1004868,"192.0.2.48"],[1004868,"192.0.2.53"],
   [1004875,"192.0.2.47"]]
' "$work/alerts.json"
jq -e '
  (["192.0.2.60","192.0.2.61","192.0.2.77","192.0.2.78","192.0.2.79",
    "192.0.2.80","192.0.2.81","198.51.100.20"] as $clients |
   [$clients[] as $client | (1004840,1004841,1004842,1004843,1004849) | [., $client]]) - . == []
' "$work/alerts.json"
jq -e '
  map(select(.[0] >= 1004850 and .[0] <= 1004861)) | sort ==
  ([[1004850,"192.0.2.60"],[1004850,"192.0.2.61"],[1004850,"192.0.2.96"],
    [1004850,"198.51.100.20"],[1004850,"198.51.100.20"],
    [1004851,"192.0.2.70"],[1004851,"192.0.2.71"],[1004852,"192.0.2.72"],
    [1004853,"192.0.2.73"],[1004854,"192.0.2.74"],
    [1004855,"192.0.2.75"],[1004856,"192.0.2.76"],
    [1004857,"134.209.214.41"],[1004857,"137.184.195.44"],
    [1004857,"79.133.42.141"],[1004857,"91.224.92.155"],
    [1004858,"75.127.14.90"]] +
   [[1004850,"192.0.2.97"]] +
   [range(70;77) | [1004850,"192.0.2.\(.)"]] | sort)
' "$work/alerts.json"
jq -e '
  map(select(.[0] >= 1004862 and .[0] <= 1004867)) | unique ==
  ([[1004862,"192.0.2.97"],[1004864,"192.0.2.97"],
    [1004865,"198.51.100.44"],[1004865,"198.51.100.47"],
    [1004866,"198.51.100.45"],[1004867,"198.51.100.46"],[1004863,"198.51.100.20"]] +
   (["60","61","77","78","79","80","81"] | map([1004863,"192.0.2." + .])) | sort)
' "$work/alerts.json"
jq -e 'all(.[]; .[1] | test("^192\\.0\\.2\\.9[0-4]$") | not)' "$work/alerts.json"
jq -e '
  (map(select(.[0] >= 1004868 and .[0] <= 1004869)) | unique ==
    ([[1004869,"192.0.2.101"]] +
     (["192.0.2.48","192.0.2.53","192.0.2.60","192.0.2.61","192.0.2.77","192.0.2.78","192.0.2.79",
       "192.0.2.80","192.0.2.81","192.0.2.100","192.0.2.102","192.0.2.103","198.51.100.20"] | map([1004868, .])) | sort)) and
  (map(select(.[0] == 1004842 and (.[1] | test("^192\\.0\\.2\\.10[0-9]$")))) | unique ==
    [[1004842,"192.0.2.100"],[1004842,"192.0.2.101"],[1004842,"192.0.2.103"]]) and
  all(.[]; .[1] | test("^192\\.0\\.2\\.10[4-6]$") | not)
' "$work/alerts.json"
jq -e '
  map(select(.[0] >= 1004870 and .[0] <= 1004873)) | unique ==
  [[1004870,"198.51.100.48"],[1004870,"198.51.100.53"],[1004871,"198.51.100.49"],
   [1004872,"198.51.100.50"],[1004873,"198.51.100.51"]]
' "$work/alerts.json"
# The injection anywhere in the path (1004874-1004877): the field variant under /EWS/ (.110-.113) and every
# earlier payload that carries the same closed pragma; ordinary Exchange requests (.114-.117) stay silent.
jq -e '
  def hits($sid): map(select(.[0] == $sid) | .[1]) | unique;
  hits(1004874) == (["192.0.2.112","192.0.2.113","198.51.100.20"] +
    (["60","61","70","71","72","73","74","75","76","77","78","79","80","81","95","96","97"] | map("192.0.2." + .)) | sort) and
  hits(1004875) == ["192.0.2.112","192.0.2.113","192.0.2.47"] and
  hits(1004876) == ["192.0.2.110","192.0.2.111","192.0.2.112","192.0.2.113"] and
  hits(1004877) == (["192.0.2.112","192.0.2.113","198.51.100.20"] +
    (["60","61","70","71","72","73","74","75","76","96","97"] | map("192.0.2." + .)) | sort) and
  all(.[]; .[1] | test("^192\\.0\\.2\\.11[4-7]$") | not)
' "$work/alerts.json"
mkdir path-limit
cd path-limit
zeek -r "$pcap" "$root/nemesiis.zeek" LogAscii::use_json=T \
  -e 'redef LocalNSM::max_path_bytes = 250;'
jq -es 'any(.[]; .note == "LocalNSM::NemesIIS_Inspection_Limit" and
  .["id.orig_h"] == "192.0.2.45")' notice.log
zeek -a "$root/campaign.zeek"
mkdir "$work/incident"
cd "$work/incident"
zeek -r "$pcap" "$root/nemesiis.zeek" "$root/nemesiis-intel.zeek" LogAscii::use_json=T \
  -e 'redef Site::private_address_space_is_local=F; redef Site::local_nets += {198.51.100.0/24};'
jq -s 'map(select(.note | startswith("LocalNSM::NemesIIS_")) |
  {note: (.note | sub("LocalNSM::NemesIIS_"; "")), client: .["id.orig_h"], src, msg, sub: (.sub // ""),
   kind: ((.msg | capture("marker: (?<kind>[^;.]*)").kind) // ""),
   status: ((.msg | capture("response (?<status>[0-9]+)").status | tonumber) // null),
   bytes: ((.msg | capture(", (?<bytes>[0-9]+) body bytes").bytes | tonumber) // null)})' \
  notice.log > findings.json
jq -e '
  map(select(.note == "Likely_Execution") | [.client, .src]) | sort ==
  ([["192.0.2.60","192.0.2.60"],["192.0.2.61","192.0.2.61"],["192.0.2.96","192.0.2.96"],
    ["198.51.100.20","192.0.2.60"],["198.51.100.20","192.0.2.61"],["192.0.2.97","192.0.2.97"],
    ["192.0.2.112","192.0.2.112"],["192.0.2.113","192.0.2.113"]] +
   [range(70;77) | "192.0.2.\(.)" | [., .]] | sort)
' findings.json
jq -e 'all(.[] | select(.note == "Likely_Execution"); .status == 200 and (.msg | contains("likely executed")))' findings.json
# The field variant under /EWS/: probe and traversal flagged, payloads reported as exploit paths that read
# machine keys, ordinary Exchange requests silent.
jq -e '
  (map(select(.client | test("^192\\.0\\.2\\.11[0-7]$")) | [.client, .note, .kind]) | unique) ==
  [["192.0.2.110","Suspicious_Path","traversal through dots and spaces that Windows trims"],
   ["192.0.2.111","Suspicious_Path","traversal through dots and spaces that Windows trims"],
   ["192.0.2.112","Exploit_URI","closed pragma and line separator inside the path"],
   ["192.0.2.112","Likely_Execution",""],
   ["192.0.2.112","Suspicious_Path","traversal through dots and spaces that Windows trims"],
   ["192.0.2.113","Exploit_URI","closed pragma and line separator inside the path"],
   ["192.0.2.113","Likely_Execution",""],
   ["192.0.2.113","Suspicious_Path","traversal through dots and spaces that Windows trims"]] and
  all(.[] | select(.client == "192.0.2.112" or .client == "192.0.2.113"); .sub | startswith("payload capability: key theft"))
' findings.json
jq -e '
  map(select(.note == "Code_Injection_Path" and (.client | test("^192\\.0\\.2\\.6[01]$"))) |
      [.client, .status, .bytes]) | sort ==
  [["192.0.2.60",200,0],["192.0.2.60",404,1885],["192.0.2.60",500,3420],
   ["192.0.2.61",200,0],["192.0.2.61",500,3420]]
' findings.json
jq -e '
  any(.[]; .client == "192.0.2.60" and .note == "Exploit_URI" and
    .kind == "exploit quote prefix after cookieless token" and
    .sub == "payload capability: command execution, out-of-band input; request shape: POST with 70-byte text/plain body, no User-Agent, IP-literal Host") and
  ([.[] | select(.client == "192.0.2.61" and .note == "WinSxS_Burst") | .kind] ==
    ["WinSxS exploit paths from more than one client to one server in ten minutes"])
' findings.json
jq -e '
  map(select(.client == "198.51.100.20")) |
  all(.[]; . as $finding | (.src | test("^192\\.0\\.2\\.6[01]$")) and
    (.sub | contains("forwarded client \($finding.src) named by X-Forwarded-For"))) and
  (map(select(.note == "WinSxS_Burst") | [.src, .kind]) | sort ==
    [["192.0.2.60","three distinct WinSxS exploit paths in ten minutes"],
     ["192.0.2.61","WinSxS exploit paths from more than one client to one server in ten minutes"]])
' findings.json
jq -e '
  map(select(.note == "Response_Marker") | [.client, .kind]) | sort ==
  [["192.0.2.70","response header X-Marker: hackedhacked"],
   ["192.0.2.71","response header X-Marker: pwned"],
   ["192.0.2.72","response header X-VulTriggered"],
   ["192.0.2.73","response body begins NEMESIIS-RCE:"],
   ["192.0.2.74","response body contains RCE: after an exploit path"],
   ["192.0.2.97","response header X-NemesIIS (public proof of concept)"]]
' findings.json
jq -e '
  any(.[]; .client == "192.0.2.97" and .note == "Marker_Header" and .kind == "User-Agent of the public proof of concept") and
  (map(select(.kind == "backslash traversal chain after the query delimiter") | .client) | unique ==
    ["192.0.2.60","192.0.2.61","192.0.2.77","192.0.2.78","192.0.2.79","192.0.2.80","192.0.2.81","198.51.100.20"])
' findings.json
jq -e '
  map(select(.note == "Input_Header") | [.client, .kind]) | sort ==
  [["192.0.2.75","command carried in request header X-Cmd (value not logged)"],
   ["192.0.2.76","file path carried in request header X-Path (value not logged)"]]
' findings.json
if grep -q 'fixture-value' notice.log; then
  echo 'FAIL: request header value logged' >&2
  exit 1
fi
jq -e '
  map(select(.note == "Code_Injection_Path" and (.client | test("^192\\.0\\.2\\.7[0-6]$"))) |
      [.client, (.sub | split("; ")[0])]) | sort ==
  [["192.0.2.70","payload capability: marker only"],
   ["192.0.2.71","payload capability: command execution, separator evasion"],
   ["192.0.2.72","payload capability: key use"],
   ["192.0.2.73","request shape: no User-Agent"],
   ["192.0.2.74","payload capability: command execution, separator evasion"],
   ["192.0.2.75","payload capability: command execution, out-of-band input"],
   ["192.0.2.76","payload capability: file read, out-of-band input"]]
' findings.json
jq -e '
  map(select(.note == "Code_Injection_Path" and (.client | test("^192\\.0\\.2\\.(7[7-9]|8[01]|95)$"))) |
      [.client, (.status // "no response seen")]) | sort ==
  [["192.0.2.77",500],["192.0.2.78",500],["192.0.2.79",500],
   ["192.0.2.80","no response seen"],["192.0.2.81",500],["192.0.2.95",500]]
' findings.json
jq -e 'any(.[]; .client == "192.0.2.80" and (.msg | endswith("no response seen")))' findings.json
jq -e 'all(.[]; .client | test("^192\\.0\\.2\\.9[0-4]$") | not)' findings.json
jq -es '
  map([.["seen.indicator"], (.sources | join(","))]) | unique ==
  ([["129.226.91.205","Huntress-NemesIIS"],["134.209.214.41","Incident-NemesIIS-confirmed"],
   ["137.184.195.44","Incident-NemesIIS-confirmed"],["149.104.111.71","Huntress-NemesIIS"],
   ["149.104.111.71/x","Huntress-NemesIIS"],["75.127.14.90","Incident-NemesIIS-probable"],
   ["79.133.42.141","Incident-NemesIIS-confirmed"],["91.224.92.155","Incident-NemesIIS-confirmed"],
   ["c05.45-39-198-18.sslip.io","Huntress-NemesIIS"],["td-pool-01.f1push-eino.workers.dev","Huntress-NemesIIS"],
   ["144.31.6.10","Acronis-TRU-NemesIIS"],["179.43.175.22.nip.io","Acronis-TRU-NemesIIS"],
   ["45.86.68.64","Acronis-TRU-NemesIIS"],["45.86.68.64/1.ps1","Acronis-TRU-NemesIIS"],
   ["friend-longest-interested-clients.trycloudflare.com","Acronis-TRU-NemesIIS"]] | sort)
' intel.log
echo 'PASS: NemesIIS Zeek and Suricata replay'
