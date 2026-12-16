#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
pcap="$root/tests/sap-saml.pcap"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# The fixture's proxy and servers are local; its clients are not.
site='redef Site::private_address_space_is_local=F; redef Site::local_nets += {198.51.100.0/24};'
findings() {
  jq -s 'map(select(.note | startswith("LocalNSM::SAP_SAML_")) |
    {note: (.note | sub("LocalNSM::SAP_SAML_"; "")), client: .["id.orig_h"], src, msg, sub: (.sub // ""),
     kind: ((.msg | capture("marker: (?<kind>[^;]*)").kind) // "")})' notice.log
}

zeek -r "$pcap" "$root/sap-saml.zeek" "$root/nemesiis.zeek" LogAscii::use_json=T -e "$site"
findings > findings.json
# 192.0.2.120 is the observed sequence and 192.0.2.128 the same behind a proxy; .121-.129, .139-.142
# and .144-.147 each isolate one signal. 192.0.2.130-.136, .138 and .145 are ordinary traffic and near
# misses; .143 is a metadata fetch before an ordinary logon, where the sequence is reported and the
# session is not.
jq -e '
  def n($note; $clients): $clients | map([$note, "192.0.2.\(.)"]);
  (map([.note, .src]) | sort) ==
  (n("Metadata_Fetch"; [120,124,128,137,143]) + n("Recon_Then_Response"; [120,128,143]) +
   n("Unsigned_Response"; [120,120,120,121,123,127,128,140,142,144,146,147]) +
   n("Standard_User"; [120,120,120,122,123,127,128,129,139,147]) +
   n("Scripted_Response"; [120,120,120,123,125,128]) + n("Response_Burst"; [120,126]) +
   n("Likely_Logon"; [120,122,128]) + n("Inspection_Limit"; [141]) | sort)
' findings.json
jq -e '
  (map(select(.note == "Standard_User") | [.src, .kind]) | unique) ==
  [["192.0.2.120","NameID names standard user DDIC"],["192.0.2.120","NameID names standard user SAP*"],
   ["192.0.2.122","NameID names standard user DDIC"],["192.0.2.123","NameID names standard user SAP*"],
   ["192.0.2.127","NameID names standard user DDIC"],["192.0.2.128","NameID names standard user DDIC"],
   ["192.0.2.129","attribute value names standard user TMSADM"],
   ["192.0.2.139","NameID names standard user DDIC"],["192.0.2.147","NameID names standard user DDIC"]] and
  (map(select(.note == "Recon_Then_Response") | [.src, (.kind | contains("Fiori launchpad requested in between"))]) | sort) ==
  [["192.0.2.120",true],["192.0.2.128",false],["192.0.2.143",false]] and
  (map(select(.note == "Response_Burst") | [.src, (.kind | capture("naming (?<n>[0-9]+)").n)]) | sort) ==
  [["192.0.2.120","2"],["192.0.2.126","3"]] and
  (map(select(.note == "Inspection_Limit") | .kind) ==
   ["request to the assertion consumer service carries no readable SAMLResponse parameter"])
' findings.json
# The outcome belongs to its own request: of three forged responses one was answered with a session, and
# on 192.0.2.142 the session answered the signed logon that followed the unsigned one.
jq -e '
  (map(select(.note == "Likely_Logon") | [.src, (.msg | capture("answered with (?<cookie>[^,]*),").cookie)]) | sort) ==
  [["192.0.2.120","SAP_SESSIONID_FIX_001"],["192.0.2.122","MYSAPSSO2"],["192.0.2.128","SAP_SESSIONID_FIX_001"]] and
  (map(select(.note == "Unsigned_Response" and .src == "192.0.2.120") | (.msg | capture("response (?<s>[0-9]+)").s)) | sort) ==
  ["200","302","500"] and
  all(.[] | select(.src == "192.0.2.123"); .msg | contains("POST /sap(bD1lbiZjPTAwMQ==)/bc/ui2/flp")) and
  all(.[] | select(.src == "192.0.2.128"); .client == "198.51.100.61" and
    (.sub | contains("forwarded client 192.0.2.128 named by X-Forwarded-For from local 198.51.100.61"))) and
  all(.[] | select(.src == "192.0.2.147"); .sub | contains("SAMLResponse parameter repeated")) and
  any(.[]; .src == "192.0.2.120" and .note == "Unsigned_Response" and
    .sub == "subject SAP*; unsolicited (no InResponseTo); no Referer or Origin; User-Agent fixture-saml-client/0.1")
' findings.json
if grep -q -e 'fixture-session-value' -e 'fixture-ticket-value' notice.log; then
  echo 'FAIL: cookie value logged' >&2
  exit 1
fi
# The fixture trips nothing written for NemesIIS, whose paths also carry parentheses.
jq -es 'all(.[]; .note | startswith("LocalNSM::SAP_SAML_"))' notice.log
# The retrospective hunt sees the same sequence in the log, keyed on the client the proxy named.
LOCAL_NETS=198.51.100.0/24 ruby "$root/hunt-sap-saml.rb" http.log | jq -es '
  (map(select(.hunt == "sap_saml_metadata_then_acs") | [.source, .posts, .launchpad_between]) | sort) ==
  [["192.0.2.120",3,true],["192.0.2.128",1,false],["192.0.2.143",1,false]] and
  (map(select(.hunt == "sap_saml_acs_burst") | .source) | sort) == ["192.0.2.120","192.0.2.126"]'

# A response cut off by the inspection limit is reported as unread, never as unsigned.
mkdir limit
cd limit
zeek -r "$pcap" "$root/sap-saml.zeek" LogAscii::use_json=T -e "$site" \
  -e 'redef LocalNSM::sap_saml_max_body_bytes = 1024; redef LocalNSM::sap_saml_burst_count = 0;'
findings | jq -e '
  all(.[]; .note != "Unsigned_Response" and .note != "Response_Burst") and
  any(.[]; .src == "192.0.2.121" and .note == "Inspection_Limit" and
    .kind == "SAMLResponse parameter exceeds the inspection limit") and
  any(.[]; .src == "192.0.2.130" and .note == "Inspection_Limit") and
  any(.[]; .src == "192.0.2.120" and .note == "Standard_User")'
# A listed server brings a SAML response on any path into scope.
mkdir ../alias
cd ../alias
zeek -r "$pcap" "$root/sap-saml.zeek" LogAscii::use_json=T -e "$site" \
  -e 'redef LocalNSM::sap_saml_servers += { 198.51.100.70/32 };'
findings | jq -e '(map(select(.src == "192.0.2.135") | .note) | sort) == ["Scripted_Response","Unsigned_Response"]'
cd "$work"

suricata -V
mkdir suricata
cat "$root/local-sap.rules" "$root/optional/sap-saml-burst.rules" > "$work/sap.rules"
suricata -T -S "$root/local-sap.rules" -l "$work/suricata"
suricata -T -S "$work/sap.rules" -l "$work/suricata"
# One thread: 1004879 reads a mark that another flow set, and the default offline mode runs flows in parallel.
suricata --runmode single -r "$pcap" -S "$work/sap.rules" -l "$work/suricata"
jq -s 'map(select(.event_type == "alert") |
  [.alert.signature_id, (if .src_port == 80 then .dest_ip else .src_ip end)])' \
  "$work/suricata/eve.json" > "$work/alerts.json"
# Suricata sees the proxy, 198.51.100.61, where Zeek names 192.0.2.128, and reads only the first of the
# two parameters on 192.0.2.147.
jq -e '
  def n($sid; $clients): $clients | map([$sid, (if . == 61 then "198.51.100.61" else "192.0.2.\(.)" end)]);
  sort ==
  (n(1004878; [120,124,137,143,61]) + n(1004879; [120,143,61]) +
   n(1004880; [120,120,120,121,123,127,140,142,144,146,61]) +
   n(1004881; [120,120,120,122,123,127,129,139,61]) +
   n(1004882; [120,120,120,123,125,61]) +
   n(1004883; [120,61]) + n(1004884; [120,122,61]) +
   n(1004885; [120,126]) | sort)
' "$work/alerts.json"
echo 'PASS: SAP SAML Zeek and Suricata replay'
