# ARTEX-NSM

ARTEX-NSM is a standalone set of network detections for Zeek and Suricata. It observes DNS lookups, subsequent TCP connections, TLS server names, and HTTP client behavior associated with reported campaigns. A match describes what the sensor saw; it does not establish which tool or operator sent the traffic.

**Coverage baseline:** With the optional low-confidence IP rules enabled, all 65 pinned upstream ARTEX Suricata signatures fired on the comparison capture with corresponding local findings. The default profile deliberately omits low-confidence IP alerts; Zeek retains all 167 upstream indicator/type pairs. See the [coverage matrix](COVERAGE.md) for mapping and limits.

## Deploy

The [November 25 Microsoft report mapping](COVERAGE.md#microsoft-threat-intelligence-november-25-2026) adds versioned default-client sightings, a source-minute path/error burst hunt, and server-scoped webhook DNS, HTTP and TLS observations. These findings are leads for investigation, not actor attribution.

Load [campaign.zeek](campaign.zeek) in Zeek. Configure `Site::local_nets` and optionally `LocalNSM::monitored_servers`. Inspect `notice.log` for behaviors and `intel.log` for sightings; use JSON logs for the offline hunts. Intel matching enables hashing of visible files, so baseline CPU cost before production rollout. State for the native behavioral correlations is per worker.

Load **all seven** standalone Suricata rule files: [campaign.rules](campaign.rules), [campaign-ip.rules](campaign-ip.rules), [local-http.rules](local-http.rules), [local-sni.rules](local-sni.rules), [local-dns.rules](local-dns.rules), [local-nemesiis.rules](local-nemesiis.rules), and [local-nemesiis-ip.rules](local-nemesiis-ip.rules). Set `HOME_NET` and `EXTERNAL_NET`, enable EVE alerts and check local SID allocation. SIDs `1004850` and `1004854` are transactional (`=>`) rules and need Suricata 8.0 or later; remove those two for an older engine. Historical/shared addresses are hunt context, not a recommended blocklist.

On upgrade, replace both previously installed address rule files and reload Suricata. SID `1004830` covers medium-confidence sightings in either initiation direction. The 16 low-confidence entries remain searchable through Zeek intel; explicitly load [optional/low-confidence-ip.rules](optional/low-confidence-ip.rules) for SID `1004832`. Retire `1004831` and `1004833` from dashboards and remove stale rule copies. Each active SID alerts only on initiator-side traffic, at most once per unordered IP pair per sensor per hour. Use flow logs, not alert counts, to measure beacon volume.

**Review by 2027-01-03:** `review_by` metadata is a reminder, not automatic expiration or evidence of current ownership. Recheck historical cloud IPs against current allocation and corroborating activity before renewing them; disable unconfirmed entries locally. Treat the entire `92.255.57.0/24` (256 addresses) as range-level context, not 256 individually verified hosts. The same date and policy apply to the five NemesIIS incident addresses in [nemesiis.intel](nemesiis.intel) and SIDs `1004857` (confirmed) and `1004858` (probable). Do not block on these sightings alone.

Optional retrospective hunts consume bounded, non-duplicated Zeek JSON logs. Supply up to seven days for cadence or fourteen days for reader/toolchain hunts; memory use grows with the input window. Set site-specific CIDRs. Combine log shards of the **same type** from the same investigation window.

```sh
LOCAL_NETS=10.0.0.0/8 ruby hunt-http.rb http.log
LOCAL_NETS=10.0.0.0/8 SERVER_NETS=10.1.0.0/16 ruby hunt-shared.rb http http.log
```

The shared hunt also accepts `dns`, `ssl`, or `conn` and the corresponding JSON log. Set `ALLOWED_AI_NETS` to exclude authorized model API clients. Outputs are JSON lines and do not include tokens or request bodies.

```sh
LOCAL_NETS=198.51.100.0/24 ruby hunt-fanout.rb conn.log ssl.log
```

[hunt-fanout.rb](hunt-fanout.rb) needs no decryption. It reports an external source, not seen on an earlier day of the input, whose TLS connections to one local server in an aligned five-minute window exceed what every other source did there, together with at least one of: more servers contacted than other sources reach, request sizes more uniform than the server's other traffic, or a response larger than the server's norm. Every limit is learned per destination from the supplied logs, so supply several days; on the first day every source is new. `ssl.log` is optional when `conn.log` records the service, and adds JA3 context where the sensor logs it. A row is a lead that ranks scripted bursts; it cannot identify a vulnerability and has been tested on synthetic records only.

## Additional Local Signals

- [nemesiis.zeek](nemesiis.zeek): detects decoded traversal-plus-Unicode-quote paths, stronger VB.NET code-injection combinations, the exploit quote prefix with or without a cookieless token, cookieless-token traversal, and inspection limits, alongside the `X-VulTriggered` and `X-Marker: hackedhacked` request markers, the public proof of concept's User-Agent, a backslash traversal chain straight after the query delimiter, WinSxS paths and bursts, temporary output-file reads, padding-only URIs, and reported payload shapes. U+2028, U+2029, `+` and `%20` count as whitespace between VB.NET tokens. Each request notice is written when its response completes, or at connection teardown, and states the status, response body length and delay, or that no response was seen. `sub` adds the payload capability read from the path, the request shape, and the forwarded client when a local proxy supplied `X-Forwarded-For`; that client, not the proxy, keys the burst, and the same request can be reported on both legs. By default it inspects the first three requests per connection, with four decoding passes, a 32 KiB path limit and 4 KiB of response body; each limit is configurable and path/decode truncation generates an inspection notice.
- Request findings remain leads. Three findings indicate **likely execution**: `NemesIIS_Likely_Execution` (an exploit path answered `200`), `NemesIIS_Response_Marker` (a response header or body marker that only the injected code sets), and their Suricata equivalents. In one host-confirmed incident a `200` with an empty body was execution, a `404` a wrong build and a `500` a failed attempt. Across many intrusions Huntress found the status unreliable in both directions, and a patched server answered `400` in an independent lab test, so no status settles it; confirm on the host. The response markers include the public proof of concept's `X-NemesIIS` header. `NemesIIS_Input_Header` reports `X-Cmd` or `X-Path` on an exploit path without logging the value; the same headers on an ordinary path are deliberately silent.
- [local-nemesiis.rules](local-nemesiis.rules): Suricata SIDs `1004840`-`1004849` cover URI traversal/Unicode combinations in any order, cookieless traversal, WinSxS requests, reported request headers and payload markers, and temporary output-file retrieval. SIDs `1004850`-`1004856` cover an exploit path answered `200`, response markers (`X-Marker: hackedhacked` or `pwned`, `X-VulTriggered`, a body beginning `NEMESIIS-RCE:`, `RCE:` in the response to an exploit path), and `X-Cmd` or `X-Path` on an exploit path. SIDs `1004862`-`1004864` cover the public proof of concept's `X-NemesIIS` response header, a backslash traversal chain straight after the query delimiter, and the proof of concept's User-Agent. [local-nemesiis-ip.rules](local-nemesiis-ip.rules) also carries post-exploitation infrastructure that Huntress reported from other intrusions, as SIDs `1004865`-`1004867` (addresses, DNS queries and TLS server names); [huntress-nemesiis.intel](huntress-nemesiis.intel) holds the same for Zeek with the reported URLs and file hashes, which need visible HTTP and file hashing. [optional/nemesiis-ja3.rules](optional/nemesiis-ja3.rules) holds three low-confidence JA3 values (SIDs `1004859`-`1004861`); load it only as hunt context. All content signatures require visible HTTP. See the [incident mapping](COVERAGE.md#nemesiis-incident-december-2026) for limits.

- [local-dns.zeek](local-dns.zeek) and [local-dns.rules](local-dns.rules): an exact DNS query for a listed campaign payload hostname is a sighting, even without an answer (Suricata SID `1004805`). Zeek separately reports when the same client establishes TCP on any port to an IPv4 address returned in a matching A answer, within its TTL and a five-minute state cap. This is address contact, not proof that the hostname was used or a payload was downloaded.

- [local-http.zeek](local-http.zeek): three notices. Detect an ARTEX replay-nonce request header, correlate a reported CyberStrikeAI header pair within one request without logging token values, and flag an external client using three or more recognized client families across at least 20 requests to one local server in one minute.
- [local-http.rules](local-http.rules): Suricata SIDs `1004801` and `1004802` match the replay header and a reported placeholder object as a final path component, not a mention in a query string.
- [local-sni.rules](local-sni.rules): SIDs `1004803` and `1004804` match exact reported infrastructure names in visible TLS SNI. Historical infrastructure matches are context, not blocking recommendations.

## Host scripts

[scripts/nemesiis/](scripts/nemesiis/) holds a PowerShell check for Windows hosts. It looks for evidence that CVE-2026-142748 was exploited, lists what to treat as exposed, and installs Microsoft's update only when no evidence of compromise is found. **Patching does not fix a compromised host.** It was field-tested across a managed fleet on Windows Server 2012 R2, 2019 and 2022 by Luc Sigouin of [Inhouse Support](https://inhouse-support.com/); read its [README](scripts/nemesiis/README.md) before relying on it.

## Offline replay

For DNS-to-TCP correlation, the sensor must see client-side DNS and the subsequent TCP handshake with the same client address on the same Zeek worker. Resolver-only or encrypted DNS, cached responses not seen by the sensor, IPv6 answers, and CNAME-only matches are not covered. NAT and shared hosting can make the association ambiguous. No HTTP decoding or TLS decryption is needed for this correlation.

With Zeek, Suricata (EVE alert logging enabled), Ruby, `shasum`, and jq on `PATH`, run from this repository:

```sh
bash validate.sh
```

The runner checks the [original regression capture](tests/local-http.pcap), the [campaign capture](tests/campaign.pcap), and offline hunt controls. No feed download, engine source checkout, or third-party rule pack is required. For an optional independent comparison, run `ruby tests/compare-source.rb /path/to/agentic-attack-detections` against a Git checkout containing the pinned commit.

The standalone replay passed on Zeek 9.1.0-dev.656 and Suricata 9.0.0-dev; the December NemesIIS additions were replayed on Zeek 8.2.0 and Suricata 8.0.8. This checks the expected matches and controls in the synthetic fixture, not incident attribution or production false-positive rates.

## Research credit

The Zeek scripts, local Suricata signatures, retrospective hunts, and replay tests were written for this repository. The indicator **values and confidence** are not original research: they come from [ThreatDefence's pinned inventory](https://github.com/ThreatDefence/agentic-attack-detections/tree/354e8a309803730b8f01fba1489aa0ea00d38ae6). Their published detections and hunts informed the mappings and thresholds. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The exception is [nemesiis.intel](nemesiis.intel) and the December NemesIIS changes, which come from first-hand incident response; the incident's fixtures use documentation addresses and invented build identifiers. Luc Sigouin of [Inhouse Support](https://inhouse-support.com/) field-tested the [NemesIIS host check](scripts/nemesiis/) across a managed fleet and designed its NinjaOne integration; version 1.1.0 is built on his results. [huntress-nemesiis.intel](huntress-nemesiis.intel) and SIDs `1004865`-`1004867` carry indicators that [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) published under the MIT license, and the host check's compiler, file-access and persistence evidence follows Huntress's reporting and an [independent lab reproduction](https://gist.github.com/Blevene/0a1b2c762339ecca1bd0c0d13e7eba20).