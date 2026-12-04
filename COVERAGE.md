# ARTEX packet coverage

Reference: [ThreatDefence at 354e8a3](https://github.com/ThreatDefence/agentic-attack-detections/tree/354e8a309803730b8f01fba1489aa0ea00d38ae6/frameworks/artex). Scope is ARTEX, not every framework in that repository. Counts below are separate units, not percentages of attacks detected.

## Suricata differential replay

The [comparison gate](tests/compare-source.rb) reads pinned Git objects and requires all 65 upstream SIDs to fire on the [956-packet fixture](tests/campaign.pcap). Application findings must match the mapped SID, directed flow and transaction ID where available. Address findings must match confidence tier and unordered IP pair, not every packet or connection: repeated alerts are deliberately suppressed. [Standalone checks](tests/replay-campaign.sh) also verify exact counts, initiator direction, independent pairs and the hourly reset.

| Upstream SID(s) | Local SID(s) | Evidence and control |
|---|---|---|
| 9726001-008 | 1004810 | Eight UA families; a client name in a different header is not a match. |
| 9726020-021 | 1004811 | Two placeholder URI literals; truncated literal excluded. |
| 9726022-024 | 1004812-014 | Callback argument pair and token header marker in URI or authorization. Wrong field or state excluded. No credential validation implied. |
| 9726025-026 | 1004815-016 | Exact header name and URI probe marker; longer header name excluded. |
| 9726040-042 | 1004817-018 | Console title plus static asset marker, or response realm. Body text is not a response header. |
| 9726060-061 | 1004819-020 | Three exact historical BLOODALCHEMY DNS/SNI names; suffix lookalikes excluded. Not ARTEX attribution. |
| 9726062-065 | 1004821-024 | Callback, community and toolkit DNS zones. Label boundaries and home-client direction; generic services are context only. |
| 9726066-068 | 1004825-027 | Toolkit HTTP host, test-path filename or hostname literal on TCP 8000. No proof of file execution or C2. |
| 9726500-537 | 1004830, 1004832 | One bidirectional header per tier, generated from the pinned inventory: 86 medium entries by default, 16 low entries opt-in. `flow:to_server` selects the engine's initiator direction rather than relying on the IP-only fast path; it does not prove a completed handshake. Pair limiting ignores ports and direction. All entries remain in Zeek intel. |

The list includes historical cloud addresses in Alibaba, Oracle, DigitalOcean and OVH space, including `209.38.44.23`; shared infrastructure and reassignment limit attribution. Only the listed entries match, not entire cloud provider prefixes. The explicit `92.255.57.0/24` is the exception to individual-host matching. A single generated list per tier retains CIDR matching without requiring a separately configured reputation database. Review dates are fixed in the generator so regeneration alone cannot renew stale indicators.

## Zeek and hunts

| Packet evidence | Standalone implementation and verification |
|---|---|
| Intel inventory | [campaign.intel](campaign.intel): 101 addresses, one subnet, 24 domains, 26 software strings, seven URLs, eight SHA-256 values. All 167 typed values compared; six native matching paths replayed, using a harmless body and test-only hash rather than distributing malware. |
| Native HTTP signals | [campaign-http.zeek](campaign-http.zeek) covers client identifiers, placeholder and callback URIs, request markers and keys, token markers, and console response titles. [local-http.rules](local-http.rules) deliberately requires `Notexist-xyz` as the final path component rather than matching arbitrary query text. |
| Resolution and contact | [local-dns.zeek](local-dns.zeek) correlates visible DNS A answers and subsequent established TCP; same client, answer TTL, five-minute cap, any port. Tested independently of HTTP and SNI. |
| Return connection | [campaign-flows.zeek](campaign-flows.zeek): after three inbound established TCP connections a server connects to the same visitor. Split-server visits cannot pool; normal mail/DNS callbacks excluded. State expires after a day without another qualifying visit. |
| Lateral traffic | Ten distinct established destinations on SMB/WinRM ports, or 25 Kerberos names and ten relevant KDC errors per source in an aligned ten-minute bucket. Controls include repeated destinations, 24 names, and irrelevant errors. Not proof of remote execution, Kerberoasting or directory replication. |
| HTTP hunts 17, 23-25 | [local-http.zeek](local-http.zeek) tests the short family burst. [hunt-http.rb](hunt-http.rb) separately evaluates reader-only vs same-host enrichment, three toolchain families in one source-hour, and at least two qualifying cadence windows. Tested with static asset, timing, local-source and 479/480-second boundaries. |
| Shared behavioral hunts | [hunt-shared.rb](hunt-shared.rb) covers callback-service DNS, model-service SNI, reader/tool pairs, distributed probing, backup paths/status/sweeps and external WSUS traffic. Shared service use, request success status and client identifiers are observations, not proof of misuse. [tests/hunt-shared.rb](tests/hunt-shared.rb) tests role, response, allowlist, cardinality and timing controls using Zeek-shaped log records; these are not all comparative PCAP tests. |

## Boundaries

The [December console research](https://github.com/ThreatDefence/agentic-attack-detections/pull/66) identifies a stock Chinese description retained by renamed consoles. Local SID `1004828` and the Zeek `console description and asset` sighting require the exact description and `/_next/static/` in the same visible response body; neither requires a known title. This identifies page content, not compromise. Detection depends on HTTP body visibility and engine inspection limits. The [console and lab replay](tests/replay-console-lab.sh) tests reversed order, chunked content, single-marker pages and separate responses on a persistent connection. It also checks the SHA-256 of the independent ThreatDefence `norma/0.4` trace and expected alerts; checksum validation is disabled only for that offload-affected trace, not for deployment.

### Microsoft Threat Intelligence, November 25, 2026

[Microsoft's ARTEX report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) adds behavioral context, not a new blocklist. This mapping is independent of the pinned ThreatDefence comparison above.

| Report finding | Network evidence and limits |
|---|---|
| Machine-speed web discovery and retries | `distinct_paths_and_client_errors` counts at least 100 distinct URI path stems **and** at least 50 HTTP 4xx responses from one source in one aligned minute, across destinations. Query values do not inflate path diversity. Use one non-duplicated Zeek observation point per input; NAT and legitimate scanners can aggregate traffic. A burst does not establish exploitation or AI use. |
| Default HTTP clients | `reported_default_client` counts versioned `norma/` and `artex-enrich/` products per source-minute independently of the burst. These product prefixes are narrower than Microsoft's free-text KQL. Zeek's client notice and Suricata SID `1004810` also recognize the identifiers. A same-host reader/enrichment GET pair adds context; the UA does not prove a title was extracted or a redirect ignored. Generic tools alone are not evidence of ARTEX. |
| Server egress to rotating webhook URLs | With `SERVER_NETS` configured, the shared hunt distinguishes a DNS question, visible TLS SNI, and an HTTP Host sighting for `webhook.site` and its subdomains. No URL token or body is included. Neither DNS nor TLS exposes URL rotation; a request does not prove command execution or exfiltration. |
| Parallel stages, scans and lateral movement | Existing family-burst, repeated visitor callback, Kerberos-error and SMB/WinRM fan-out findings can be correlated by time and endpoint. A port is not credential reuse; timing does not establish common control. Confirm with server, firewall and identity logs. |
| Shell processes, incrementing script files, secret reads, cloud and identity changes | Use the report's Defender XDR process/file hunts and service-principal sign-in hunt, and Sentinel's audit-log credential/role correlation. Collect endpoint process/file events, Entra service-principal sign-ins and AuditLogs, Graph activity and resource diagnostics (including Key Vault/Storage). IIS, App Service or gateway access logs can supply HTTP evidence when TLS hides it from the sensor. Missing telemetry is not a negative finding. |

For triage, verify authorized scanners, approved webhook integrations and proxy/NAT boundaries first. Correlate with WAF or decoy events and independent endpoint or identity evidence before attributing an actor or blocking traffic. No active probing, decoys, tenant policies or prevention settings are deployed by this pack.

- Native reference parity does not imply parity with every SIEM query. The source's ARTEX hunt numbers 1, 4, 12, 16, 20-24 and 29-31 have mixed network and non-network evidence: use the mapped IP/DNS/HTTP/TLS/file or flow sightings above only for the observed portion. A hostname or downloaded binary is not evidence of SQL execution, cloud enumeration, an installed console, or a compromised host.
- Hunts 2-3, 5-11, 13-15, 18-19, 26-28 and the host/cloud portions of 16, 20, 22 and 31 need authoritative sign-in, audit, storage, endpoint, database, or application records for their conclusions. Timing on a TCP connection is not a password-spray success; a web response does not establish an account was registered. Bracketed-paste bytes in a terminal are not normally visible to a network sensor.
- The inventory's remaining URI, string, filename, account, path, image, favicon and port values are not all standalone alerts. Known network markers with context are mapped above. Generic strings, common ports, cloud SDK identities and shared infrastructure do not independently identify ARTEX. Local host paths, registry/process data and container provenance need host telemetry. Favicon fingerprinting and joins to specific proxy/update/chat destinations are not implemented as equivalent hunts.
- Cross-worker native correlations, unseen/cached DNS, encrypted app data, unobserved handshakes and incomplete file reassembly can cause misses. HTTP response title matching in Zeek is chunk-local. Site and allowlist settings, proxy/NAT identity, historical IP reuse and legitimate tools affect specificity. Test traffic does not estimate production precision or recall.

To refresh **only** the pinned factual snapshot, run `ruby tools/refresh-indicators.rb /path/to/agentic-attack-detections`; neither refresh nor upstream access is needed to deploy or replay the standalone pack.