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

### NemesIIS incident, December 2026

Exploitation of CVE-2026-142748 was worked first-hand on 9-10 December 2026. One attack arrived over cleartext HTTP and was captured; the others arrived over HTTPS and were reconstructed from the servers afterwards. The earlier detections were written from public reporting, and the real requests differed: the quote prefix came before the traversal, a cookieless token preceded it, U+2028 separated the statements, and every marker was set on the response. Replayed against the previous version, the captured request shape fired one Suricata signature of ten and nothing reported the outcome. The [fixture generator](tests/make-nemesiis.py) rebuilds the observed shapes with documentation addresses and invented WinSxS build identifiers, so no fixture names a folder that exists.

| Observed | Zeek | Suricata |
|---|---|---|
| Quote prefix `/:<quote>,1)`, alone or after a cookieless token such as `/(X(A))/` | `NemesIIS_Exploit_URI` | `1004849` |
| VB.NET in the path, with raw or encoded U+2028 between statements and spaces, `+` or `%20` inside them | `NemesIIS_Code_Injection_Path`, in any order | `1004840`, `1004841`, in any order |
| Cookieless token with a trailing `/..`, the same shape as [CVE-2026-105519](#iis-path-equivalence-cve-2026-105519-december-2026) | `NemesIIS_Cookieless_Traversal`; also `IIS_Path_Equivalence` | `1004842`; also `1004868` |
| WinSxS webadmin target | `NemesIIS_WinSxS_Path`; `NemesIIS_WinSxS_Burst` for three paths from one client, or paths from more than one client to one server | `1004843` |
| Status: here `200` was execution, `404` a wrong build, `500` a failed attempt; elsewhere each has misled | Status, body length and delay on every request notice; `NemesIIS_Likely_Execution` on `200` | `1004850` on `200` |
| Response header `X-Marker: hackedhacked` or `pwned`, `X-VulTriggered`, or the public proof of concept's `X-NemesIIS`; body beginning `NEMESIIS-RCE:`; `RCE:` in the response to an exploit path | `NemesIIS_Response_Marker` | `1004851`-`1004854`, `1004862` |
| Backslash traversal chain straight after the `?`, which the cookieless rewrite carries into the path | `NemesIIS_Suspicious_Path` | `1004863` |
| The public proof of concept's User-Agent, `nemesiis-cve-2026-142748-poc` | `NemesIIS_Marker_Header` | `1004864` |
| Command or file path supplied in request header `X-Cmd` or `X-Path` | `NemesIIS_Input_Header`, value not logged | `1004855`, `1004856` |
| Payload purpose: marker, command execution, file read, key use, out-of-band input, separator evasion | Capability in `sub` | Not classified |
| `POST` with a small `text/plain` body, no `User-Agent`, IP-literal `Host` | Request shape in `sub`; not an alert | Not covered |
| The same request on the inner leg of a reverse proxy | Forwarded client in `src` and `sub`; burst keyed on it | Alerts on both legs; client not extracted |
| Five source addresses | [nemesiis.intel](nemesiis.intel): four confirmed, one probable | `1004857`, `1004858`, once per pair per hour |
| Post-exploitation infrastructure [reported by Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) from other intrusions: 11 addresses, 4 names, 20 URLs, 17 file hashes | [huntress-nemesiis.intel](huntress-nemesiis.intel) | `1004865` (address), `1004866` (DNS query), `1004867` (TLS server name) |
| Further post-exploitation infrastructure [reported by Acronis TRU](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42): 10 addresses, 3 names, 14 URLs, 6 file hashes not already in the Huntress set | [acronis-nemesiis.intel](acronis-nemesiis.intel) | `1004870` (address), `1004871` (DNS query), `1004872` (TLS server name) |
| Cobalt Strike traffic from a compromised server, as reported by Acronis TRU: `/Swagger/Display/ver2/` or `/Swagger/Define/ver2/` with User-Agent `Mozilla/5.0 (Windows; U; Windows NT 5.1; fr; rv:1.9.2) Gecko/20100115 Firefox/3.6` | URL intel for the reported server only | `1004873`, both required |
| Three client JA3 values, uniqueness not assessed | Annotated by the hunt when `ssl.log` carries JA3 | Optional `1004859`-`1004861` |
| A new source opening many one-request TLS connections, first across several servers and then to a few | [hunt-fanout.rb](hunt-fanout.rb) over `conn` and `ssl` logs | Not covered |

An exploit path, for the outcome findings, is the quote prefix or the WinSxS webadmin path; Zeek also accepts a code-injection path. A `302` to a cookieless request is ASP.NET's ordinary redirect and is not an outcome finding. On a persistent connection the status is tied to its own request: Zeek pairs transactions in order, and Suricata uses transactional rules because a flowbit would credit a later `200` to an earlier exploit request.

The status mapping above held in this incident and is not a general rule. Across thousands of servers, [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) found that a `404` or `400` on a crafted path does not show a server is patched, since the WinSxS folder that works depends on the server's build and attackers try several within a second; that some `500`s compiled; and that some `200`s compiled without starting the intended process. An [independent lab reproduction](https://gist.github.com/Blevene/0a1b2c762339ecca1bd0c0d13e7eba20) recorded `400` from a patched server and `500` when a successful request was repeated against a page that was already compiled. The outcome findings are therefore leads. The [host check](scripts/nemesiis/) adds stronger evidence: the IIS worker starting the VB compiler while serving a logged exploit request, which a rejected request does not cause.

Limits:

- **Everything except the hunt and the indicators requires visible HTTP.** Only one of the incident's attacks was visible to a sensor. For the others, the evidence was on the servers: IIS logs, newly compiled `App_Web_default.aspx.*.dll` files under Temporary ASP.NET Files, and ASP.NET's per-page compilation records, which store the request path.
- The command is not recoverable when it travels in the request body or a header. The captured requests carried a small body whose content was not seen; no signature depends on it. A `200` on a command-execution payload warrants treating server credentials as exposed until the host shows otherwise.
- A `200` is not proof. An intermediary can answer `200` for a request the application never ran, and the injected command can fail after the page has run.
- The hunt is behavioural and not specific to this vulnerability. Its limits are learned per destination from the input, so a server whose established clients already burst hides a similar burst, a single day of input makes every source new, and a burst split across two five-minute windows is counted in halves. It has been tested on synthetic records shaped on the incident, not on production traffic.
- Suricata's default PCRE match limit made backtracking expressions fail silently on long paths, so the URI signatures match the path alone. In replay they matched a 4.4 KB request line and not an 8.4 KB one, which the engine truncated; Zeek inspects up to its 32 KiB path limit and reports when that is exceeded. SIDs `1004850` and `1004854` need Suricata 8.0 or later.
- Zeek reads `X-Forwarded-For` only when the connection comes from a local address, and takes the right-most address that is not local. Earlier entries are client-supplied. Configure `Site::local_nets`; RFC 5737 documentation ranges are local by default in Zeek, which matters only in replay.
- `X-Cmd` or `X-Path` on an ordinary path is silent by design: the names are generic and the finding depends on the exploit path.
- The JA3 signatures load but have no positive fixture, and Zeek's intel framework has no JA3 type without an additional package, so the values are not in the Zeek feed.
- Log pipelines lose parts of the request. Zeek's `http.log` cuts fields at 4,096 bytes by default (`Log::default_max_field_string_bytes`), one lab's pipeline cut the URI at about 460 characters, and some IIS log decoders turn `+` into spaces and drop the cookieless token. The Zeek detections inspect the request event, not the log, and matched a 2.4 KB path in replay; hunts over logs inherit those limits.
- The backslash chain rule matches `?` followed directly by three or more `..\` steps. Path traversal scanners usually put a parameter name between the two, but a scanner that does not would match.
- The Huntress indicators come from other organisations' intrusions and include a cloud storage bucket and a Cloudflare Workers name. They are hunt context with the same review date as the incident's addresses, not a blocklist. `un.info.np` is a legitimate site that hosted a web shell, so only its URL is listed; `watchtowr.com`, which Huntress's file lists as a reference, is left out. URL and file-hash matches need visible HTTP and Zeek's file hashing.
- The Acronis TRU indicators overlap the Huntress set; shared values stay in the Huntress file only, so each indicator has one source in `intel.log`. Their password stealer is delivered from `filebin.net` and two stages come through `trycloudflare.com`: both are legitimate services, so only the exact bin path and tunnel names are listed, never the domains. Payload URLs whose file name varies, such as `inst<digits>.hta`, are covered by their address only. `1004873` keys on a Cobalt Strike profile that the operator can change at will.
- WSUS and RD Web Access run on IIS with ASP.NET and appear in exploitation reports. The shared hunt's `external_wsus_port` and `wsus_admin_uri` findings show external reach to WSUS servers; the [NemesIIS vendor watchlist](https://github.com/malwarejake/nemesiis-vendor-watchlist) lists other products that ship on IIS with ASP.NET, as a guide to which servers to check first.
- Cloud-metadata probing from a compromised server was evaluated as a network detection and rejected. Link-local metadata requests did not reach the sensor, and metadata hostnames were resolved routinely by legitimate software. It would need a per-host baseline.

### IIS path equivalence, CVE-2026-105519, December 2026

Microsoft fixed [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) out of band on 10 December 2026 and reports it exploited; CISA added it to the Known Exploited Vulnerabilities catalog the same day. An unauthenticated request gets past ASP.NET Forms-authentication access rules and, depending on the application, can return protected files, including `web.config`. A static `machineKey` in a disclosed `web.config` lets an attacker forge ViewState and run code, even after the host is patched. The fix is in the Windows cumulative update (`iisutil.dll`), not a .NET update. These detections were not built from an incident: they follow Microsoft's [customer guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) and [Azure WAF rule](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-105519-upgrade-guidance-and-azure-waf-mitigations/4581166), the request form of a [public proof of concept](https://github.com/dinosn/CVE-2026-105519), and the patch analysis [published by CyberOK](https://github.com/cyberok-org/CVE-2026-105519). The rules and tests here are original; none of CyberOK's material, which is not licensed for reuse, was copied.

| Observed | Zeek | Suricata |
|---|---|---|
| A cookieless token named by an upper-case letter, such as `/(X(A))/`, then a dot-dot segment right before the query mark, literal or `%3F`, with raw or encoded separators and dots | `IIS_Path_Equivalence`, with status, body length and delay | `1004868` |
| The same with a lower-case token: Microsoft's case-folding WAF rule matches it, and in CyberOK's lab it did not reach the bug | `IIS_Path_Equivalence`, kind says probe | `1004869` (`attempted-recon`) |
| A cookieless token with a trailing `/..` before a literal `?` | `NemesIIS_Cookieless_Traversal` | `1004842`, now labelled for both CVEs |
| On the host: IIS logged the query inside `cs-uri-stem` (`/?`), which an unpatched server does for these requests; worker crashes in `iiscore.dll`; sites using Forms authentication with a deny rule for anonymous users | Not visible to a sensor | [Host check](scripts/nemesiis/) 1.3.0 |

The NemesIIS exploit requests in this repository's fixtures have the same shape, a cookieless token and `/..` before the query, so `1004868` and `IIS_Path_Equivalence` also fire on them. A NemesIIS request on a server missing both fixes may reach this flaw too; whether it does was not tested.

Limits:

- **Requires visible HTTP** and the raw request target. A normalising proxy or decoder that resolves the dot-dot segment removes the shape.
- The percent-encoded query mark matters on Exchange: CyberOK reports that one such unauthenticated request crashed an unpatched OWA or ECP worker in about half of its attempts, while it did not reach the bug on a plain IIS server. `1004842` missed this form; `1004868` covers it.
- Two stacked tokens before the dot-dot segment match the shape, and an encoded token or query mark matches on plain IIS where it may not reach the bug. Neither is legitimate traffic. In the replay fixture an ordinary cookieless session, a plain `/../` traversal, and a token inside the query string stay silent; production false-positive rates are not measured.
- A match says the request had the exploit's shape, not that the server was unpatched or that a file was served. A `200` with a body to such a request is worth checking against the host; the host check's `/?` evidence is stronger, because a patched server logs the same request with a clean stem.
- Microsoft states that WAF rules do not catch every variant. Neither do these.
