# Indicator data

Source: [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections/blob/354e8a309803730b8f01fba1489aa0ea00d38ae6/LICENSE). The following notice applies to the upstream indicator data.

The same MIT notice applies to the unmodified [norma lab capture](https://github.com/ThreatDefence/agentic-attack-detections/blob/3765c357192268045c05214efa7091551b352b65/frameworks/artex/tests/artex-norma-lab-sample.pcap), included for independent offline regression testing.

MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

# Huntress indicator data

Source: [Huntress Labs threat-intel](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv), file `2026/2026-12/20261210_IoC_NemesIIS.csv`, published with the blog post [Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet). The addresses, names, URLs and file hashes in [huntress-nemesiis.intel](huntress-nemesiis.intel), and the address and name lists of SIDs `1004865`-`1004867` in [local-nemesiis-ip.rules](local-nemesiis-ip.rules), come from that file. One name was taken from a reported URL, `watchtowr.com` was left out because it is a research site cited by the post, and `un.info.np` is listed only as a URL because it is a compromised legitimate site. The following notice applies to that data.

MIT License

Copyright (c) 2022 Huntress Labs

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

# Acronis TRU indicator data

Source: Acronis Threat Research Unit, [NemesIIS Exploited in the Wild, CVE-2026-142748, Threat Advisory version 2.0](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42), 10 December 2026, marked TLP:CLEAR (SHA-256 of the PDF read on 2026-12-11: `e983c3ae500ac4c1636b27e5c5cf3f49f0c2dcb45ad72ef8a4f5ef87fac9ff5d`). The addresses, names, URLs and file hashes in [acronis-nemesiis.intel](acronis-nemesiis.intel), the lists and profile in SIDs `1004870`-`1004873`, and the artifact names checked by the [host check](scripts/nemesiis/) come from that advisory. They are factual indicators shared under TLP:CLEAR and are reproduced with attribution; the advisory's text is not reproduced. Values already published by Huntress are kept in the Huntress file only, and the legitimate services `filebin.net` and `trycloudflare.com` are listed only by exact path or tunnel name.

# FBI and Unit 42 indicator data

The 102 addresses attributed to `FBI-PSA261205-ARTEX` in [agentic-reports.intel](agentic-reports.intel) and SID `1004888` come from the FBI's public service announcement [PSA 261205](https://www.ic3.gov/PSA/2026/PSA261205) of 5 December 2026, a work of the United States government. The two addresses attributed to `Unit42-CL-STA-1238-Cairn` and SID `1004889`, and the placeholder value in SID `1004887`, come from Palo Alto Networks Unit 42's reports of [12 November](https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/) and [11 November 2026](https://unit42.paloaltonetworks.com/artex-and-ai-powered-red-teaming-tools/). They are factual indicators reproduced with attribution; neither report's text is reproduced. The rules, scripts and hunts that use them were written for this repository.

