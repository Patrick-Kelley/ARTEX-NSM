require_relative '../hunt-sap-saml'

LOCAL = [IPAddr.new('198.51.100.0/24')].freeze

def zeek(source, time, method, uri, extra = {})
  JSON.generate({'ts' => time, 'id.orig_h' => source, 'id.resp_h' => '198.51.100.60', 'host' => 'SAP.example.test',
                 'method' => method, 'uri' => uri, 'status_code' => 302, 'user_agent' => 'fixture'}.merge(extra))
end

def access(source, clock, method, uri, tail = ' "-" "fixture"')
  %(#{source} - - [14/Dec/2026:#{clock} +0000] "#{method} #{uri} HTTP/1.1" 200 12#{tail})
end

def hunt(lines, **options)
  hits = []
  SAPSAMLHunt.run(lines.map { |line| SAPSAMLHunt.parse(line, LOCAL) }, **options) { |hit| hits << hit }
  hits
end

ACS = '/sap/saml2/sp/acs/001'.freeze
BROWSER = {'referrer' => 'https://idp.example.test/'}.freeze
lines = [
  # The observed sequence, with the metadata path in upper case and partly encoded.
  zeek('192.0.2.1', 100, 'GET', '/SAP/saml2/sp/%6Detadata?sap-client=001'),
  zeek('192.0.2.1', 101, 'GET', '/sap/bc/ui2/flp?sap-client=001'),
  zeek('192.0.2.1', 102, 'POST', ACS, 'status_code' => 200),
  zeek('192.0.2.1', 103, 'POST', ACS), zeek('192.0.2.1', 104, 'POST', ACS),
  # Metadata, then a logon outside the window; a browser logon; two quick browser logons.
  zeek('192.0.2.2', 100, 'GET', '/sap/saml2/sp/metadata'), zeek('192.0.2.2', 3701, 'POST', ACS, BROWSER),
  zeek('192.0.2.3', 100, 'POST', ACS, 'origin' => 'https://idp.example.test'),
  zeek('192.0.2.4', 100, 'POST', ACS, BROWSER), zeek('192.0.2.4', 101, 'POST', ACS, BROWSER),
  # Mentions, a GET of the consumer service, and a line that is not a log record.
  zeek('192.0.2.5', 100, 'GET', '/sap/bc/search?q=/sap/saml2/sp/metadata'), zeek('192.0.2.5', 101, 'GET', ACS),
  'not a log line',
  # A local proxy names the client; an outside address claiming to be a proxy is not believed.
  zeek('198.51.100.61', 200, 'GET', '/sap/saml2/sp/metadata', 'proxied' => ['X-FORWARDED-FOR -> 192.0.2.6, 198.51.100.9']),
  zeek('198.51.100.61', 201, 'POST', ACS, 'proxied' => ['X-FORWARDED-FOR -> 192.0.2.6, 198.51.100.9']),
  zeek('192.0.2.7', 200, 'GET', '/sap/saml2/sp/metadata', 'proxied' => ['X-FORWARDED-FOR -> 192.0.2.99'])
]
found = hunt(lines).map { |hit| [hit[:source], hit[:hunt]] }
expected = [
  ['192.0.2.1', 'sap_saml_metadata_fetch'], ['192.0.2.1', 'sap_saml_metadata_then_acs'],
  ['192.0.2.1', 'sap_saml_acs_burst'], ['192.0.2.1', 'sap_saml_acs_without_referrer'],
  ['192.0.2.2', 'sap_saml_metadata_fetch'],
  ['192.0.2.6', 'sap_saml_metadata_fetch'], ['192.0.2.6', 'sap_saml_metadata_then_acs'],
  ['192.0.2.6', 'sap_saml_acs_without_referrer'], ['192.0.2.7', 'sap_saml_metadata_fetch']
]
abort "Unexpected SAP SAML hunts: #{found}" unless found.sort == expected.sort
sequence = hunt(lines).find { |hit| hit[:source] == '192.0.2.1' && hit[:hunt] == 'sap_saml_metadata_then_acs' }
wanted = {source: '192.0.2.1', server: 'sap.example.test', hunt: 'sap_saml_metadata_then_acs', metadata_at: 100,
          launchpad_between: true, posts: 3, first: 102, last: 104, statuses: {200 => 1, 302 => 2},
          user_agents: ['fixture']}
abort "Unexpected sequence detail: #{sequence}" unless sequence == wanted
abort 'A wider window should reach the late logon' unless hunt(lines, window: 7200).any? { |hit| hit[:source] == '192.0.2.2' && hit[:hunt] == 'sap_saml_metadata_then_acs' }

# Access logs: combined format carries the Referer; common format does not, so its absence proves nothing.
logs = [
  access('203.0.113.9', '03:12:01', 'GET', '/sap/saml2/sp/metadata?sap-client=001'),
  access('203.0.113.9', '03:12:03', 'POST', ACS), access('203.0.113.9', '03:12:03', 'POST', ACS),
  access('203.0.113.9', '03:12:04', 'POST', ACS),
  access('203.0.113.20', '08:00:00', 'POST', ACS, ' "https://idp.example.test/" "Mozilla/5.0"'),
  access('203.0.113.21', '08:00:05', 'POST', ACS, '')
]
found = hunt(logs).map { |hit| [hit[:source], hit[:hunt], hit[:posts] || hit[:requests]] }
expected = [['203.0.113.9', 'sap_saml_metadata_fetch', 1], ['203.0.113.9', 'sap_saml_metadata_then_acs', 3],
            ['203.0.113.9', 'sap_saml_acs_burst', 3], ['203.0.113.9', 'sap_saml_acs_without_referrer', 3]]
abort "Unexpected access-log hunts: #{found}" unless found.sort == expected.sort
puts 'PASS: SAP SAML hunt sequence, burst, header and proxy controls'
