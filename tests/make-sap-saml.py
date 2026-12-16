"""Synthetic HTTP conversations for the CVE-2026-120017 (SAP NetWeaver SAML 2.0) detections.

Nothing here was captured. The request sequence follows Onapsis's public description; the SAML
documents are ordinary SAML 2.0 with invented identifiers, the signatures are placeholders that
verify against nothing, and every address and name is a documentation value. Onapsis did not
publish the attackers' User-Agent, so the one below is invented and no detection keys on it.

No TLS is involved, so a rerun writes the same bytes: with Scapy 2.6.1,
`python tests/make-sap-saml.py tests/sap-saml.pcap`.
"""
import base64
import sys
from urllib.parse import quote

from scapy.all import Ether, IP, TCP, wrpcap

SAP = '198.51.100.60'
PROXY = '198.51.100.61'
OTHER_SP = '198.51.100.70'
HOST = 'sap.example.test'
IDP = 'https://idp.example.test/'
TOOL = 'fixture-saml-client/0.1'
BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0'

all_packets = []
clock = [1795000000.0]


def exchange_stream(client, server, sport, exchanges):
    state = {'client': 100, 'server': 500}

    def send(from_client, flags, data=b''):
        source, target = (client, server) if from_client else (server, client)
        ports = (sport, 80) if from_client else (80, sport)
        mine, theirs = ('client', 'server') if from_client else ('server', 'client')
        packet = (Ether(src='02:00:00:00:00:01' if from_client else '02:00:00:00:00:02',
                        dst='02:00:00:00:00:02' if from_client else '02:00:00:00:00:01') /
                  IP(src=source, dst=target, id=len(all_packets) % 65536) /
                  TCP(sport=ports[0], dport=ports[1], flags=flags, seq=state[mine],
                      ack=0 if flags == 'S' else state[theirs]))
        if data:
            packet = packet / data
        clock[0] += 0.01
        packet.time = clock[0]
        all_packets.append(packet)
        state[mine] += len(data) + (1 if 'S' in flags or 'F' in flags else 0)

    # Each segment is acknowledged, so a long request stays inside the receive window. Suricata drops
    # what falls outside it; Zeek does not.
    def payload(from_client, data):
        for offset in range(0, len(data), 1400):
            send(from_client, 'PA', data[offset:offset + 1400])
            send(not from_client, 'A')

    send(True, 'S')
    send(False, 'SA')
    send(True, 'A')
    for request, response in exchanges:
        payload(True, request)
        payload(False, response)
    send(True, 'FA')
    send(False, 'FA')
    send(True, 'A')


def reply(status, body=b'', headers=()):
    reason = {200: 'OK', 302: 'Found', 404: 'Not Found', 500: 'Internal Server Error'}[status]
    lines = ['HTTP/1.1 %d %s' % (status, reason)] + list(headers) + ['Content-Length: %d' % len(body)]
    return '\r\n'.join(lines).encode() + b'\r\n\r\n' + body


def get(uri, agent=BROWSER, headers=(), host=HOST):
    lines = ['GET %s HTTP/1.1' % uri, 'Host: ' + host, 'User-Agent: ' + agent] + list(headers)
    return '\r\n'.join(lines).encode() + b'\r\n\r\n'


def post(uri, body, agent=BROWSER, headers=(), host=HOST, content_type='application/x-www-form-urlencoded'):
    lines = ['POST %s HTTP/1.1' % uri, 'Host: ' + host, 'User-Agent: ' + agent] + list(headers)
    lines += ['Content-Type: ' + content_type, 'Content-Length: %d' % len(body)]
    return '\r\n'.join(lines).encode() + b'\r\n\r\n' + body


SIGNATURE = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
             '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
             '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
             '<ds:Reference URI="#%s"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
             '<ds:DigestValue>Zml4dHVyZS1kaWdlc3QtdmVyaWZpZXMtbm90aGluZw==</ds:DigestValue></ds:Reference>'
             '</ds:SignedInfo><ds:SignatureValue>' + 'Zml4dHVyZS1wbGFjZWhvbGRlci1ub3QtYS1zaWduYXR1cmU' * 7 +
             '=</ds:SignatureValue></ds:Signature>')


# The same placeholder with an embedded certificate, which puts the subject about 12 KB into the document.
LONG_SIGNATURE = SIGNATURE.replace(
    '</ds:Signature>', '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>' + 'Zml4dHVyZS1ub3QtYS1jZXJ0aWZpY2F0ZS0' * 340 +
    '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>')


def saml(subject, serial, signed=False, solicited=False, client='001', attribute=None, body=None):
    """A SAML 2.0 Response. `signed` is True or a signature template; `body` replaces the assertion,
    for the encrypted and error forms."""
    name = '_fixture-%04d' % serial
    if body is None:
        attributes = ''
        if attribute:
            attributes = ('<saml:AttributeStatement><saml:Attribute Name="uid"><saml:AttributeValue>%s'
                          '</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>' % attribute)
        body = ('<saml:Assertion ID="%s-a" Version="2.0" IssueInstant="2026-11-18T12:00:00Z">'
                '<saml:Issuer>%s</saml:Issuer>%s<saml:Subject>'
                '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">%s</saml:NameID>'
                '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
                '<saml:SubjectConfirmationData NotOnOrAfter="2026-11-18T12:05:00Z" '
                'Recipient="https://%s/sap/saml2/sp/acs/%s"/></saml:SubjectConfirmation></saml:Subject>'
                '<saml:Conditions NotBefore="2026-11-18T11:55:00Z" NotOnOrAfter="2026-11-18T12:05:00Z">'
                '<saml:AudienceRestriction><saml:Audience>FIX%s</saml:Audience></saml:AudienceRestriction>'
                '</saml:Conditions><saml:AuthnStatement AuthnInstant="2026-11-18T12:00:00Z"><saml:AuthnContext>'
                '<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
                '</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>%s</saml:Assertion>'
                % (name, IDP, (SIGNATURE if signed is True else signed) % (name + '-a') if signed else '',
                   subject, HOST, client, client, attributes))
    return ('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
            'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" '
            'IssueInstant="2026-11-18T12:00:00Z" Destination="https://%s/sap/saml2/sp/acs/%s"%s>'
            '<saml:Issuer>%s</saml:Issuer><samlp:Status>'
            '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>%s'
            '</samlp:Response>'
            % (name, HOST, client, ' InResponseTo="_fixture-request-%04d"' % serial if solicited else '',
               IDP, body))


def form(document, name='SAMLResponse', before='', wrap=False):
    encoded = base64.b64encode(document.encode()).decode()
    if wrap:
        encoded = '\r\n'.join(encoded[index:index + 76] for index in range(0, len(encoded), 76))
    return (before + name + '=' + quote(encoded, safe='') + '&RelayState=fixture').encode()


FROM_IDP = ('Referer: ' + IDP, 'Origin: ' + IDP.rstrip('/'))
SESSION = ('Location: /sap/bc/ui2/flp?sap-client=001',
           'Set-Cookie: SAP_SESSIONID_FIX_001=fixture-session-value; path=/; HttpOnly')
TICKET = ('Location: /sap/bc/ui2/flp?sap-client=001', 'Set-Cookie: MYSAPSSO2=fixture-ticket-value; path=/')
TO_IDP = reply(302, headers=('Location: ' + IDP + 'sso?SAMLRequest=fixture',))
REJECTED = reply(200, b'<html><body>Logon failed</body></html>')
METADATA = reply(200, b'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="FIX001"/>',
                 ('Content-Type: application/samlmetadata+xml',))
ACS = '/sap/saml2/sp/acs/001'

# 192.0.2.120: the sequence Onapsis observed. SP metadata, the Fiori launchpad, then unsigned and
# unsolicited responses naming DDIC and SAP* in quick succession. The second is answered with a session.
exchange_stream('192.0.2.120', SAP, 42120, [(get('/sap/saml2/sp/metadata?sap-client=001', TOOL), METADATA)])
exchange_stream('192.0.2.120', SAP, 42121, [(get('/sap/bc/ui2/flp?sap-client=001', TOOL), TO_IDP)])
for index, (subject, answer) in enumerate((('DDIC', REJECTED), ('SAP*', reply(302, headers=SESSION)),
                                           ('DDIC', reply(500, b'error')))):
    exchange_stream('192.0.2.120', SAP, 42122 + index,
                    [(post(ACS, form(saml(subject, 1200 + index)), TOOL), answer)])

# 192.0.2.121: unsigned, but an ordinary user, an InResponseTo and browser headers.
exchange_stream('192.0.2.121', SAP, 42130,
                [(post(ACS, form(saml('JSMITH', 1210, solicited=True)), headers=FROM_IDP), REJECTED)])

# 192.0.2.122: carries a signature element, names DDIC, and is answered with a logon ticket.
exchange_stream('192.0.2.122', SAP, 42131,
                [(post(ACS, form(saml('DDIC', 1220, signed=True, solicited=True)), headers=FROM_IDP),
                  reply(302, headers=TICKET))])

# 192.0.2.123: another SAML-enabled ICF service, reached through a mangled URL, with a lower-case
# parameter name that is not first and a lower-case user name.
exchange_stream('192.0.2.123', SAP, 42132,
                [(post('/sap(bD1lbiZjPTAwMQ==)/bc/ui2/flp',
                       form(saml('sap*', 1230), name='samlresponse', before='sap-language=EN&'), TOOL),
                  REJECTED)])

# 192.0.2.124: metadata only, with upper case and one percent-encoded letter.
exchange_stream('192.0.2.124', SAP, 42133,
                [(get('/SAP/SAML2/SP/%6Detadata?sap-client=100', TOOL), reply(404, b'not found'))])

# 192.0.2.125: signed and ordinary, but sent by a script: neither Referer nor Origin.
exchange_stream('192.0.2.125', SAP, 42134,
                [(post(ACS, form(saml('JSMITH', 1250, signed=True, solicited=True)), 'python-requests/2.32.3'),
                  reply(302, headers=SESSION))])

# 192.0.2.126: three signed responses for three users within a second, as from a shared address.
for index, subject in enumerate(('AWONG', 'BKHAN', 'CDIAZ')):
    exchange_stream('192.0.2.126', SAP, 42140 + index,
                    [(post(ACS, form(saml(subject, 1260 + index, signed=True, solicited=True)), headers=FROM_IDP),
                      reply(302, headers=SESSION))])

# 192.0.2.127: unsigned and naming DDIC, with the base64 wrapped at 76 characters.
exchange_stream('192.0.2.127', SAP, 42150,
                [(post(ACS, form(saml('DDIC', 1270), wrap=True), headers=FROM_IDP), REJECTED)])

# 192.0.2.128: the same attack on the inner leg of a reverse proxy, which names the client.
forwarded = ('X-Forwarded-For: 192.0.2.128',)
exchange_stream(PROXY, SAP, 42160, [(get('/sap/saml2/sp/metadata?sap-client=001', TOOL, forwarded), METADATA)])
exchange_stream(PROXY, SAP, 42161,
                [(post(ACS, form(saml('DDIC', 1280)), TOOL, forwarded), reply(302, headers=SESSION))])

# 192.0.2.129: the standard user is named in an attribute, not the NameID.
exchange_stream('192.0.2.129', SAP, 42170,
                [(post(ACS, form(saml('_3f9c1e-transient', 1290, signed=True, solicited=True, attribute='TMSADM')),
                       headers=FROM_IDP), REJECTED)])

# Controls. None of these may produce a finding.
# 192.0.2.130: an ordinary service-provider-initiated logon.
exchange_stream('192.0.2.130', SAP, 42180, [(get('/sap/bc/ui2/flp?sap-client=001'), TO_IDP)])
exchange_stream('192.0.2.130', SAP, 42181,
                [(post(ACS, form(saml('JSMITH', 1300, signed=True, solicited=True)), headers=FROM_IDP),
                  reply(302, headers=SESSION))])
# 192.0.2.131: an identity-provider-initiated logon: signed, unsolicited, Referer without Origin.
exchange_stream('192.0.2.131', SAP, 42182,
                [(post(ACS, form(saml('JSMITH', 1310, signed=True)), headers=FROM_IDP[:1]),
                  reply(302, headers=SESSION))])
# 192.0.2.132: the words without the thing: a mention in a query, and in other form fields.
exchange_stream('192.0.2.132', SAP, 42183,
                [(get('/sap/bc/search?q=/sap/saml2/sp/metadata&SAMLResponse=PHNhbWw+'), reply(200, b'ok'))])
exchange_stream('192.0.2.132', SAP, 42184,
                [(post('/sap/bc/webdynpro/sap/fixture', b'note=SAMLResponse%3Dabc&text=about+SAMLResponse=PHNhbWw%2B',
                       TOOL), reply(200, b'ok'))])
# 192.0.2.133: an encrypted assertion, whose signature is inside the ciphertext.
encrypted = ('<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">'
             '<xenc:CipherData><xenc:CipherValue>Zml4dHVyZS1jaXBoZXJ0ZXh0</xenc:CipherValue></xenc:CipherData>'
             '</xenc:EncryptedData></saml:EncryptedAssertion>')
exchange_stream('192.0.2.133', SAP, 42185,
                [(post(ACS, form(saml('', 1330, solicited=True, body=encrypted)), headers=FROM_IDP),
                  reply(302, headers=SESSION))])
# 192.0.2.134: an error response: unsigned, and no assertion to sign.
exchange_stream('192.0.2.134', SAP, 42186,
                [(post(ACS, form(saml('', 1340, solicited=True, body='')), headers=FROM_IDP), REJECTED)])
# 192.0.2.135: an unsigned response from a script to a service provider that is not SAP.
exchange_stream('192.0.2.135', OTHER_SP, 42187,
                [(post('/saml/acs', form(saml('JSMITH', 1350)), TOOL, host='other.example.test'), REJECTED)])
# 192.0.2.136: two signed responses, one short of a burst.
for index in range(2):
    exchange_stream('192.0.2.136', SAP, 42190 + index,
                    [(post(ACS, form(saml('JSMITH', 1360 + index, signed=True, solicited=True)), headers=FROM_IDP),
                      reply(302, headers=SESSION))])
# 192.0.2.138: a signed logon of a realistic size, which spans several segments.
exchange_stream('192.0.2.138', SAP, 42195,
                [(post(ACS, form(saml('JSMITH', 1380, signed=LONG_SIGNATURE, solicited=True)), headers=FROM_IDP),
                  reply(302, headers=SESSION))])
# 192.0.2.145: single logout answers in the same parameter: no assertion, and nobody is logged on.
logout = ('<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
          'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_fixture-1450" Version="2.0" '
          'IssueInstant="2026-11-18T12:00:00Z" Destination="https://%s/sap/saml2/sp/slo/001" '
          'InResponseTo="_fixture-request-1450"><saml:Issuer>%s</saml:Issuer><samlp:Status>'
          '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
          '</samlp:LogoutResponse>' % (HOST, IDP))
exchange_stream('192.0.2.145', SAP, 42205,
                [(post('/sap/saml2/sp/slo/001', form(logout), headers=FROM_IDP), reply(200, b'ok'))])
# 192.0.2.141: a post to the assertion consumer service with no response in it. Zeek reports that it
# could not read one; no Suricata signature applies.
exchange_stream('192.0.2.141', SAP, 42198, [(post(ACS, b'RelayState=fixture', headers=FROM_IDP), REJECTED)])

# More shapes that must be found.
# 192.0.2.139: the same size, naming DDIC after the signature.
exchange_stream('192.0.2.139', SAP, 42196,
                [(post(ACS, form(saml('DDIC', 1390, signed=LONG_SIGNATURE, solicited=True)), headers=FROM_IDP),
                  REJECTED)])
# 192.0.2.140: unsigned, with one letter of the parameter name percent-encoded.
exchange_stream('192.0.2.140', SAP, 42197,
                [(post(ACS, form(saml('JSMITH', 1400, solicited=True), name='SAML%52esponse'), headers=FROM_IDP),
                  REJECTED)])
# 192.0.2.142: one connection: an unsigned response that is rejected, then a signed logon that is
# answered with a session. The session belongs to the second request, not the first.
exchange_stream('192.0.2.142', SAP, 42199,
                [(post(ACS, form(saml('JSMITH', 1420, solicited=True)), headers=FROM_IDP), REJECTED),
                 (post(ACS, form(saml('JSMITH', 1421, signed=True, solicited=True)), headers=FROM_IDP),
                  reply(302, headers=SESSION))])

# 192.0.2.144: unsigned, posted to another ICF service with a Content-Type that is not a form's.
exchange_stream('192.0.2.144', SAP, 42204,
                [(post('/sap/bc/ui2/flp', form(saml('JSMITH', 1440, solicited=True)), headers=FROM_IDP,
                       content_type='text/plain'), REJECTED)])
# 192.0.2.146: unsigned, with an artifact parameter placed in front of it.
exchange_stream('192.0.2.146', SAP, 42206,
                [(post(ACS, form(saml('JSMITH', 1460, solicited=True), before='SAMLart=AAQAAfixture&'),
                       headers=FROM_IDP), REJECTED)])
# 192.0.2.147: the parameter twice: a signed response for an ordinary user, then an unsigned one naming
# DDIC. Zeek reads both. Suricata reads the first, so no Suricata signature applies.
signed_first = form(saml('JSMITH', 1470, signed=True, solicited=True)).split(b'&')[0].decode() + '&'
exchange_stream('192.0.2.147', SAP, 42207,
                [(post(ACS, form(saml('DDIC', 1471), before=signed_first), headers=FROM_IDP), REJECTED)])
# 192.0.2.143: metadata, then a signed browser logon from the same address that is answered with a
# session, as when an administrator checks the metadata and a user then logs on. The sequence is
# reported; the session is not, because nothing in the response itself is wrong.
exchange_stream('192.0.2.143', SAP, 42202, [(get('/sap/saml2/sp/metadata?sap-client=001'), METADATA)])
exchange_stream('192.0.2.143', SAP, 42203,
                [(post(ACS, form(saml('JSMITH', 1430, signed=True, solicited=True)), headers=FROM_IDP),
                  reply(302, headers=SESSION))])

# 192.0.2.137: metadata, then a signed browser logon two hours later, outside the correlation window.
exchange_stream('192.0.2.137', SAP, 42200, [(get('/sap/saml2/sp/metadata?sap-client=001'), METADATA)])
clock[0] += 7200
exchange_stream('192.0.2.137', SAP, 42201,
                [(post(ACS, form(saml('JSMITH', 1370, signed=True, solicited=True)), headers=FROM_IDP),
                  reply(302, headers=SESSION))])

wrpcap(sys.argv[1], all_packets)
