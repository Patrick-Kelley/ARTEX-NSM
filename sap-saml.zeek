@load base/frameworks/notice
@load base/protocols/http
@load base/utils/site

module LocalNSM;

# CVE-2026-120017: the SAML 2.0 service provider of SAP NetWeaver AS ABAP accepted assertions without
# verifying their signature. Written from Onapsis's public description of the attacks, not from a capture.

export {
	redef enum Notice::Type += {
		## The SAML 2.0 service provider metadata of an ABAP system was requested.
		SAP_SAML_Metadata_Fetch,
		## A SAML response carried an assertion in clear and no signature element.
		SAP_SAML_Unsigned_Response,
		## A SAML response named a standard SAP user, such as DDIC or SAP*.
		SAP_SAML_Standard_User,
		## A SAML response came from a client that had fetched the metadata.
		SAP_SAML_Recon_Then_Response,
		## One client posted several SAML responses to one server within seconds.
		SAP_SAML_Response_Burst,
		## A SAML response was posted with neither a Referer nor an Origin header.
		SAP_SAML_Scripted_Response,
		## An unsigned or standard-user response was answered with an ABAP session cookie.
		SAP_SAML_Likely_Logon,
		## A SAML response could not be read in full.
		SAP_SAML_Inspection_Limit
	};
	## SAP's standard users. DDIC and SAP* are the two named in the reported attacks.
	const sap_saml_standard_users: set[string] = { "DDIC", "SAP*", "SAPCPIC", "TMSADM", "EARLYWATCH" } &redef;
	## ABAP systems whose SAML-enabled services are published outside /sap, through an external alias
	## or a rewriting proxy. A SAML response posted to any path on these is in scope.
	const sap_saml_servers: set[subnet] = {} &redef;
	const sap_saml_max_body_bytes: count = 65536 &redef;
	const sap_saml_recon_window: interval = 1hr &redef;
	const sap_saml_burst_window: interval = 30sec &redef;
	## Zero turns the burst off, for a sensor where many users share one address and no proxy names them.
	const sap_saml_burst_count: count = 3 &redef;
}

type SAPSAMLFinding: record {
	note: Notice::Type;
	kind: string;
};

type SAPSAMLRequest: record {
	path: string;
	sap_path: bool &default=F;
	metadata: bool &default=F;
	launchpad: bool &default=F;
	acs: bool &default=F;
	post: bool &default=F;
	typed: bool &default=F;
	form: bool &default=F;
	body: string &default="";
	body_bytes: count &default=0;
	forwarded: addr &optional;
	findings: vector of SAPSAMLFinding;
	flagged: bool &default=F;
	detail: string &default="";
	session_cookie: string &default="";
	reply_time: time &optional;
	evaluated: bool &default=F;
	emitted: bool &default=F;
};

type SAPSAMLRecon: record {
	fetched: time;
	launchpad: bool &default=F;
	reported: bool &default=F;
};

type SAPSAMLBurst: record {
	responses: count &default=0;
	subjects: set[string];
};

redef record HTTP::Info += {
	sap_saml: SAPSAMLRequest &optional;
};

global sap_saml_recon: table[addr, addr] of SAPSAMLRecon &create_expire=sap_saml_recon_window;
global sap_saml_bursts: table[addr, addr] of SAPSAMLBurst &create_expire=sap_saml_burst_window;

# ICF paths are not case-sensitive, and ABAP may carry settings in parentheses after the first segment.
const sap_saml_prefix = /^\/+sap(\([^\/]*\))?\/+/;
const sap_saml_metadata_path = /^\/+sap(\([^\/]*\))?\/+saml2\/+sp\/+metadata\/?$/;
const sap_saml_acs_path = /^\/+sap(\([^\/]*\))?\/+saml2\/+sp\/+acs(\/.*)?$/;
const sap_saml_launchpad_path = /^\/+sap(\([^\/]*\))?\/+bc\/+ui2\/+flp(\/.*)?$/;
const sap_saml_session_cookie = /^(SAP_SESSIONID_[A-Za-z0-9_]+|MYSAPSSO2)=[^;[:space:]]/i;

function sap_saml_clean(text: string, limit: count): string
	{
	return gsub(sub_bytes(text, 1, limit), /[^[:print:]]/, "?");
	}

function sap_saml_add(state: SAPSAMLRequest, note: Notice::Type, kind: string)
	{
	state$findings += SAPSAMLFinding($note=note, $kind=kind);
	}

function sap_saml_client(info: HTTP::Info): addr
	{
	return info$sap_saml?$forwarded ? info$sap_saml$forwarded : info$id$orig_h;
	}

function sap_saml_element_text(element: string): string
	{
	local parts = split_string1(element, />/);
	return |parts| == 2 ? strip(sub_bytes(parts[1], 1, |parts[1]| - 1)) : "";
	}

type SAPSAMLDocument: record {
	logout: bool &default=F;
	readable: bool &default=F;
	unsigned: bool &default=F;
	unsolicited: bool &default=F;
	subject: string &default="";
	standard: string &default="";
};

# What one SAMLResponse value says, read as text: the sensor has no XML parser and verifies nothing.
function sap_saml_document(info: HTTP::Info, value: string, cut: bool): SAPSAMLDocument
	{
	# Line breaks and other characters outside the alphabet are dropped, as a lenient decoder would.
	local encoded = gsub(unescape_URI(value), /[^A-Za-z0-9+\/=]/, "");
	if ( cut )
		encoded = sub_bytes(encoded, 1, |encoded| - |encoded| % 4);
	local xml = decode_base64_conn(info$id, encoded);
	local document = SAPSAMLDocument();

	# Single logout posts its answer in the same parameter. It carries no assertion and logs nobody on.
	if ( /^[ \t\r\n]*(<\?xml[^>]*\?>[ \t\r\n]*)?<([A-Za-z0-9_.-]+:)?LogoutResponse[ \t\r\n>]/ in xml )
		{
		document$logout = T;
		return document;
		}

	document$readable = /<([A-Za-z0-9_.-]+:)?Response[ \t\r\n>]/ in xml;
	document$unsigned = document$readable && /<([A-Za-z0-9_.-]+:)?Assertion[ \t\r\n>]/ in xml &&
	                    /<([A-Za-z0-9_.-]+:)?Signature[ \t\r\n>]/ !in xml;
	document$unsolicited = /[ \t\r\n]InResponseTo[ \t\r\n]*=/ !in xml;

	# The input is bounded by sap_saml_max_body_bytes, so the default 10,000-byte ceiling is lifted.
	local names = find_all_ordered(xml, /<([A-Za-z0-9_.-]+:)?NameID([ \t\r\n][^>]*)?>[^<]*</, 0);
	for ( index in names )
		{
		local text = sap_saml_element_text(names[index]);
		if ( document$subject == "" )
			document$subject = text;
		if ( document$standard == "" && to_upper(text) in sap_saml_standard_users )
			document$standard = cat("NameID names standard user ", to_upper(text));
		}
	if ( document$standard != "" )
		return document;

	local values = find_all_ordered(xml, /<([A-Za-z0-9_.-]+:)?AttributeValue([ \t\r\n][^>]*)?>[^<]*</, 0);
	for ( index in values )
		{
		local attribute = to_upper(sap_saml_element_text(values[index]));
		if ( attribute in sap_saml_standard_users )
			{
			document$standard = cat("attribute value names standard user ", attribute);
			break;
			}
		}
	return document;
	}

function sap_saml_response(info: HTTP::Info)
	{
	local state = info$sap_saml;
	local client = sap_saml_client(info);
	local server = info$id$resp_h;
	local over_limit = state$body_bytes > |state$body|;

	# A server may read the first or the last of a repeated parameter, so each one is read here.
	local responses: vector of string = vector();
	local artifact = F;
	local last = F;
	local fields = split_string(state$body, /&/);
	for ( index in fields )
		{
		local pair = split_string1(fields[index], /=/);
		if ( |pair| != 2 )
			next;
		local name = to_lower(unescape_URI(pair[0]));
		if ( name == "samlart" )
			artifact = T;
		else if ( name == "samlresponse" && |responses| < 4 )
			{
			responses += pair[1];
			last = index + 1 == |fields|;
			}
		}

	if ( |responses| == 0 )
		{
		# The artifact binding sends a reference, and the server fetches the response itself.
		if ( state$acs && ! artifact )
			sap_saml_add(state, SAP_SAML_Inspection_Limit, over_limit ?
				"request to the assertion consumer service exceeds the inspection limit before any SAMLResponse parameter" :
				"request to the assertion consumer service carries no readable SAMLResponse parameter");
		return;
		}

	# The limit can only have cut the parameter the buffer ends in.
	local cut = over_limit && last;
	local logons = 0;
	local unreadable = F;
	local unsigned = F;
	local unsolicited = F;
	local subject = "";
	local standard = "";
	for ( index in responses )
		{
		local document = sap_saml_document(info, responses[index], cut && index + 1 == |responses|);
		if ( document$logout )
			next;
		++logons;
		unreadable = unreadable || ! document$readable;
		unsigned = unsigned || document$unsigned;
		unsolicited = unsolicited || document$unsolicited;
		if ( subject == "" )
			subject = document$subject;
		if ( standard == "" )
			standard = document$standard;
		}
	if ( logons == 0 )
		return;

	# A response that names a standard SAP user is aimed at an ABAP system wherever it is posted.
	if ( ! state$sap_path && [client, server] !in sap_saml_recon && standard == "" )
		return;

	local scripted = ! info?$referrer && ! info?$origin;
	local parts: vector of string = vector();
	if ( subject != "" )
		parts += cat("subject ", sap_saml_clean(subject, 64));
	parts += unsolicited ? "unsolicited (no InResponseTo)" : "answers a request (InResponseTo present)";
	if ( |responses| > 1 )
		parts += "SAMLResponse parameter repeated";
	if ( scripted )
		parts += "no Referer or Origin";
	if ( info?$user_agent )
		parts += cat("User-Agent ", sap_saml_clean(info$user_agent, 80));
	state$detail = join_string_vec(parts, "; ");

	# A response cut off by the limit is never called unsigned: the signature may lie beyond it.
	if ( cut )
		sap_saml_add(state, SAP_SAML_Inspection_Limit, "SAMLResponse parameter exceeds the inspection limit");
	else if ( unreadable )
		sap_saml_add(state, SAP_SAML_Inspection_Limit, "SAMLResponse parameter did not decode to a SAML response");
	if ( unsigned && ! cut )
		{
		state$flagged = T;
		sap_saml_add(state, SAP_SAML_Unsigned_Response, "assertion without a signature element");
		}

	if ( standard != "" )
		{
		state$flagged = T;
		sap_saml_add(state, SAP_SAML_Standard_User, standard);
		}

	if ( [client, server] in sap_saml_recon )
		{
		local recon = sap_saml_recon[client, server];
		if ( ! recon$reported )
			{
			recon$reported = T;
			sap_saml_add(state, SAP_SAML_Recon_Then_Response,
				fmt("SAML response %.0f s after the same client fetched the service provider metadata%s",
				    interval_to_double(info$ts - recon$fetched),
				    recon$launchpad ? ", with the Fiori launchpad requested in between" : ""));
			}
		}

	if ( scripted )
		sap_saml_add(state, SAP_SAML_Scripted_Response, "no Referer or Origin header");

	if ( [client, server] !in sap_saml_bursts )
		{
		local subjects: set[string] = set();
		sap_saml_bursts[client, server] = [$subjects=subjects];
		}
	local burst = sap_saml_bursts[client, server];
	++burst$responses;
	if ( subject != "" && |burst$subjects| < 16 )
		add burst$subjects[to_upper(subject)];
	if ( burst$responses == sap_saml_burst_count )
		sap_saml_add(state, SAP_SAML_Response_Burst,
			fmt("%d SAML responses from one client to one server within %.0f s, naming %d distinct subject%s",
			    burst$responses, interval_to_double(sap_saml_burst_window), |burst$subjects|,
			    |burst$subjects| == 1 ? "" : "s"));
	}

# Runs once the request is complete, so the forwarded client and the whole body are known.
function sap_saml_evaluate(info: HTTP::Info)
	{
	local state = info$sap_saml;
	if ( state$evaluated )
		return;
	state$evaluated = T;

	local client = sap_saml_client(info);
	local server = info$id$resp_h;
	if ( state$metadata )
		{
		sap_saml_recon[client, server] = [$fetched=info$ts];
		sap_saml_add(state, SAP_SAML_Metadata_Fetch, "SAML 2.0 service provider metadata requested");
		if ( info?$user_agent )
			state$detail = cat("User-Agent ", sap_saml_clean(info$user_agent, 80));
		}
	else if ( state$post )
		sap_saml_response(info);
	else if ( state$launchpad && [client, server] in sap_saml_recon )
		sap_saml_recon[client, server]$launchpad = T;
	}

function sap_saml_outcome(info: HTTP::Info, complete: bool): string
	{
	if ( ! info?$status_code )
		return "no response seen";

	local state = info$sap_saml;
	local delay = "";
	if ( state?$reply_time )
		delay = fmt(", %.2f s after request", interval_to_double(state$reply_time - info$ts));
	local cookie = state$session_cookie == "" ? "" : fmt(", session cookie %s set", state$session_cookie);
	if ( ! complete )
		return fmt("response %d%s, body incomplete%s", info$status_code, delay, cookie);
	return fmt("response %d, %d body bytes%s%s", info$status_code, info$response_body_len, delay, cookie);
	}

function sap_saml_raise(info: HTTP::Info, note: Notice::Type, kind: string, msg: string)
	{
	local state = info$sap_saml;
	local client = sap_saml_client(info);
	local n: Notice::Info = [$note=note, $msg=msg, $uid=info$uid, $id=info$id,
		$identifier=cat(info$uid, "/", info$trans_depth, "/", kind)];
	# One metadata notice per client and server in the notice suppression interval.
	if ( note == SAP_SAML_Metadata_Fetch )
		n$identifier = cat(client, "/", info$id$resp_h);

	local detail = state$detail;
	if ( state?$forwarded )
		{
		n$src = state$forwarded;
		detail = fmt("%s%sforwarded client %s named by X-Forwarded-For from local %s", detail,
		             detail == "" ? "" : "; ", state$forwarded, info$id$orig_h);
		}
	if ( detail != "" )
		n$sub = detail;
	NOTICE(n);
	}

# Findings are written once the outcome is known: when the response completes, or at connection teardown.
function sap_saml_emit(info: HTTP::Info, complete: bool)
	{
	if ( ! info?$sap_saml || info$sap_saml$emitted )
		return;

	local state = info$sap_saml;
	state$emitted = T;
	sap_saml_evaluate(info);
	if ( |state$findings| == 0 )
		return;

	local request = fmt("%s %s", info?$method ? info$method : "request", state$path);
	local outcome = sap_saml_outcome(info, complete);
	for ( index in state$findings )
		sap_saml_raise(info, state$findings[index]$note, state$findings[index]$kind,
			fmt("HTTP %s showed a SAP SAML/CVE-2026-120017 network marker: %s; %s", request,
			    state$findings[index]$kind, outcome));

	if ( state$flagged && state$session_cookie != "" )
		sap_saml_raise(info, SAP_SAML_Likely_Logon, "flagged SAML response answered with a session cookie",
			fmt("HTTP %s carried a flagged SAML response and was answered with %s, which an ABAP system sets after a logon, so the logon likely succeeded: %s. The sensor does not verify signatures; confirm in the Security Audit Log",
			    request, state$session_cookie, outcome));
	}

function sap_saml_request_state(c: connection): bool
	{
	return c?$http_state && c$http_state$current_request in c$http_state$pending &&
	       c$http_state$pending[c$http_state$current_request]?$sap_saml;
	}

function sap_saml_response_state(c: connection): bool
	{
	return c?$http_state && c$http_state$current_response in c$http_state$pending &&
	       c$http_state$pending[c$http_state$current_response]?$sap_saml;
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	if ( ! c?$http_state || c$http_state$current_request !in c$http_state$pending )
		return;

	local shown = unescape_URI(split_string1(original_URI, /\?/)[0]);
	local path = to_lower(shown);
	local metadata = sap_saml_metadata_path in path;
	local launchpad = sap_saml_launchpad_path in path;
	if ( method != "POST" && ! metadata && ! launchpad )
		return;

	c$http_state$pending[c$http_state$current_request]$sap_saml = SAPSAMLRequest(
		$path=sap_saml_clean(shown, 120), $metadata=metadata,
		$sap_path=sap_saml_prefix in path || c$id$resp_h in sap_saml_servers,
		$launchpad=launchpad, $acs=sap_saml_acs_path in path, $post=method == "POST", $findings=vector());
	}

event http_reply(c: connection, version: string, code: count, reason: string)
	{
	if ( sap_saml_response_state(c) )
		c$http_state$pending[c$http_state$current_response]$sap_saml$reply_time = network_time();
	}

event http_header(c: connection, is_orig: bool, name: string, value: string)
	{
	if ( ! is_orig )
		{
		# Only the cookie's name is kept.
		if ( name == "SET-COOKIE" && sap_saml_response_state(c) && sap_saml_session_cookie in strip(value) )
			c$http_state$pending[c$http_state$current_response]$sap_saml$session_cookie =
				sap_saml_clean(split_string1(strip(value), /=/)[0], 48);
		return;
		}

	if ( ! sap_saml_request_state(c) )
		return;
	local info = c$http_state$pending[c$http_state$current_request];
	local state = info$sap_saml;

	if ( name == "CONTENT-TYPE" )
		{
		state$typed = T;
		state$form = /^application\/x-www-form-urlencoded([ \t]*;.*)?$/ in to_lower(strip(value));
		}
	else if ( name == "X-FORWARDED-FOR" && Site::is_local_addr(info$id$orig_h) )
		{
		# The nearest proxy appends, so read from the right and skip local hops.
		local hops = split_string(value, /,/);
		local hop = |hops|;
		while ( hop > 0 )
			{
			--hop;
			local candidate = strip(hops[hop]);
			if ( /^[0-9.]+:[0-9]+$/ in candidate )
				candidate = split_string1(candidate, /:/)[0];
			if ( is_valid_ip(candidate) && ! Site::is_local_addr(to_addr(candidate)) )
				{
				state$forwarded = to_addr(candidate);
				break;
				}
			}
		}
	}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig || ! sap_saml_request_state(c) )
		return;

	# Every post under /sap or to a listed server; elsewhere, form posts and posts that declare no type.
	local state = c$http_state$pending[c$http_state$current_request]$sap_saml;
	if ( ! state$post || (state$typed && ! state$form && ! state$sap_path) )
		return;
	state$body_bytes += length;
	if ( |state$body| < sap_saml_max_body_bytes )
		state$body = cat(state$body, sub_bytes(data, 1, sap_saml_max_body_bytes - |state$body|));
	}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
	{
	if ( is_orig )
		{
		if ( sap_saml_request_state(c) )
			sap_saml_evaluate(c$http_state$pending[c$http_state$current_request]);
		return;
		}

	if ( ! c?$http_state || c$http_state$current_response !in c$http_state$pending )
		return;
	local info = c$http_state$pending[c$http_state$current_response];
	if ( info?$status_code && info$status_code >= 100 && info$status_code < 200 )
		return;
	sap_saml_emit(info, T);
	}

event connection_state_remove(c: connection)
	{
	if ( ! c?$http_state )
		return;
	for ( request, info in c$http_state$pending )
		sap_saml_emit(info, F);
	}

# Covers transactions the HTTP analyzer flushes early when too many are pending.
event HTTP::log_http(rec: HTTP::Info)
	{
	sap_saml_emit(rec, F);
	}
