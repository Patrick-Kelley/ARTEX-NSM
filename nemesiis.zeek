@load base/frameworks/notice
@load base/protocols/http
@load base/utils/site

module LocalNSM;

export {
	redef enum Notice::Type += {
		NemesIIS_Exploit_URI,
		NemesIIS_Marker_Header,
		NemesIIS_WinSxS_Path,
		NemesIIS_Payload_Body,
		NemesIIS_Output_File_GET,
		NemesIIS_Padding_URI,
		NemesIIS_WinSxS_Burst,
		NemesIIS_Suspicious_Path,
		NemesIIS_Code_Injection_Path,
		NemesIIS_Cookieless_Traversal,
		NemesIIS_Inspection_Limit,
		NemesIIS_Likely_Execution,
		NemesIIS_Response_Marker,
		NemesIIS_Input_Header,
		## CVE-2026-105519: an ASP.NET cookieless token, then a dot-dot segment right before the query.
		IIS_Path_Equivalence
	};
	const max_path_bytes: count = 32768 &redef;
	const max_decode_passes: count = 4 &redef;
	const max_requests_per_connection: count = 3 &redef;
	const max_response_bytes: count = 4096 &redef;
	## Default User-Agent of the public proof of concept (dinosn/CVE-2026-142748).
	const poc_user_agent = "nemesiis-cve-2026-142748-poc" &redef;
}

type NemesIISFinding: record {
	note: Notice::Type;
	kind: string;
};

type NemesIISRequest: record {
	index: count;
	findings: vector of NemesIISFinding;
	exploit_path: bool &default=F;
	winsxs_uri: string &optional;
	capability: string &default="";
	content_type: string &default="";
	forwarded: addr &optional;
	reply_time: time &optional;
	body_tail: string &default="";
	response_head: string &default="";
	response_marker: bool &default=F;
	emitted: bool &default=F;
};

type NemesIISBurst: record {
	uris: set[string];
	reported: bool &default=F;
};

type NemesIISClients: record {
	clients: set[addr];
	reported: bool &default=F;
};

redef record HTTP::Info += {
	nemesiis: NemesIISRequest &optional;
};

redef record connection += {
	nemesiis_requests: count &default=0;
};

global nemesiis_winsxs_uris: table[addr, addr] of NemesIISBurst &create_expire=10min;
global nemesiis_winsxs_clients: table[addr] of NemesIISClients &create_expire=10min;

const nemesiis_response_marker_bytes = 13;

function nemesiis_add(state: NemesIISRequest, note: Notice::Type, kind: string)
	{
	for ( i in state$findings )
		if ( state$findings[i]$note == note && state$findings[i]$kind == kind )
			return;
	state$findings += NemesIISFinding($note=note, $kind=kind);
	}

function nemesiis_raise(info: HTTP::Info, note: Notice::Type, kind: string, msg: string, detail: string)
	{
	local state = info$nemesiis;
	local n: Notice::Info = [$note=note, $msg=msg, $uid=info$uid, $id=info$id,
		$identifier=cat(info$uid, "/", info$id$orig_h, "/", info$id$resp_h, "/",
		                state$index, "/", kind)];
	if ( detail != "" )
		n$sub = detail;
	if ( state?$forwarded )
		n$src = state$forwarded;
	NOTICE(n);
	}

function nemesiis_outcome(info: HTTP::Info, complete: bool): string
	{
	if ( ! info?$status_code )
		return "no response seen";

	local delay = "";
	if ( info$nemesiis?$reply_time )
		delay = fmt(", %.2f s after request", interval_to_double(info$nemesiis$reply_time - info$ts));
	if ( ! complete )
		return fmt("response %d%s, body incomplete", info$status_code, delay);
	return fmt("response %d, %d body bytes%s", info$status_code, info$response_body_len, delay);
	}

function nemesiis_detail(info: HTTP::Info): string
	{
	local state = info$nemesiis;
	local parts: vector of string = vector();
	if ( state$capability != "" )
		parts += cat("payload capability: ", state$capability);

	local shape: vector of string = vector();
	if ( info?$method && info$request_body_len > 0 )
		shape += fmt("%s with %d-byte %s body", info$method, info$request_body_len,
		             state$content_type == "" ? "untyped" : state$content_type);
	if ( ! info?$user_agent )
		shape += "no User-Agent";
	if ( info?$host && is_valid_ip(info$host) )
		shape += "IP-literal Host";
	if ( |shape| > 0 )
		parts += cat("request shape: ", join_string_vec(shape, ", "));

	if ( state?$forwarded )
		parts += fmt("forwarded client %s named by X-Forwarded-For from local %s",
		             state$forwarded, info$id$orig_h);
	return join_string_vec(parts, "; ");
	}

function nemesiis_burst(info: HTTP::Info)
	{
	local state = info$nemesiis;
	if ( ! state?$winsxs_uri )
		return;

	local client = state?$forwarded ? state$forwarded : info$id$orig_h;
	local server = info$id$resp_h;
	if ( [client, server] !in nemesiis_winsxs_uris )
		{
		local uris: set[string] = set();
		nemesiis_winsxs_uris[client, server] = [$uris=uris];
		}
	local burst = nemesiis_winsxs_uris[client, server];
	if ( |burst$uris| < 3 )
		add burst$uris[state$winsxs_uri];
	if ( |burst$uris| == 3 && ! burst$reported )
		{
		burst$reported = T;
		nemesiis_add(state, NemesIIS_WinSxS_Burst, "three distinct WinSxS exploit paths in ten minutes");
		}

	if ( server !in nemesiis_winsxs_clients )
		{
		local clients: set[addr] = set();
		nemesiis_winsxs_clients[server] = [$clients=clients];
		}
	local seen = nemesiis_winsxs_clients[server];
	if ( |seen$clients| < 2 )
		add seen$clients[client];
	if ( |seen$clients| == 2 && ! seen$reported )
		{
		seen$reported = T;
		nemesiis_add(state, NemesIIS_WinSxS_Burst,
			"WinSxS exploit paths from more than one client to one server in ten minutes");
		}
	}

# Request findings are written once the outcome is known: when the response
# completes, or at connection teardown if no complete response was seen.
function nemesiis_emit(info: HTTP::Info, complete: bool)
	{
	if ( ! info?$nemesiis || info$nemesiis$emitted )
		return;

	local state = info$nemesiis;
	state$emitted = T;
	nemesiis_burst(info);
	if ( |state$findings| == 0 )
		return;

	local outcome = nemesiis_outcome(info, complete);
	local detail = nemesiis_detail(info);
	for ( i in state$findings )
		nemesiis_raise(info, state$findings[i]$note, state$findings[i]$kind,
			fmt("HTTP request %d showed %s network marker: %s; %s", state$index,
			    state$findings[i]$note == IIS_Path_Equivalence ? "an IIS CVE-2026-105519" : "a NemesIIS/CVE-2026-142748",
			    state$findings[i]$kind, outcome), detail);

	if ( state$exploit_path && info?$status_code && info$status_code == 200 )
		nemesiis_raise(info, NemesIIS_Likely_Execution, "exploit path answered 200",
			fmt("HTTP request %d on a NemesIIS/CVE-2026-142748 exploit path likely executed: %s. In a host-confirmed incident a 200 with an empty body was execution, a 404 a wrong build and a 500 a failed attempt; a 200 alone is not proof",
			    state$index, outcome), detail);
	}

function nemesiis_response_marker(info: HTTP::Info, kind: string)
	{
	local state = info$nemesiis;
	state$response_marker = T;
	local status = info?$status_code ? fmt("response %d", info$status_code) : "response";
	nemesiis_raise(info, NemesIIS_Response_Marker, kind,
		fmt("HTTP %s carried a NemesIIS/CVE-2026-142748 payload marker: %s. The injected code sets this marker, so the request likely executed",
		    status, kind), nemesiis_detail(info));
	}

function nemesiis_response_state(c: connection): bool
	{
	if ( ! c?$http_state || c$http_state$current_response !in c$http_state$pending )
		return F;

	local info = c$http_state$pending[c$http_state$current_response];
	if ( ! info?$nemesiis )
		info$nemesiis = NemesIISRequest($index=0, $findings=vector());
	return T;
	}

function nemesiis_request_state(c: connection): bool
	{
	return c?$http_state && c$http_state$current_request in c$http_state$pending &&
	       c$http_state$pending[c$http_state$current_request]?$nemesiis;
	}

function decode_legacy_unicode(path: string): string
	{
	local decoded = to_lower(path);
	decoded = gsub(decoded, /%u201c/, "\xe2\x80\x9c");
	decoded = gsub(decoded, /%u201d/, "\xe2\x80\x9d");
	decoded = gsub(decoded, /%u2028/, "\xe2\x80\xa8");
	decoded = gsub(decoded, /%u2029/, "\xe2\x80\xa9");
	decoded = gsub(decoded, /%uff02/, "\xef\xbc\x82");
	return decoded;
	}

# Server logs show "+" and the wire showed U+2028 where VB.NET expects whitespace.
function normalize_vb_whitespace(text: string): string
	{
	return gsub(text, /([[:space:]+]|\xe2\x80\xa8|\xe2\x80\xa9|%20|%e2%80%a[89]|%u202[89])+/, " ");
	}

function has_cookieless_token_traversal(path: string): bool
	{
	local segments = split_string(path, /[\/\\]/);
	if ( |segments| < 2 || segments[|segments|-1] != ".." )
		return F;

	for ( index in segments )
		if ( /^\([^\/]+\)$/ in segments[index] )
			return T;

	return F;
	}

# CVE-2026-105519 is reached when IIS strips a cookieless token and the remaining path ends in a dot-dot
# segment immediately before the query mark, literal or percent-encoded. ASP.NET strips tokens named by an
# upper-case letter; a lower-case one matches Microsoft's case-folding WAF rule but is reported as a probe.
function iis_path_equivalence(uri: string): string
	{
	local has_query = /\?/ in uri;
	local path = split_string1(uri, /\?/)[0];
	local token = /(\/|\\|%2[fF]|%5[cC])(\(|%28)([A-Z]|%4[1-9A-Fa-f]|%5[0-9Aa])(\(|%28)/;
	local probe = /(\/|\\|%2[fF]|%5[cC])(\(|%28)([a-z]|%6[1-9A-Fa-f]|%7[0-9Aa])(\(|%28)/;
	local kind = "";
	local rest = "";
	if ( token in path )
		{
		kind = "cookieless token then dot-dot segment before the query (CVE-2026-105519 request shape)";
		rest = split_string1(path, token)[1];
		}
	else if ( probe in path )
		{
		kind = "lower-case cookieless token then dot-dot segment before the query (CVE-2026-105519 probe shape)";
		rest = split_string1(path, probe)[1];
		}
	else
		return "";

	if ( has_query && /(\/|\\|%2[fF]|%5[cC])(\.|%2[eE])(\.|%2[eE])$/ in rest )
		return kind;
	if ( /(\/|\\|%2[fF]|%5[cC])(\.|%2[eE])(\.|%2[eE])%3[fF]/ in rest )
		return kind;
	return "";
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	if ( c$nemesiis_requests >= max_requests_per_connection )
		return;
	if ( ! c?$http_state || c$http_state$current_request !in c$http_state$pending )
		return;
	++c$nemesiis_requests;

	local state = NemesIISRequest($index=c$nemesiis_requests, $findings=vector());
	c$http_state$pending[c$http_state$current_request]$nemesiis = state;

	local uri_parts = split_string1(original_URI, /\?/);
	local path = uri_parts[0];
	if ( |path| > max_path_bytes )
		{
		nemesiis_add(state, NemesIIS_Inspection_Limit, "request path exceeds configured inspection limit");
		return;
		}

	local suspicious_path = F;
	local code_injection_path = F;
	local cookieless_traversal = F;
	local decode_limited = F;
	local quote_prefix = F;
	local quote_prefix_cookieless = F;
	local cookieless_prefix = F;
	local pragma_close = F;
	local directive = F;
	local trim_traversal = F;
	local steals_key = F;
	local lists_processes = F;
	local runs_command = F;
	local reads_file = F;
	local uses_key = F;
	local takes_input = F;
	local evades_separator = F;
	local sets_marker = F;
	local lower_uri = to_lower(original_URI);
	local lower_path = to_lower(path);
	local current_path = lower_path;

	local pass: count = 0;
	while ( pass <= max_decode_passes )
		{
		local has_dot_traversal = /(^|[\/\\])((\.|%2e)){3,}([\/\\]|%2f|%5c)/ in current_path;
		local has_unicode_quote = /(\xe2\x80\x9c|\xe2\x80\x9d|\xef\xbc\x82|%e2%80%9[cd]|%ef%bc%82|%u201[cd]|%uff02)/ in current_path;
		local has_unicode_line_separator = /(\xe2\x80\xa8|\xe2\x80\xa9|%e2%80%a[89]|%u202[89])/ in current_path;

		local code = normalize_vb_whitespace(current_path);
		local command_token = /wscript\.shell|createobject\(|processstartinfo|process\.start\(|\.exec\(|\.run\(/ in code;
		local file_token = /file\.readall(text|bytes)/ in code;
		local key_token = /machinekey\.(encode|protect)/ in code;
		local input_token = /httpcontext\.current\.request\(|request\.(headers|form|querystring)\(/ in code;
		local separator_token = /chrw?\((47|92)\)|\.substring\(0,0\)/ in code;
		local key_theft_token = /machinekeysection|getapplicationconfig|s_autogenkeys|validationkey|decryptionkey/ in code;
		local process_token = /process\.getprocesses/ in code;
		local marker_token = /\.headers\(/ in code && /x-marker|x-vultriggered/ in code;
		local has_vb_source = /shared sub new|(#|%23)end externalsource|sub r\(__ctrl\) (#|%23)const p=1 (#|%23)endif/ in code ||
			/\.write\(|\.headers\(|httpcontext\.current|system\.(diagnostics|io|environment)/ in code ||
			command_token || file_token || key_token || input_token;

		runs_command = runs_command || command_token;
		reads_file = reads_file || file_token;
		uses_key = uses_key || key_token;
		takes_input = takes_input || input_token;
		evades_separator = evades_separator || separator_token;
		steals_key = steals_key || key_theft_token;
		lists_processes = lists_processes || process_token;

		# The same injection under an application folder, such as /EWS/X",1): the closed pragma followed
		# by a line separator, the directive it closes, and dots plus spaces that Windows trims.
		if ( /(,|%2c)1(\)|%29)(\xe2\x80\xa8|\xe2\x80\xa9|%e2%80%a[89]|%u202[89])/ in current_path )
			pragma_close = T;
		if ( /(#|%23)end([ +]|%20)+externalsource/ in current_path )
			directive = T;
		if ( /([\/\\]|%2f|%5c)(\.|%2e)(\.|%2e)(\.|%2e)+(\+|%20| )+([\/\\]|%2f|%5c)/ in current_path )
			trim_traversal = T;
		sets_marker = sets_marker || marker_token;

		if ( has_dot_traversal && has_unicode_quote )
			{
			suspicious_path = T;
			if ( has_unicode_line_separator && has_vb_source )
				code_injection_path = T;
			}

		if ( /\?/ in original_URI && has_cookieless_token_traversal(current_path) )
			cookieless_traversal = T;

		if ( /^(\/(\(|%28)[^\/]*(\)|%29))?\/:(\x22|\xe2\x80\x9c|\xe2\x80\x9d|\xef\xbc\x82|%22|%e2%80%9[cd]|%ef%bc%82|%u201[cd]|%uff02),1(\)|%29)/ in current_path )
			{
			quote_prefix = T;
			if ( /^\/(\(|%28)/ in current_path )
				quote_prefix_cookieless = T;
			}

		if ( /^\/\(([a-z]\([^()\/]*\))+\)\// in current_path )
			cookieless_prefix = T;

		if ( pass == max_decode_passes )
			{
			if ( unescape_URI(decode_legacy_unicode(current_path)) != current_path )
				decode_limited = T;
			break;
			}

		local next_path = unescape_URI(decode_legacy_unicode(current_path));
		if ( next_path == current_path )
			break;
		current_path = next_path;
		++pass;
		}

	if ( code_injection_path )
		nemesiis_add(state, NemesIIS_Code_Injection_Path, "traversal, Unicode quote and line separator with VB.NET source");
	else if ( suspicious_path )
		nemesiis_add(state, NemesIIS_Suspicious_Path, "traversal with Unicode quote");

	if ( cookieless_traversal )
		nemesiis_add(state, NemesIIS_Cookieless_Traversal, "cookieless token followed by traversal before query");
	local equivalence = iis_path_equivalence(original_URI);
	if ( equivalence != "" )
		nemesiis_add(state, IIS_Path_Equivalence, equivalence);
	if ( decode_limited )
		nemesiis_add(state, NemesIIS_Inspection_Limit, "URI decoding depth exceeds configured inspection limit");

	local winsxs_path = /\/\.\.\.\/\.\.\.\/\.\.\.\/windows\/winsxs\// in current_path &&
	     /aspnet_webadmin_b03f5f7f11d50a3a/ in current_path &&
	     /\/default\.aspx/ in current_path;

	if ( quote_prefix_cookieless )
		nemesiis_add(state, NemesIIS_Exploit_URI, "exploit quote prefix after cookieless token");
	else if ( quote_prefix )
		nemesiis_add(state, NemesIIS_Exploit_URI, "exploit quote prefix");
	else if ( cookieless_prefix && (suspicious_path || winsxs_path) )
		nemesiis_add(state, NemesIIS_Exploit_URI, "cookieless ASP.NET prefix on exploit path");
	else if ( pragma_close || directive )
		nemesiis_add(state, NemesIIS_Exploit_URI, pragma_close ? "closed pragma and line separator inside the path" : "#End ExternalSource directive in the path");
	if ( trim_traversal )
		nemesiis_add(state, NemesIIS_Suspicious_Path, "traversal through dots and spaces that Windows trims");

	if ( winsxs_path )
		{
		nemesiis_add(state, NemesIIS_WinSxS_Path, "WinSxS ASP.NET webadmin path");
		state$winsxs_uri = original_URI;
		}

	state$exploit_path = quote_prefix || code_injection_path || winsxs_path || pragma_close || directive;
	if ( state$exploit_path || suspicious_path )
		{
		local classes: vector of string = vector();
		if ( runs_command )
			classes += "command execution";
		if ( reads_file )
			classes += "file read";
		if ( uses_key )
			classes += "key use";
		if ( steals_key )
			classes += "key theft";
		if ( lists_processes )
			classes += "process listing";
		if ( takes_input )
			classes += "out-of-band input";
		if ( evades_separator )
			classes += "separator evasion";
		if ( |classes| == 0 && sets_marker )
			classes += "marker only";
		state$capability = join_string_vec(classes, ", ");
		}

	if ( method == "GET" &&
	     /\/o_[[:alnum:]_-]{6}\.txt(\?|$)/ in lower_uri )
		nemesiis_add(state, NemesIIS_Output_File_GET, "temporary output file read");

	# The cookieless rewrite moves part of the query into the path; the exploit sends a run of
	# backslash traversals straight after the query delimiter for it to carry.
	if ( /\?(\\|%5c)*((\.|%2e)(\.|%2e)(\\|%5c)){3,}/ in lower_uri )
		nemesiis_add(state, NemesIIS_Suspicious_Path, "backslash traversal chain after the query delimiter");

	if ( |original_URI| >= 250 && |original_URI| <= 298 &&
	     /^\/[[:alnum:]_.~%-]{250,298}$/ in original_URI )
		nemesiis_add(state, NemesIIS_Padding_URI, "padding-only URI");
	}

event http_reply(c: connection, version: string, code: count, reason: string)
	{
	if ( c?$http_state && c$http_state$current_response in c$http_state$pending &&
	     c$http_state$pending[c$http_state$current_response]?$nemesiis )
		c$http_state$pending[c$http_state$current_response]$nemesiis$reply_time = network_time();
	}

event http_header(c: connection, is_orig: bool, name: string, value: string)
	{
	if ( ! is_orig )
		{
		local marker = "";
		if ( name == "X-VULTRIGGERED" )
			marker = "response header X-VulTriggered";
		else if ( name == "X-MARKER" && /^(hackedhacked|pwned)$/ in to_lower(strip(value)) )
			marker = cat("response header X-Marker: ", to_lower(strip(value)));
		else if ( name == "X-NEMESIIS" )
			marker = "response header X-NemesIIS (public proof of concept)";
		if ( marker != "" && nemesiis_response_state(c) )
			nemesiis_response_marker(c$http_state$pending[c$http_state$current_response], marker);
		return;
		}

	if ( ! nemesiis_request_state(c) )
		return;
	local info = c$http_state$pending[c$http_state$current_request];
	local state = info$nemesiis;

	if ( name == "X-VULTRIGGERED" ||
	     (name == "X-MARKER" && to_lower(value) == "hackedhacked") )
		nemesiis_add(state, NemesIIS_Marker_Header, name);
	else if ( name == "USER-AGENT" && to_lower(strip(value)) == poc_user_agent )
		nemesiis_add(state, NemesIIS_Marker_Header, "User-Agent of the public proof of concept");
	else if ( name == "CONTENT-TYPE" )
		state$content_type = to_lower(strip(split_string1(value, /;/)[0]));
	else if ( name == "X-CMD" && state$exploit_path )
		nemesiis_add(state, NemesIIS_Input_Header, "command carried in request header X-Cmd (value not logged)");
	else if ( name == "X-PATH" && state$exploit_path )
		nemesiis_add(state, NemesIIS_Input_Header, "file path carried in request header X-Path (value not logged)");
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
	if ( ! is_orig )
		{
		if ( ! nemesiis_response_state(c) )
			return;
		local response = c$http_state$pending[c$http_state$current_response];
		local seen = response$nemesiis;
		local limit = seen$exploit_path ? max_response_bytes : nemesiis_response_marker_bytes;
		if ( seen$response_marker || |seen$response_head| >= limit )
			return;

		seen$response_head = cat(seen$response_head, sub_bytes(data, 1, limit - |seen$response_head|));
		if ( /^NEMESIIS-RCE:/ in seen$response_head )
			nemesiis_response_marker(response, "response body begins NEMESIIS-RCE:");
		else if ( seen$exploit_path && |seen$response_head| >= nemesiis_response_marker_bytes &&
		          /RCE:/ in seen$response_head )
			nemesiis_response_marker(response, "response body contains RCE: after an exploit path");
		return;
		}

	if ( ! nemesiis_request_state(c) )
		return;
	local state = c$http_state$pending[c$http_state$current_request]$nemesiis;
	local sample = cat(state$body_tail, data);
	local lower = normalize_vb_whitespace(to_lower(sample));

	if ( /shared sub new/ in lower &&
	     /httpcontext\.current\.response/ in lower )
		nemesiis_add(state, NemesIIS_Payload_Body, "VB.NET HttpContext response payload");
	else if ( /sub r\(__ctrl\) #const p=1 #endif/ in lower )
		nemesiis_add(state, NemesIIS_Payload_Body, "reported VB.NET exploit tail");
	else if ( /nemesiis-r(ce)?[:][^[:space:]]*/ in lower )
		nemesiis_add(state, NemesIIS_Payload_Body, "NEMESIIS-R marker");
	else if ( /cmd\.exe \/c/ in lower &&
		  /c:\\windows\\temp\\o_[[:alnum:]_-]+\.txt/ in lower )
		nemesiis_add(state, NemesIIS_Payload_Body, "temporary output command");

	state$body_tail = |sample| > 512 ? sub_bytes(sample, |sample|-511, 512) : sample;
	}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
	{
	if ( is_orig || ! c?$http_state || c$http_state$current_response !in c$http_state$pending )
		return;

	local info = c$http_state$pending[c$http_state$current_response];
	if ( info?$status_code && info$status_code >= 100 && info$status_code < 200 )
		return;
	nemesiis_emit(info, T);
	}

event connection_state_remove(c: connection)
	{
	if ( ! c?$http_state )
		return;
	for ( request, info in c$http_state$pending )
		nemesiis_emit(info, F);
	}

# Covers transactions the HTTP analyzer flushes early when too many are pending.
event HTTP::log_http(rec: HTTP::Info)
	{
	nemesiis_emit(rec, F);
	}
