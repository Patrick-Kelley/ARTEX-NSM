@load base/frameworks/notice
@load base/protocols/http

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
		NemesIIS_Inspection_Limit
	};
	const max_path_bytes: count = 32768 &redef;
	const max_decode_passes: count = 4 &redef;
	const max_requests_per_connection: count = 3 &redef;
}

type NemesIISBody: record {
	tail: string &default="";
};

type NemesIISBurst: record {
	uris: set[string];
	reported: bool &default=F;
};

redef record connection += {
	nemesiis_body: NemesIISBody &optional;
	nemesiis_requests: count &default=0;
	nemesiis_skip_request: bool &default=F;
};

global nemesiis_winsxs_uris: table[addr, addr] of NemesIISBurst &create_expire=10min;

function nemesiis_notice(c: connection, note: Notice::Type, kind: string)
	{
	NOTICE([$note=note, $conn=c,
		$msg=fmt("HTTP request %d showed a NemesIIS/CVE-2026-142748 network marker: %s",
		         c$nemesiis_requests, kind),
		$identifier=cat(c$uid, "/", c$id$orig_h, "/", c$id$resp_h, "/",
		                c$nemesiis_requests, "/", kind)]);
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

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	if ( c$nemesiis_requests >= max_requests_per_connection )
		{
		c$nemesiis_skip_request = T;
		return;
		}
	c$nemesiis_skip_request = F;
	++c$nemesiis_requests;

	local uri_parts = split_string1(original_URI, /\?/);
	local path = uri_parts[0];
	if ( |path| > max_path_bytes )
		{
		nemesiis_notice(c, NemesIIS_Inspection_Limit, "request path exceeds configured inspection limit");
		return;
		}

	local suspicious_path = F;
	local code_injection_path = F;
	local cookieless_traversal = F;
	local decode_limited = F;
	local lower_uri = to_lower(original_URI);
	local lower_path = to_lower(path);
	local current_path = lower_path;

	local pass: count = 0;
	while ( pass <= max_decode_passes )
		{
		local has_dot_traversal = /(^|[\/\\])((\.|%2e)){3,}([\/\\]|%2f|%5c)/ in current_path;
		local has_unicode_quote = /(\xe2\x80\x9c|\xe2\x80\x9d|\xef\xbc\x82|%e2%80%9[cd]|%ef%bc%82|%u201[cd]|%uff02)/ in current_path;
		local has_unicode_line_separator = /(\xe2\x80\xa8|\xe2\x80\xa9|%e2%80%a[89]|%u202[89])/ in current_path;
		local has_vb_source = /(shared[[:space:]]+sub[[:space:]]+new|#end[[:space:]]+externalsource|%23end([+[:space:]]|%20)+externalsource)/ in current_path;

		if ( has_dot_traversal && has_unicode_quote )
			{
			suspicious_path = T;
			if ( has_unicode_line_separator && has_vb_source )
				code_injection_path = T;
			}

		if ( /\?/ in original_URI && has_cookieless_token_traversal(current_path) )
			cookieless_traversal = T;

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
		nemesiis_notice(c, NemesIIS_Code_Injection_Path, "traversal, Unicode quote and line separator with VB.NET source");
	else if ( suspicious_path )
		nemesiis_notice(c, NemesIIS_Suspicious_Path, "traversal with Unicode quote");

	if ( cookieless_traversal )
		nemesiis_notice(c, NemesIIS_Cookieless_Traversal, "cookieless token followed by traversal before query");
	if ( decode_limited )
		nemesiis_notice(c, NemesIIS_Inspection_Limit, "URI decoding depth exceeds configured inspection limit");

	if ( /^\/:\x22,1\)/ in original_URI ||
	     /^\/:\xe2\x80\x9d,1\)/ in original_URI ||
	     /^\/:%22,1\)/ in lower_uri ||
	     /^\/:%e2%80%9d,1\)/ in lower_uri )
		nemesiis_notice(c, NemesIIS_Exploit_URI, "exploit quote prefix");

	if ( /\/\.\.\.\/\.\.\.\/\.\.\.\/windows\/winsxs\// in current_path &&
	     /aspnet_webadmin_b03f5f7f11d50a3a/ in current_path &&
	     /\/default\.aspx/ in current_path )
		{
		nemesiis_notice(c, NemesIIS_WinSxS_Path, "WinSxS ASP.NET webadmin path");
		if ( [c$id$orig_h, c$id$resp_h] !in nemesiis_winsxs_uris )
			{
			local uris: set[string] = set();
			nemesiis_winsxs_uris[c$id$orig_h, c$id$resp_h] = [$uris=uris];
			}
		local burst = nemesiis_winsxs_uris[c$id$orig_h, c$id$resp_h];
		if ( |burst$uris| < 3 )
			add burst$uris[original_URI];
		if ( |burst$uris| == 3 && ! burst$reported )
			{
			burst$reported = T;
			nemesiis_notice(c, NemesIIS_WinSxS_Burst,
				"three distinct WinSxS exploit paths in ten minutes");
			}
		}

	if ( /\/x\(a\)\// in lower_uri )
		nemesiis_notice(c, NemesIIS_Exploit_URI, "cookieless ASP.NET prefix");

	if ( method == "GET" &&
	     /\/o_[[:alnum:]_-]{6}\.txt(\?|$)/ in lower_uri )
		nemesiis_notice(c, NemesIIS_Output_File_GET, "temporary output file read");

	if ( |original_URI| >= 250 && |original_URI| <= 298 &&
	     /^\/[[:alnum:]_.~%-]{250,298}$/ in original_URI )
		nemesiis_notice(c, NemesIIS_Padding_URI, "padding-only URI");
	}

event http_header(c: connection, is_orig: bool, name: string, value: string)
	{
	if ( ! is_orig || c$nemesiis_skip_request )
		return;

	if ( name == "X-VULTRIGGERED" ||
	     (name == "X-MARKER" && to_lower(value) == "hackedhacked") )
		nemesiis_notice(c, NemesIIS_Marker_Header, name);
	}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig || c$nemesiis_skip_request )
		return;

	if ( ! c?$nemesiis_body )
		c$nemesiis_body = NemesIISBody();
	local body = c$nemesiis_body;
	local sample = cat(body$tail, data);
	local lower = to_lower(sample);

	if ( /shared[[:space:]]+sub[[:space:]]+new/ in lower &&
	     /httpcontext\.current\.response/ in lower )
		nemesiis_notice(c, NemesIIS_Payload_Body, "VB.NET HttpContext response payload");
	else if ( /sub[[:space:]]+r\(__ctrl\)[[:space:]]+#const[[:space:]]+p=1[[:space:]]+#endif/ in lower )
		nemesiis_notice(c, NemesIIS_Payload_Body, "reported VB.NET exploit tail");
	else if ( /nemesiis-r(ce)?[:][^[:space:]]*/ in lower )
		nemesiis_notice(c, NemesIIS_Payload_Body, "NEMESIIS-R marker");
	else if ( /cmd\.exe[[:space:]]+\/c/ in lower &&
		  /c:\\windows\\temp\\o_[[:alnum:]_-]+\.txt/ in lower )
		nemesiis_notice(c, NemesIIS_Payload_Body, "temporary output command");

	body$tail = |sample| > 512 ? sub_bytes(sample, |sample|-511, 512) : sample;
	}

event http_end_entity(c: connection, is_orig: bool)
	{
	if ( is_orig && c?$nemesiis_body )
		delete c$nemesiis_body;
	}

