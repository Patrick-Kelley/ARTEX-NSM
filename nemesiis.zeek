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
		NemesIIS_WinSxS_Burst
	};
}

type NemesIISBody: record {
	tail: string &default="";
};

redef record connection += { nemesiis_body: NemesIISBody &optional; };

global nemesiis_winsxs_uris: table[addr] of set[string] &create_expire=10min;

function nemesiis_notice(c: connection, note: Notice::Type, kind: string)
	{
	NOTICE([$note=note, $conn=c,
		$msg=fmt("Request showed a NemesIIS/CVE-2026-142748 network marker: %s", kind),
		$identifier=cat(c$id$orig_h, "/", c$id$resp_h, "/", kind)]);
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	local lower_uri = to_lower(original_URI);

	if ( /^\/:\x22,1\)/ in original_URI ||
	     /^\/:\xe2\x80\x9d,1\)/ in original_URI ||
	     /^\/:%22,1\)/ in lower_uri ||
	     /^\/:%e2%80%9d,1\)/ in lower_uri )
		nemesiis_notice(c, NemesIIS_Exploit_URI, "exploit quote prefix");

	if ( /\/\.\.\.\/\.\.\.\/\.\.\.\/windows\/winsxs\// in lower_uri &&
	     /aspnet_webadmin_b03f5f7f11d50a3a/ in lower_uri &&
	     /\/default\.aspx(\?|$)/ in lower_uri )
		{
		nemesiis_notice(c, NemesIIS_WinSxS_Path, "WinSxS ASP.NET webadmin path");
		if ( c$id$orig_h !in nemesiis_winsxs_uris )
			nemesiis_winsxs_uris[c$id$orig_h] = set();
		add nemesiis_winsxs_uris[c$id$orig_h][original_URI];
		if ( |nemesiis_winsxs_uris[c$id$orig_h]| >= 3 )
			nemesiis_notice(c, NemesIIS_WinSxS_Burst,
				"three distinct WinSxS exploit paths in ten minutes");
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
	if ( ! is_orig )
		return;

	if ( name == "X-VULTRIGGERED" ||
	     (name == "X-MARKER" && to_lower(value) == "hackedhacked") )
		nemesiis_notice(c, NemesIIS_Marker_Header, name);
	}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig )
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

