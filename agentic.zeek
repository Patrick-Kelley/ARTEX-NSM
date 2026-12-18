@load base/frameworks/notice
@load base/protocols/http

module LocalNSM;

export {
	redef enum Notice::Type += {
		## A User-Agent containing "artex" (FBI PSA 261205). Overlaps the reported identifiers in campaign-http.zeek.
		Agentic_Client_Name,
		## The placeholder value Unit 42 saw ARTEX-driven tooling submit, in the URI, a header or the request body.
		Agentic_Canary_Input,
		## A request for a path listed in decoy_paths.
		Decoy_Path_Hit
	};
	## Paths that no legitimate client requests, such as links planted in pages but never shown to users.
	## Compared without case or query string. An entry ending in "*" matches every path that starts with it.
	## Empty by default, so nothing is reported until a site lists its own decoys.
	const decoy_paths: set[string] = {} &redef;
	## Placeholder values that Unit 42 reported. Only values specific enough to alert on are listed.
	const canary_inputs = /deadbeefdeadbeefdeadbeef12/ &redef;
}

type CanaryTail: record {
	tail: string &default="";
	seen: bool &default=F;
};
redef record connection += { agentic_canary: CanaryTail &optional; };

global decoy_exact: set[string];
global decoy_prefixes: set[string];

event zeek_init()
	{
	for ( entry in decoy_paths )
		{
		local path = to_lower(entry);
		if ( |path| > 1 && sub_bytes(path, |path|, 1) == "*" )
			add decoy_prefixes[sub_bytes(path, 1, |path| - 1)];
		else
			add decoy_exact[path];
		}
	}

function agentic_notice(c: connection, note: Notice::Type, kind: string, msg: string)
	{
	NOTICE([$note=note, $sub=kind, $conn=c, $msg=msg,
	        $identifier=cat(c$uid, "/", c$id$orig_h, "/", c$id$resp_h, "/", kind)]);
	}

function decoy_match(path: string): bool
	{
	if ( path in decoy_exact )
		return T;
	for ( prefix in decoy_prefixes )
		if ( starts_with(path, prefix) )
			return T;
	return F;
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	if ( canary_inputs in to_lower(original_URI) )
		agentic_notice(c, Agentic_Canary_Input, "canary input in URI", "Request carried a canary value reported in ARTEX-driven activity");
	if ( |decoy_exact| + |decoy_prefixes| == 0 )
		return;
	local path = to_lower(split_string1(unescaped_URI, /\?/)[0]);
	if ( decoy_match(path) )
		agentic_notice(c, Decoy_Path_Hit, path, fmt("Request for decoy path %s, which no legitimate client requests", path));
	}

event http_header(c: connection, is_orig: bool, name: string, value: string)
	{
	if ( ! is_orig )
		return;
	local lower = to_lower(value);
	if ( name == "USER-AGENT" && /artex/ in lower )
		agentic_notice(c, Agentic_Client_Name, "artex in User-Agent", "User-Agent names ARTEX");
	if ( canary_inputs in lower )
		agentic_notice(c, Agentic_Canary_Input, "canary input in header", "Request header carried a canary value reported in ARTEX-driven activity");
	}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig )
		return;
	if ( ! c?$agentic_canary )
		c$agentic_canary = CanaryTail();
	local state = c$agentic_canary;
	if ( state$seen )
		return;
	# Keep the end of the previous chunk so a value split across chunks is still found.
	local sample = to_lower(cat(state$tail, data));
	if ( canary_inputs in sample )
		{
		state$seen = T;
		agentic_notice(c, Agentic_Canary_Input, "canary input in body", "Request body carried a canary value reported in ARTEX-driven activity");
		return;
		}
	state$tail = |sample| > 32 ? sub_bytes(sample, |sample| - 31, 32) : sample;
	}

event http_end_entity(c: connection, is_orig: bool)
	{
	if ( is_orig && c?$agentic_canary )
		delete c$agentic_canary;
	}
