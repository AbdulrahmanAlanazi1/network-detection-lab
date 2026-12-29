# Web beaconing, T1071.001 Web Protocols (ATT&CK v20.2).
#
# Malware often checks in with its server on a timer. This script remembers when
# one computer sent web requests to another, and measures the gaps between them.
# People leave uneven gaps. Timers leave even ones.

module LabBeacon;

export {
	redef enum Notice::Type += { Regular_Requests };

	## How long a request is remembered.
	const window = 10min &redef;

	## How many gaps are needed before deciding.
	const min_gaps = 6 &redef;

	## Shorter average gaps, in seconds, are ignored: that is a page loading.
	const min_average = 1.0 &redef;

	## How uneven the gaps may be, as a share of the average gap.
	const max_unevenness = 0.1 &redef;
}

# For each pair (client, server): when each recent request was sent.
global requests: table[addr, addr] of vector of time &write_expire=window;

# Decide whether these gaps, in seconds, look like a timer.
function looks_like_beacon(gaps: vector of double): bool
	{
	if ( |gaps| < min_gaps )
		return F;

	# The average gap.
	local total = 0.0;
	for ( i, gap in gaps )
		total += gap;
	local average = total / |gaps|;
	if ( average < min_average )
		return F;

	# How far the gaps are from the average, on average.
	local distance = 0.0;
	for ( j, other in gaps )
		distance += |other - average|;
	local unevenness = distance / |gaps| / average;

	return unevenness <= max_unevenness;
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
	{
	local client = c$id$orig_h;
	local server = c$id$resp_h;

	if ( [client, server] !in requests )
		requests[client, server] = vector();

	# Forget requests that are too old, then add this one.
	local recent: vector of time = vector();
	for ( i, seen in requests[client, server] )
		if ( network_time() - seen < window )
			recent += seen;
	recent += network_time();
	requests[client, server] = recent;

	local gaps: vector of double = vector();
	for ( j, sent in recent )
		if ( j > 0 )
			gaps += interval_to_double(sent - recent[j - 1]);

	if ( looks_like_beacon(gaps) )
		NOTICE([$note=Regular_Requests,
		        $msg=fmt("%s sent %d evenly spaced web requests to %s", client, |recent|, server),
		        $src=client, $dst=server,
		        $identifier=cat(client, server),
		        $suppress_for=1min]);
	}
