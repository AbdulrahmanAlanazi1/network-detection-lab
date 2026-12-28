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
}

# For each pair (client, server): when each recent request was sent.
global requests: table[addr, addr] of vector of time &write_expire=window;

# Decide whether these gaps, in seconds, look like a timer.
function looks_like_beacon(gaps: vector of double): bool
	{
	# TODO(me): write this function. When it is ready, delete this TODO block.
	# The tests in tests/rules/ then expect the script to work.
	#
	# What it must do
	#   - return T for a beacon that checks in every 20 seconds
	#   - return F for a program that sends reports at irregular times
	#
	# Hints
	#   1. Two or three even gaps can happen by chance. How many do you want
	#      before you decide? |gaps| is the number of gaps.
	#   2. Work out the average gap first. "for ( i, gap in gaps )" visits each one.
	#   3. Then measure how far the gaps are from the average. One simple way
	#      is the average distance; |x| gives the size of a number.
	#   4. Being 2 seconds off matters for a 5-second timer, but not for a
	#      10-minute one. What can you divide by to make that fair?
	#   5. A page that loads ten pictures at once also has even gaps, close to
	#      zero. Should very short gaps count?
	#   6. Put your limits next to "window" above, so that they have names.
	return F;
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
