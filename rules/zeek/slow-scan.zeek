# Slow port scan, T1046 Network Service Discovery (ATT&CK v20.2).
#
# A fast scan is easy to count. A slow one leaves long gaps between ports, so
# this script remembers, for each pair of computers, which ports refused or
# ignored a connection during the last ten minutes.

module LabScan;

export {
	redef enum Notice::Type += { Slow_Scan };

	## How long a failed connection is remembered.
	const window = 10min &redef;

	## How many different ports must fail before it counts as a scan.
	const min_ports = 10 &redef;
}

# For each pair (client, server): the port, and when it last failed.
global failures: table[addr, addr] of table[port] of time &write_expire=window;

function add_failure(c: connection)
	{
	local client = c$id$orig_h;
	local server = c$id$resp_h;

	if ( [client, server] !in failures )
		failures[client, server] = table();

	# Forget ports that failed too long ago.
	local recent: table[port] of time = table();
	for ( p, seen in failures[client, server] )
		if ( network_time() - seen < window )
			recent[p] = seen;

	recent[c$id$resp_p] = network_time();
	failures[client, server] = recent;

	if ( |recent| >= min_ports )
		NOTICE([$note=Slow_Scan,
		        $msg=fmt("%s failed to connect to %d ports on %s", client, |recent|, server),
		        $src=client, $dst=server,
		        $identifier=cat(client, server),
		        $suppress_for=1min]);
	}

# The server answered "nothing is listening on this port".
event connection_rejected(c: connection)
	{
	add_failure(c);
	}

# The server did not answer at all.
event connection_attempt(c: connection)
	{
	add_failure(c);
	}
