# Data hidden in DNS names (ATT&CK v20.2): T1048.003 Exfiltration Over
# Unencrypted Non-C2 Protocol, with T1071.004 DNS as a related technique.
#
# To carry data out, every name must be new, because a repeated name carries
# nothing. So this script adds up the length of the different names that one
# computer looks up under one domain during the last five minutes.

module LabDNS;

export {
	redef enum Notice::Type += { High_Volume };

	## How long a name is remembered.
	const window = 5min &redef;

	## How many characters of different names count as a possible data transfer.
	const min_characters = 500 &redef;
}

# For each pair (client, domain): the part before the domain, and when it was
# last looked up.
global names: table[addr, string] of table[string] of time &write_expire=window;

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	# Split "a.b.example.com" into the domain "example.com" and the rest, "a.b".
	# This is a simplification: for "example.co.uk" it takes "co.uk".
	local parts = split_string(query, /\./);
	if ( |parts| < 3 )
		return;
	local domain = parts[|parts| - 2] + "." + parts[|parts| - 1];
	local rest = query[0 : |query| - |domain| - 1];
	local client = c$id$orig_h;

	if ( [client, domain] !in names )
		names[client, domain] = table();

	# Forget old names, and add up the length of the others.
	local recent: table[string] of time = table();
	recent[rest] = network_time();
	for ( name, seen in names[client, domain] )
		if ( network_time() - seen < window && name !in recent )
			recent[name] = seen;
	names[client, domain] = recent;

	local characters = 0;
	for ( name in recent )
		characters += |name|;

	if ( characters >= min_characters )
		NOTICE([$note=High_Volume,
		        $msg=fmt("%s looked up %d different names under %s, %d characters in total",
		                 client, |recent|, domain, characters),
		        $src=client, $dst=c$id$resp_h,
		        $identifier=cat(client, domain),
		        $suppress_for=1min]);
	}
