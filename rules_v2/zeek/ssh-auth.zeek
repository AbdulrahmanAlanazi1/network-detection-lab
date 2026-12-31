# Slow and fast SSH password guessing using Zeek's auth_success estimate.
#
# T1110.001 Password Guessing (ATT&CK v20.2).
# Unlike rules/suricata/ssh.rules, which counts every SSH session in 60 seconds,
# this v2 script tracks SSH sessions where Zeek did not observe a successful
# authentication within a 10-minute window. Successful scheduled jobs stay
# silent while both fast and slow guessing trigger an alert.

module LabSSHAuth;

export {
	redef enum Notice::Type += { Repeated_Failures };

	## How long failed SSH sessions are remembered for a host pair.
	const window = 10min &redef;

	## Number of unauthenticated SSH sessions in window before alerting.
	const min_failures = 5 &redef;
}

global failures: table[addr, addr] of vector of time &write_expire=window;
global alerted: set[addr, addr] &write_expire=window;

event SSH::log_ssh(rec: SSH::Info)
	{
	local src = rec$id$orig_h;
	local dst = rec$id$resp_h;

	# Clear recent failures if a login succeeds for this pair.
	if ( rec?$auth_success && rec$auth_success )
		{
		delete failures[src, dst];
		return;
		}

	if ( [src, dst] !in failures )
		failures[src, dst] = vector();

	local cutoff = rec$ts - window;
	local recent: vector of time = vector();
	for ( _, ts in failures[src, dst] )
		if ( ts >= cutoff )
			recent += ts;
	recent += rec$ts;
	failures[src, dst] = recent;

	if ( |recent| >= min_failures && [src, dst] !in alerted )
		{
		add alerted[src, dst];
		NOTICE([
			$note=Repeated_Failures,
			$msg=fmt("%d SSH sessions without auth_success within %s", |recent|, window),
			$id=rec$id,
			$identifier=cat(src, dst)
		]);
		}
	}
