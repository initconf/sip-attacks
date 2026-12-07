## Detects SIP password guessing and scanning: counts, per client, the
## requests that are refused (401, 403, 487, 503) and raises
## SIP::Code_401_403 when a client reaches SIP::SIP_401_403_threshold.
##
## On a cluster every worker sends what it sees for a client to one proxy,
## chosen by the client's address (Cluster::publish_hrw). The proxy counts
## and raises the notice, then tells the workers that the client is known,
## so that they stop sending.

@load base/frameworks/notice
@load base/frameworks/cluster
@load base/protocols/sip
@load base/utils/site

module SIP;

export
{

	## Client -> score. A client with a score of SIP_401_403_threshold or
	## more is a known scanner. On a cluster the proxies hold the counts;
	## on workers the table only lists known scanners.
	global sip_scanners: table[addr] of count &redef &write_expire=30 mins &default=0 ;

	redef enum Notice::Type += {
		## Not raised.
                SIP_403_Forbidden,
		## Not raised.
                SIP_401_Unauthorized,
		## A client had SIP_401_403_threshold requests refused.
		Code_401_403,
                };


	global sip_block_codes: set[count] = { 403, 401, 487, 503 } ;
	global sip_block_reason: pattern = /Forbidden|Unauthorized|Request Terminated|Temporarily Unavailable/ ;

	## Sent to the workers: this client is a known scanner.
	global SIP::m_w_add_sip_scanner: event(ip: addr);
	## Sent to the node that counts: a request of this client was refused.
	global SIP::w_m_new_sip_scanner: event(cid: conn_id);
	global sip_401_403: function(cid:conn_id);

	## Refused requests after which a client is reported.
	global SIP_401_403_threshold = 10 &redef ;

	## The counts are kept by a proxy on a cluster and by the single process otherwise.
	global is_authoritative: function(): bool;
}

function is_authoritative(): bool
{
	return ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::PROXY;
}

### runs on workers to update the sip_scanners table
### so that we don't have to process already flagged scanners

event SIP::m_w_add_sip_scanner(ip: addr)
{
	if ( ! Cluster::is_enabled() || Cluster::local_node_type() != Cluster::WORKER )
		return;

	if (ip !in sip_scanners)
		sip_scanners[ip] += SIP_401_403_threshold ;
}

event SIP::w_m_new_sip_scanner(cid: conn_id)
{
	if ( ! is_authoritative() )
		return;

	sip_401_403(cid);
}

function sip_401_403 (cid: conn_id)
{
	local src = cid$orig_h ;

	# to avoid actions on spoofing  (for now) - since zeek reverses
	# directionality -

	if (src in Site::local_nets)
		return ;


	if (src in sip_scanners && |sip_scanners[src]| >=SIP_401_403_threshold)
		return ;

	if (src !in sip_scanners)
       		sip_scanners[src] += 0  ;

	sip_scanners[src] += 1  ;

       if (sip_scanners[src] >= SIP_401_403_threshold)
       {
		NOTICE([$note=SIP::Code_401_403,
               		$id=cid,
			$msg=fmt("SIP bruteforce: 401-403 Forbidden")]);

		# No-op without a cluster.
		Cluster::publish(Cluster::worker_topic, SIP::m_w_add_sip_scanner, cid$orig_h);
        }

}

event sip_reply (c: connection , version: string , code: count , reason: string )
{
	local src=c$id$orig_h ;

	if (src in sip_scanners && |sip_scanners[src]| >= SIP_401_403_threshold )
		return ;

	if (code in sip_block_codes && sip_block_reason in reason )
	{
		# No-op without a cluster; the local event drives the standalone case.
		Cluster::publish_hrw(Cluster::proxy_pool, src, SIP::w_m_new_sip_scanner, c$id);
		event SIP::w_m_new_sip_scanner(c$id);
	}

}
