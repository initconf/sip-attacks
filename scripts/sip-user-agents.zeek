## Reports SIP scanners that give themselves away by name: sipvicious,
## friendly-scanner and similar strings in the From, To or User-Agent header.

@load ./sip-401-403.zeek

module SIP;

export
{

	redef enum Notice::Type += {
		## Not raised.
		SipviciousScan,
		## A From, To or User-Agent header matches SIP::malicious_sip.
		BadUserAgent,
                };

	global malicious_sip: pattern =  /VaxSIPUserAgent|sipvicious|[Ss][Ii][Pp][Vv][Ii][Cc][Ii][Oo][Uu][Ss]|friendly-scanner|nm@nm|nm2@nm2|[Nn][Mm][0-9]@[Nn][Mm][0-9]/ &redef ;

	## Sent to the node that counts: this client sent a scanner's header.
	global SIP::w_m_BadUserAgent: event(cid: conn_id);
	global sip_BadUserAgent: function(cid: conn_id );

}

# What this node has passed on recently: a scanner names itself in several
# headers of every request. An optimisation only.
global sent_bad_ua: set[addr] &create_expire=1 min;

event sip_header (c: connection, is_orig: bool, name: string, value: string)
{
	local src = c$id$orig_h ;

	# to avoid actions on spoofing  (for now) - since zeek reverses
        # directionality -

        if (src in Site::local_nets)
                return ;

	if (src in sip_scanners)
		return ;

	if ((name == "FROM"||name == "TO"||name == "USER-AGENT") && malicious_sip in value)
        {
		if ( Cluster::is_enabled() )
		{
			if ( src in sent_bad_ua )
				return;
			add sent_bad_ua[src];
		}

		# No-op without a cluster; the local event drives the standalone case.
		Cluster::publish_hrw(Cluster::proxy_pool, src, SIP::w_m_BadUserAgent, c$id);
		event SIP::w_m_BadUserAgent(c$id);
	}

}

function sip_BadUserAgent(cid: conn_id )
{
	local src = cid$orig_h;

	# Already counted or reported.
	if ( src in sip_scanners )
		return;

	sip_scanners[src] += 5;

	NOTICE([$note=SIP::BadUserAgent, $id=cid,
		$msg=fmt("Sipvicious Scan seen")]);

	sip_scanners[src]  += 5 ;

	# No-op without a cluster.
	Cluster::publish(Cluster::worker_topic, SIP::m_w_add_sip_scanner, src);
}

event SIP::w_m_BadUserAgent(cid: conn_id)
{
	if ( ! is_authoritative() )
		return;

        sip_BadUserAgent(cid);
}

@if ( Cluster::is_enabled() )
# Which proxy owns a client changes when proxies come and go.
event Cluster::node_up(name: string, id: string)
{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		clear_table(sent_bad_ua);
}

event Cluster::node_down(name: string, id: string)
{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		clear_table(sent_bad_ua);
}
@endif
