# @TEST-DOC: SIP_401_403_threshold can be redefined: at 9, the client with nine refused requests is reported too.
#
# @TEST-EXEC: zeek -C -r $TRACES/sip-attacks.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut id.orig_h note < notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out

redef SIP::SIP_401_403_threshold = 9;
