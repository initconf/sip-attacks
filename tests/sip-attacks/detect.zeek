# @TEST-DOC: Five clients: one with twelve refused requests is reported at the tenth; a scanner that names itself is reported once and not again for its refused requests; nine refusals, successful requests and a local client raise nothing.
#
# @TEST-EXEC: zeek -C -r $TRACES/sip-attacks.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h note msg < notice.log > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: test ! -s out
# @TEST-EXEC: test ! -f reporter.log
