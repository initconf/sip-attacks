# @TEST-DOC: The package parses on its own, also from a directory of another name (as after zkg install) and together with the optional drop policy, and works in bare mode.
#
# @TEST-EXEC: zeek --parse-only $PACKAGE
# @TEST-EXEC: zeek -b --parse-only $PACKAGE $PACKAGE/notice-policy.zeek
# @TEST-EXEC: cp -r $PACKAGE installed-under-another-name
# @TEST-EXEC: zeek --parse-only ./installed-under-another-name
# @TEST-EXEC: zeek -b -C -r $TRACES/sip-attacks.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: test "$(grep -vc '^#' notice.log)" = "2"
