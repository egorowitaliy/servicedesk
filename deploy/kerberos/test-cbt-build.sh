#!/bin/sh
# Runs only in the isolated native image build stage. No AD or real keytabs.
set -eu
prefix=/opt/servicedesk-krb5
export LD_LIBRARY_PATH="$prefix/lib"
export PATH="$prefix/bin:$prefix/sbin:$PATH"
umask 077
d=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; rm -rf "$d"' EXIT
export KRB5_CONFIG="$d/krb5.conf" KRB5_KDC_PROFILE="$d/kdc.conf" KRB5CCNAME="FILE:$d/ccache" KRB5RCACHEDIR="$d" KRB5RCACHENAME=dfl:
cat > "$KRB5_CONFIG" <<CONF
[libdefaults]
 default_realm = CBT.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 rdns = false
[realms]
 CBT.TEST = {
  kdc = 127.0.0.1:61088
 }
CONF
cat > "$KRB5_KDC_PROFILE" <<CONF
[kdcdefaults]
 kdc_listen = 127.0.0.1:61088
 kdc_tcp_listen = 127.0.0.1:61088
[realms]
 CBT.TEST = {
  database_name = $d/principal
  key_stash_file = $d/stash
  acl_file = $d/acl
 }
CONF
kdb5_util create -s -P fixture-only -r CBT.TEST
kadmin.local -r CBT.TEST -q "addprinc -randkey user"
kadmin.local -r CBT.TEST -q "ktadd -k $d/client.keytab user"
kadmin.local -r CBT.TEST -q "addprinc -randkey HTTP/pilot.test"
kadmin.local -r CBT.TEST -q "ktadd -k $d/service.keytab HTTP/pilot.test"
krb5kdc -n -r CBT.TEST > "$d/kdc.log" 2>&1 &
pid=$!
i=0
while ! kinit -k -t "$d/client.keytab" user@CBT.TEST 2>"$d/kinit.err"; do
 i=$((i+1)); if [ "$i" -ge 5 ]; then cat "$d/kdc.log" "$d/kinit.err"; exit 1; fi
 sleep 1
done
/tmp/cbt-test HTTP/pilot.test@CBT.TEST "FILE:$d/service.keytab"
good=$(printf '%064d' 0 | tr 0 a)
wrong=$(printf '%064d' 0 | tr 0 b)
for mech in krb5 spnego; do
 for mode in good wrong missing; do
  case "$mode" in
   good) /tmp/gss-check "issue-$mech" HTTP/pilot.test@CBT.TEST "FILE:$d/service.keytab" "$good" > "$d/token" ;;
   wrong) /tmp/gss-check "issue-$mech" HTTP/pilot.test@CBT.TEST "FILE:$d/service.keytab" "$wrong" > "$d/token" ;;
   missing) /tmp/gss-check "issue-$mech" HTTP/pilot.test@CBT.TEST "FILE:$d/service.keytab" > "$d/token" ;;
  esac
  rc=0
  /tmp/gss-check accept HTTP/pilot.test@CBT.TEST "FILE:$d/service.keytab" "$good" < "$d/token" > "$d/out" 2> "$d/err" || rc=$?
  test "$rc" = 1 && test ! -s "$d/out"
  case "$mode" in
   good) grep -Fx 'accept: authenticated PAC SID/time unavailable' "$d/err" ;;
   wrong|missing) grep -E '^accept: (GSS major=|channel binding required)' "$d/err" ;;
  esac
  printf 'PASS: production helper %s %s (fixture KDC has no AD PAC)\n' "$mech" "$mode"
 done
done
