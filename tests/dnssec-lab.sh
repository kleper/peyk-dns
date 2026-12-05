#!/bin/sh
# A signed DNS tree on loopback for DNSSEC validation tests: a root signed
# with ECDSA P-256, TLDs and children signed with RSA/SHA-256 (separate KSK
# and ZSK), ECDSA P-384 and Ed25519, NSEC and NSEC3 (with and without
# opt-out), unsigned delegations, and zones broken on purpose, plus a
# scripted server (127.0.0.29) that strips signatures like an attacker. Every zone
# is served by NSD on 127.0.0.21-28, port 25300; Peyk listens on
# 127.0.0.1:25399 with the lab's root key as its trust anchor.
#
# usage: tests/dnssec-lab.sh /path/to/peyk /scratch/dir
# needs: nsd, ldns-keygen, ldns-key2ds, ldns-signzone (ldnsutils)
set -e
PEYK=$1; T=$2
HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$T"; mkdir -p "$T"; cd "$T"
SOA='1 3600 900 604800 300'
NOW=$(date -u +%s)
INC=$((NOW - 86400)); EXP=$((NOW + 30 * 86400))

key() { # zone algorithm [ksk] -> key base name
  if [ "$3" = ksk ]; then ldns-keygen -a "$2" -k "$1"; else ldns-keygen -a "$2" "$1"; fi
}
ds() { ldns-key2ds -n -2 "$1.key"; }
sign() { # zonefile out [ldns-signzone options] keys...
  z=$1; out=$2; shift 2
  ldns-signzone -i $INC -e $EXP -f "$out" "$z" "$@" >/dev/null
}

# ---- leaves -------------------------------------------------------------
mkdir s24 s25 s26 s27 s28 s22 s23 s21
cat > sec.test.zone <<Z
\$TTL 3600
sec.test. SOA ns.sec.test. h.sec.test. $SOA
sec.test. NS ns.sec.test.
ns.sec.test. A 127.0.0.24
www.sec.test. A 192.0.2.10
txt.sec.test. TXT "hello from a P-384 zone"
Z
SEC=$(key sec.test ECDSAP384SHA384 ksk)
sign sec.test.zone s24/sec.test.zone $SEC

for z in unsig.test unsig.nsec3 uo.optout algo.test; do
  cat > s25/$z.zone <<Z
\$TTL 3600
$z. SOA ns.$z. h.$z. $SOA
$z. NS ns.$z.
ns.$z. A 127.0.0.25
www.$z. A 192.0.2.20
Z
done

# bogus.test: the parent's DS is for a key the zone does not use.
cat > bogus.test.zone <<Z
\$TTL 3600
bogus.test. SOA ns.bogus.test. h.bogus.test. $SOA
bogus.test. NS ns.bogus.test.
ns.bogus.test. A 127.0.0.26
www.bogus.test. A 192.0.2.60
Z
BOGUS_DS_KEY=$(key bogus.test ECDSAP256SHA256 ksk)
BOGUS_SIGN=$(key bogus.test ECDSAP256SHA256 ksk)
sign bogus.test.zone s26/bogus.test.zone $BOGUS_SIGN

# expired.test: signatures that ran out a week ago.
cat > expired.test.zone <<Z
\$TTL 3600
expired.test. SOA ns.expired.test. h.expired.test. $SOA
expired.test. NS ns.expired.test.
ns.expired.test. A 127.0.0.27
www.expired.test. A 192.0.2.70
Z
EXPK=$(key expired.test ECDSAP256SHA256 ksk)
ldns-signzone -i $((NOW - 30 * 86400)) -e $((NOW - 7 * 86400)) -f s27/expired.test.zone expired.test.zone $EXPK >/dev/null

cat > s28/insec.zone <<Z
\$TTL 3600
insec. SOA ns.insec. h.insec. $SOA
insec. NS ns.insec.
ns.insec. A 127.0.0.28
www.insec. A 192.0.2.50
Z

# ---- TLDs ---------------------------------------------------------------
# test.: RSA/SHA-256 with a KSK and a ZSK, NSEC.
cat > test.zone <<Z
\$TTL 3600
test. SOA ns.test. h.test. $SOA
test. NS ns.test.
ns.test. A 127.0.0.22
www.test. A 192.0.2.1
www.test. AAAA 2001:db8::1
alias.test. CNAME www.test.
*.wild.test. A 192.0.2.2
x.ent.test. A 192.0.2.3
tampered.test. A 192.0.2.4
mixed.test. CNAME www.insec.
dn.test. DNAME sec.test.
sec.test. NS ns.sec.test.
ns.sec.test. A 127.0.0.24
unsig.test. NS ns.unsig.test.
ns.unsig.test. A 127.0.0.25
algo.test. NS ns.algo.test.
ns.algo.test. A 127.0.0.25
algo.test. DS 12345 253 2 0000000000000000000000000000000000000000000000000000000000000001
bogus.test. NS ns.bogus.test.
ns.bogus.test. A 127.0.0.26
expired.test. NS ns.expired.test.
ns.expired.test. A 127.0.0.27
strip.test. NS ns.strip.test.
ns.strip.test. A 127.0.0.29
Z
ds $SEC >> test.zone
ds $BOGUS_DS_KEY >> test.zone
ds $EXPK >> test.zone
STRIPK=$(key strip.test ECDSAP256SHA256 ksk)
ds $STRIPK >> test.zone
cat > strip.test.zone <<Z
\$TTL 3600
strip.test. SOA ns.strip.test. h.strip.test. $SOA
strip.test. NS ns.strip.test.
ns.strip.test. A 127.0.0.29
www.strip.test. A 192.0.2.80
Z
sign strip.test.zone strip.test.signed $STRIPK
TK=$(key test RSASHA256 ksk); TZ=$(key test RSASHA256)
sign test.zone s22/test.zone $TK $TZ
# Change one record after signing: its signature no longer matches.
sed -i 's/^\(tampered\.test\.[[:space:]].*A[[:space:]]*\)192\.0\.2\.4$/\1192.0.2.99/' s22/test.zone
grep -q '192.0.2.99' s22/test.zone

# nsec3.: Ed25519, NSEC3 without opt-out.
cat > nsec3.zone <<Z
\$TTL 3600
nsec3. SOA ns.nsec3. h.nsec3. $SOA
nsec3. NS ns.nsec3.
ns.nsec3. A 127.0.0.23
www.nsec3. A 192.0.2.31
*.wild.nsec3. A 192.0.2.32
x.ent.nsec3. A 192.0.2.33
unsig.nsec3. NS ns.unsig.nsec3.
ns.unsig.nsec3. A 127.0.0.25
Z
N3=$(key nsec3 ED25519 ksk)
sign nsec3.zone s23/nsec3.zone -n -t 0 $N3

# optout.: ECDSA P-256, NSEC3 with opt-out.
cat > optout.zone <<Z
\$TTL 3600
optout. SOA ns.optout. h.optout. $SOA
optout. NS ns.optout.
ns.optout. A 127.0.0.23
www.optout. A 192.0.2.41
uo.optout. NS ns.uo.optout.
ns.uo.optout. A 127.0.0.25
Z
OO=$(key optout ECDSAP256SHA256 ksk)
sign optout.zone s23/optout.zone -n -p -t 0 $OO

# iter.: NSEC3 with 200 iterations, more than RFC 9276 says is worth it.
cat > iter.zone <<Z
\$TTL 3600
iter. SOA ns.iter. h.iter. $SOA
iter. NS ns.iter.
ns.iter. A 127.0.0.23
www.iter. A 192.0.2.42
Z
IT=$(key iter ECDSAP256SHA256 ksk)
sign iter.zone s23/iter.zone -n -t 200 $IT

# ---- root ---------------------------------------------------------------
cat > root.zone <<Z
\$TTL 3600
. SOA a.root. h.root. $SOA
. NS a.root.
a.root. A 127.0.0.21
test. NS ns.test.
ns.test. A 127.0.0.22
nsec3. NS ns.nsec3.
ns.nsec3. A 127.0.0.23
optout. NS ns.optout.
ns.optout. A 127.0.0.23
insec. NS ns.insec.
ns.insec. A 127.0.0.28
iter. NS ns.iter.
ns.iter. A 127.0.0.23
Z
ds $TK >> root.zone
ds $IT >> root.zone
ds $N3 >> root.zone
ds $OO >> root.zone
RK=$(key . ECDSAP256SHA256 ksk)
sign root.zone s21/root.zone -o . $RK
ds $RK > anchor.ds

# ---- servers ------------------------------------------------------------
: > pids
for n in 21 22 23 24 25 26 27 28; do
  d=$T/s$n
  {
    printf 'server:\n  ip-address: 127.0.0.%s@25300\n  zonesdir: "%s"\n  zonelistfile: "%s/zone.list"\n' $n "$d" "$d"
    printf '  xfrdfile: "%s/xfrd.state"\n  pidfile: "%s/nsd.pid"\n  database: ""\n  username: ""\n  chroot: ""\n  verbosity: 1\n' "$d" "$d"
    printf 'remote-control:\n  control-enable: no\n'
    for f in "$d"/*.zone; do
      z=$(basename "$f" .zone); [ "$z" = root ] && z=.
      printf 'zone:\n  name: "%s"\n  zonefile: "%s"\n' "$z" "$f"
    done
  } > "$d/nsd.conf"
  nsd -d -c "$d/nsd.conf" > "$d/nsd.log" 2>&1 & echo $! >> pids
done
python3 "$HERE/dnssec_bad.py" "$T/strip.test.signed" > bad.log 2>&1 & echo $! >> pids
printf '# Peyk settings for the DNSSEC lab\nallow 127.0.0.1/32\n' > peyk.conf
"$PEYK" -config "$T/peyk.conf" -listen 127.0.0.1:25399 -root 127.0.0.21 -port 25300 -4 \
  -dnssec validate -trust-anchor "$T/anchor.ds" > peyk.log 2>&1 & echo $! > peyk.pid
cat peyk.pid >> pids
sleep 1.5
