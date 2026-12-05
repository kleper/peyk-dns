#!/bin/sh
# Builds a private DNS tree on loopback (root, com, net, leaf zones) out of
# Ferman DNS instances plus two misbehaving servers, then points Peyk at it.
# usage: tests/lab.sh /path/to/ferman /path/to/peyk /scratch/dir
set -e
FERMAN=$1; PEYK=$2; T=$3
HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$T"; mkdir -p "$T/root" "$T/com" "$T/net" "$T/ex" "$T/prov"
SOA='1 3600 900 604800 300'
cat > "$T/root/root.zone" <<Z
\$ORIGIN .
\$TTL 3600
@ SOA a.root. hostmaster.root. $SOA
@ NS a.root.
a.root. A 127.0.0.2
com. NS a.nic.com.
a.nic.com. A 127.0.0.3
net. NS a.nic.net.
a.nic.net. A 127.0.0.4
Z
cat > "$T/com/com.zone" <<Z
\$TTL 3600
@ SOA a.nic.com. h.nic.com. $SOA
@ NS a.nic
a.nic A 127.0.0.3
example NS ns2.example
example NS ns1.example
ns1.example A 127.0.0.5
ns2.example A 127.0.0.9
glueless NS ns.provider.net.
evil NS ns.evil
ns.evil A 127.0.0.7
nocase NS ns.nocase
ns.nocase A 127.0.0.8
spy NS ns.spy
ns.spy A 127.0.0.11
nxent NS ns.nxent
ns.nxent A 127.0.0.12
Z
cat > "$T/net/net.zone" <<Z
\$TTL 3600
@ SOA a.nic.net. h.nic.net. $SOA
@ NS a.nic
a.nic A 127.0.0.4
provider NS ns.provider
ns.provider A 127.0.0.6
Z
cat > "$T/ex/example.com.zone" <<Z
\$TTL 3600
@ SOA ns1 hostmaster $SOA
@ NS ns1
@ NS ns2
ns1 A 127.0.0.5
ns2 A 127.0.0.9
www 300 A 192.0.2.10
www 300 AAAA 2001:db8::10
alias CNAME www
ext CNAME host.glueless.com.
*.wild A 192.0.2.80
mx MX 10 www
sub NS ns.sub
ns.sub A 127.0.0.6
Z
i=0; while [ $i -lt 40 ]; do echo "big TXT \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx-$i\"" >> "$T/ex/example.com.zone"; i=$((i+1)); done
cat > "$T/prov/provider.net.zone" <<Z
@ SOA ns hostmaster $SOA
@ NS ns
ns A 127.0.0.6
Z
cat > "$T/prov/glueless.com.zone" <<Z
@ SOA ns.provider.net. hostmaster $SOA
@ NS ns.provider.net.
host A 192.0.2.55
Z
cat > "$T/prov/sub.example.com.zone" <<Z
@ SOA ns hostmaster $SOA
@ NS ns
ns A 127.0.0.6
deep A 192.0.2.66
short 2 A 192.0.2.97
pf 20 A 192.0.2.98
Z
# A private server the public tree knows nothing about, reached only
# through forward zones.
mkdir -p "$T/corp"
cat > "$T/corp/corp.internal.zone" <<Z
@ SOA ns hostmaster $SOA
@ NS ns
ns A 127.0.0.10
www A 10.1.2.3
web CNAME www.example.com.
Z
cat > "$T/corp/10.in-addr.arpa.zone" <<Z
@ SOA ns.corp.internal. hostmaster.corp.internal. $SOA
@ NS ns.corp.internal.
5.0.0 PTR host.corp.internal.
Z
: > "$T/pids"
n=2; for d in root com net ex prov; do
  "$FERMAN" -listen 127.0.0.$n:5300 -zones "$T/$d" -rrl 0 > "$T/$d.log" 2>&1 & echo $! >> "$T/pids"; echo $! > "$T/$d.pid"
  [ $d = net ] && n=5 || n=$((n+1))
done
"$FERMAN" -listen 127.0.0.10:5301 -zones "$T/corp" -rrl 0 > "$T/corp.log" 2>&1 & echo $! >> "$T/pids"
python3 "$HERE/badservers.py" > "$T/bad.log" 2>&1 & echo $! >> "$T/pids"
printf '# Peyk settings for the lab\nallow 127.0.0.1/32\nforward corp.internal=127.0.0.10:5301\nforward 10.in-addr.arpa=127.0.0.10:5301\n' > "$T/peyk.conf"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=peyk-lab \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$T/tls.key" -out "$T/tls.crt" 2>/dev/null
"$PEYK" -config "$T/peyk.conf" -dot 127.0.0.1:5853 -doh 127.0.0.1:5443 -tls-cert "$T/tls.crt" -tls-key "$T/tls.key" -listen 127.0.0.1:5399 -root 127.0.0.2 -port 5300 -4 > "$T/peyk.log" 2>&1 & echo $! > "$T/peyk.pid"
cat "$T/peyk.pid" >> "$T/pids"
sleep 1
