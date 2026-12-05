"""DNSSEC validation checks for Peyk. Run tests/dnssec-lab.sh first.

usage: python3 tests/dnssec.py /scratch/dir   (the lab directory)
Needs dnspython. If delv is installed, every case is also checked by an
independent validator (BIND's delv, asking Peyk with CD set).
"""
import dns.message, dns.query, dns.rcode as R, dns.flags as F, dns.rdatatype as T, dns.edns
import os, signal, shutil, subprocess, sys, time
S = '127.0.0.1'; P = 25399; LAB = sys.argv[1]; fails = 0

def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond: fails += 1

def q(name, t='A', do=True, cd=False, ad=False, tcp=True):
    m = dns.message.make_query(name, t, want_dnssec=do, use_edns=0)
    if cd: m.flags |= F.CD
    if ad: m.flags |= F.AD
    return (dns.query.tcp if tcp else dns.query.udp)(m, S, port=P, timeout=10)

def AD(r): return bool(r.flags & F.AD)
def rrs(r, t=T.A): return sorted(x.to_text() for s in r.answer if s.rdtype == t for x in s)
def has(r, t, section='answer'): return any(s.rdtype == t for s in getattr(r, section))
def ede(r):
    o = [x for x in r.options if x.otype == 15]
    return (o[0].code, o[0].text or '') if o else (None, '')

def secure(name, t='A', want=None, wt=T.A):
    r = q(name, t)
    good = r.rcode() == R.NOERROR and AD(r) and (want is None or rrs(r, wt) == want)
    return r, good

# ---- secure answers -----------------------------------------------------------
r, g = secure('www.test', want=['192.0.2.1'])
ok('signed zone (RSA/SHA-256, KSK + ZSK): AD set', g)
ok('with DO the RRSIG comes along', has(r, T.RRSIG))
r = q('www.test', do=False); ok('without DO or AD in the query: no AD, no RRSIG (RFC 6840 5.8)', not AD(r) and not has(r, T.RRSIG) and rrs(r) == ['192.0.2.1'])
r = q('www.test', do=False, ad=True); ok('AD in the query: AD back, still no RRSIG', AD(r) and not has(r, T.RRSIG))
ok('AAAA', secure('www.test', 'AAAA', ['2001:db8::1'], T.AAAA)[1])
r, g = secure('alias.test', want=['192.0.2.1']); ok('CNAME inside a signed zone', g and has(r, T.CNAME))
ok('child zone signed with ECDSA P-384, chain root > test > sec.test', secure('www.sec.test', want=['192.0.2.10'])[1])
ok('TXT from the P-384 zone', secure('txt.sec.test', 'TXT')[1])
r, g = secure('x.wild.test', want=['192.0.2.2']); ok('wildcard answer, with the NSEC proving the name itself does not exist', g and has(r, T.NSEC, 'authority'))
r, g = secure('www.dn.test', want=['192.0.2.10']); ok('DNAME: unsigned synthesised CNAME accepted because the DNAME is signed', g and has(r, T.DNAME))
ok('Ed25519 zone with NSEC3', secure('www.nsec3', want=['192.0.2.31'])[1])
r, g = secure('a.b.wild.nsec3', want=['192.0.2.32']); ok('wildcard under NSEC3, two labels deep', g and has(r, T.NSEC3, 'authority'))
ok('NSEC3 opt-out zone, signed name', secure('www.optout', want=['192.0.2.41'])[1])
ok('DS record of a signed child', secure('sec.test', 'DS', wt=T.DS)[1])
ok('DNSKEY set of a TLD', secure('test', 'DNSKEY', wt=T.DNSKEY)[1])
ok('root DNSKEY set, checked against the trust anchor', secure('.', 'DNSKEY', wt=T.DNSKEY)[1])

# ---- authenticated denial -------------------------------------------------------
r = q('nope.test'); ok('NXDOMAIN proven with NSEC: AD', r.rcode() == R.NXDOMAIN and AD(r) and has(r, T.NSEC, 'authority') and has(r, T.SOA, 'authority'))
r = q('www.test', 'MX'); ok('NODATA proven with NSEC: AD', r.rcode() == R.NOERROR and not r.answer and AD(r))
r = q('ent.test'); ok('empty non-terminal (NSEC): AD', r.rcode() == R.NOERROR and not r.answer and AD(r))
r = q('nope.nsec3'); ok('NXDOMAIN proven with NSEC3 (closest encloser): AD', r.rcode() == R.NXDOMAIN and AD(r) and has(r, T.NSEC3, 'authority'))
r = q('www.nsec3', 'MX'); ok('NODATA proven with NSEC3: AD', r.rcode() == R.NOERROR and AD(r))
r = q('ent.nsec3'); ok('empty non-terminal (NSEC3): AD', r.rcode() == R.NOERROR and not r.answer and AD(r))
r = q('nope.optout'); ok('NXDOMAIN in an opt-out zone: AD', r.rcode() == R.NXDOMAIN and AD(r))
r = q('x.wild.test', 'MX'); ok('wildcard NODATA: AD', r.rcode() == R.NOERROR and not r.answer and AD(r))
r = q('unsig.test', 'DS'); ok('no DS for an unsigned delegation, proven: AD', r.rcode() == R.NOERROR and AD(r) and has(r, T.SOA, 'authority'))

# ---- insecure: answered, no AD ------------------------------------------------
def insecure(name, want):
    r = q(name); return r.rcode() == R.NOERROR and not AD(r) and rrs(r) == want
ok('unsigned child of a signed zone (NSEC proves no DS)', insecure('www.unsig.test', ['192.0.2.20']))
ok('unsigned child under NSEC3 (no DS in the matching NSEC3)', insecure('www.unsig.nsec3', ['192.0.2.20']))
ok('unsigned child hidden by NSEC3 opt-out', insecure('www.uo.optout', ['192.0.2.20']))
ok('unsigned TLD under the signed root', insecure('www.insec', ['192.0.2.50']))
ok('DS with an algorithm Peyk does not implement (253): insecure, not bogus', insecure('www.algo.test', ['192.0.2.20']))
r = q('mixed.test'); ok('signed CNAME into an unsigned zone: answered, no AD', r.rcode() == R.NOERROR and not AD(r) and rrs(r) == ['192.0.2.50'])
r = q('nope.insec'); ok('NXDOMAIN in an unsigned zone: no AD', r.rcode() == R.NXDOMAIN and not AD(r))
ok('zone with NSEC3 at 200 iterations: signed data still secure', secure('www.iter', want=['192.0.2.42'])[1])
r = q('nope.iter'); ok('its NSEC3 denials are treated as insecure (RFC 9276): NXDOMAIN, no AD', r.rcode() == R.NXDOMAIN and not AD(r))

# ---- bogus: SERVFAIL with an Extended DNS Error ---------------------------------
def bogus(name, code, t='A'):
    r = q(name, t); c, text = ede(r)
    return r.rcode() == R.SERVFAIL and not r.answer and c == code, '%s %s' % (c, text)
g, why = bogus('tampered.test', 6); ok('record changed after signing: SERVFAIL, EDE 6 DNSSEC Bogus (%s)' % why, g)
g, why = bogus('www.expired.test', 7); ok('expired signatures: SERVFAIL, EDE 7 Signature Expired (%s)' % why, g)
g, why = bogus('www.bogus.test', 9); ok('no key matches the parent\'s DS: SERVFAIL, EDE 9 DNSKEY Missing (%s)' % why, g)
r = q('www.strip.test'); c, why = ede(r)
ok('signature stripped from an answer in a signed zone: SERVFAIL, EDE 10 or 12 (%s %s)' % (c, why), r.rcode() == R.SERVFAIL and not r.answer and c in (10, 12))
g, why = bogus('nope.strip.test', 12); ok('NXDOMAIN without its NSEC in a signed zone: SERVFAIL, EDE 12 NSEC Missing (%s)' % why, g)
g, why = bogus('www.strip.test', 12, 'MX'); ok('NODATA without its NSEC: SERVFAIL, EDE 12 (%s)' % why, g)
r = q('strip.test', 'DNSKEY'); ok('while the honest DNSKEY answer from the same server validates', r.rcode() == R.NOERROR and AD(r))
r = q('www.test', 'RRSIG'); ok('a direct RRSIG query is answered (unvalidated, no AD)', r.rcode() == R.NOERROR and has(r, T.RRSIG) and not AD(r))
t0 = time.time(); r = q('tampered.test'); dt = time.time() - t0
ok('bogus verdict remembered: second SERVFAIL without new work (%.0f ms)' % (dt * 1000), r.rcode() == R.SERVFAIL and dt < 0.2)
r = q('tampered.test', cd=True); ok('CD (checking disabled): the bogus data is given, without AD', r.rcode() == R.NOERROR and rrs(r) == ['192.0.2.99'] and not AD(r))
r = q('tampered.test', cd=True, do=False); ok('CD flag echoed in the reply', bool(r.flags & F.CD))
r = q('www.test', cd=True); ok('CD on a good answer: still validated, AD set', AD(r))

# ---- negative trust anchor, on reload ------------------------------------------------
pid = int(open(LAB + '/peyk.pid').read())
with open(LAB + '/peyk.conf', 'a') as f: f.write('nta expired.test\n')
os.kill(pid, signal.SIGHUP); time.sleep(0.5)
r = q('www.expired.test'); ok('-nta expired.test on SIGHUP: the broken zone answers again, without AD', r.rcode() == R.NOERROR and rrs(r) == ['192.0.2.70'] and not AD(r))
r = q('tampered.test'); ok('other bogus zones still refused', r.rcode() == R.SERVFAIL)
ok('reload logged the negative trust anchor', 'negative trust anchor' in open(LAB + '/peyk.log').read())

# ---- counters -------------------------------------------------------------------------
os.kill(pid, signal.SIGUSR1); time.sleep(0.3)
line = open(LAB + '/peyk.log').read().rsplit('queries ', 1)[1].split('\n')[0]
st = {k: int(v) for v, k in [(x.split()[-1], ' '.join(x.split()[:-1])) for x in ('queries ' + line.split(', encrypted')[0]).split(', ')]}
ok('SIGUSR1 counts secure, insecure and bogus answers (%d/%d/%d)' % (st['dnssec secure'], st['dnssec insecure'], st['dnssec bogus']),
   st['dnssec secure'] > 10 and st['dnssec insecure'] > 5 and st['dnssec bogus'] > 3)

# ---- an independent opinion -----------------------------------------------------------
if shutil.which('delv'):
    ds = open(LAB + '/anchor.ds').read().split()
    i = ds.index('DS')
    with open(LAB + '/delv.anchor', 'w') as f:
        f.write('trust-anchors { . static-ds %s %s %s "%s"; };\n' % tuple(ds[i + 1:i + 5]))
    def delv(name, t='A'):
        out = subprocess.run(['delv', '@' + S, '-p', str(P), '-a', LAB + '/delv.anchor', '+root=.', '+vtrace', name, t],
                             capture_output=True, text=True, timeout=30)
        out = out.stdout + out.stderr
        if 'fully validated' in out: return 'secure'
        if 'unsigned answer' in out: return 'insecure'
        if 'resolution failed' in out: return 'failed'
        return out
    for name, t, want in [('www.test', 'A', 'secure'), ('www.sec.test', 'A', 'secure'), ('x.wild.test', 'A', 'secure'),
                          ('www.dn.test', 'A', 'secure'), ('a.b.wild.nsec3', 'A', 'secure'), ('nope.test', 'A', 'secure'),
                          ('nope.nsec3', 'A', 'secure'), ('ent.nsec3', 'A', 'secure'), ('www.unsig.test', 'A', 'insecure'),
                          ('www.uo.optout', 'A', 'insecure'), ('www.insec', 'A', 'insecure'), ('www.algo.test', 'A', 'insecure'),
                          ('tampered.test', 'A', 'failed'), ('www.bogus.test', 'A', 'failed'), ('www.strip.test', 'A', 'failed')]:
        got = delv(name, t)
        ok('delv agrees: %s %s is %s' % (name, t, want), got == want)
else:
    print('SKIP delv not installed')
print('FAILS', fails)
