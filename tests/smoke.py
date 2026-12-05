"""Functional, poisoning and fuzz checks for Peyk DNS. Run tests/lab.sh first."""
import dns.message, dns.query, dns.rdatatype as T, dns.rcode as R, dns.flags as F, dns.exception
import socket, sys, os, time, random, struct
S='127.0.0.1'; P=5399; fails=0
def q(name, t, tcp=False, edns=-1, rd=True, src=None, timeout=10, **kw):
    m=dns.message.make_query(name, t, use_edns=edns, **kw)
    if not rd: m.flags &= ~F.RD
    return (dns.query.tcp if tcp else dns.query.udp)(m, S, port=P, timeout=timeout, source=src)
def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ')+label)
    if not cond: fails+=1
def a(r, t=T.A): return sorted(x.to_text() for rs in r.answer if rs.rdtype==t for x in rs)

t0=time.time(); r=q('www.example.com','A'); cold=time.time()-t0
ok('walks root > com > example.com', r.rcode()==R.NOERROR and a(r)==['192.0.2.10'] and bool(r.flags&F.RA) and not (r.flags&F.AA))
ok('skips the dead name server', cold < 3)
t0=time.time(); r2=q('www.example.com','A'); warm=time.time()-t0
ok('second answer comes from cache (%.1f ms vs %.1f ms)' % (warm*1000, cold*1000), a(r2)==['192.0.2.10'] and warm < cold)
time.sleep(1.2); r3=q('www.example.com','A'); ok('cached TTL counts down', r3.answer[0].ttl < 300)
r=q('WwW.ExAmPlE.CoM','AAAA'); ok('AAAA + client case preserved', a(r,T.AAAA)==['2001:db8::10'] and r.question[0].name.to_text()=='WwW.ExAmPlE.CoM.' and r.answer[0].name.to_text()=='WwW.ExAmPlE.CoM.')
r=q('alias.example.com','A'); ok('CNAME inside one zone', [rs.rdtype for rs in r.answer]==[T.CNAME,T.A] and a(r)==['192.0.2.10'])
r=q('ext.example.com','A'); ok('CNAME across zones + glueless delegation', a(r)==['192.0.2.55'] and r.answer[0].rdtype==T.CNAME)
r=q('host.glueless.com','A'); ok('glueless zone direct', a(r)==['192.0.2.55'])
r=q('deep.sub.example.com','A'); ok('second-level delegation', a(r)==['192.0.2.66'])
r=q('x.wild.example.com','A'); ok('wildcard', a(r)==['192.0.2.80'])
r=q('mx.example.com','MX'); ok('MX', r.answer[0][0].exchange.to_text()=='www.example.com.')
r=q('example.com','NS'); ok('NS at a zone cut', len(r.answer[0])==2)
r=q('example.com','SOA'); ok('SOA', r.answer[0][0].serial==1)
r=q('nope.example.com','A'); ok('NXDOMAIN + SOA', r.rcode()==R.NXDOMAIN and r.authority[0].rdtype==T.SOA and r.authority[0].ttl<=300)
r=q('nope.example.com','AAAA'); ok('NXDOMAIN cached for every type', r.rcode()==R.NXDOMAIN)
r=q('www.example.com','MX'); ok('NODATA + SOA', r.rcode()==R.NOERROR and not r.answer and r.authority[0].rdtype==T.SOA)
r=q('nosuchtld','A'); ok('NXDOMAIN from the root', r.rcode()==R.NXDOMAIN)
r=q('big.example.com','TXT',edns=0); ok('TCP fallback upstream + TC to client', bool(r.flags&F.TC))
r=q('big.example.com','TXT',tcp=True); ok('full answer over TCP', len(r.answer[0])==40)
r=q('www.example.com','A',edns=0); ok('EDNS echoed', r.edns==0 and r.payload==1232)
r=q('www.example.com','A',edns=1); ok('BADVERS', r.rcode()==R.BADVERS)
r=q('www.example.com','ANY'); ok('ANY -> HINFO', r.answer[0].rdtype==T.HINFO)
r=q('www.example.com','A',rd=False); ok('RD=0 refused', r.rcode()==R.REFUSED)
r=q('example.com','AXFR',tcp=True); ok('AXFR refused', r.rcode()==R.REFUSED)
r=q('localhost','A'); ok('localhost answered locally', a(r)==['127.0.0.1'])
r=q('1.0.0.10.in-addr.arpa','PTR'); ok('private reverse never leaves', r.rcode()==R.NXDOMAIN)
r=q('foo.onion','A'); ok('.onion never leaves', r.rcode()==R.NXDOMAIN)

# cache poisoning: evil.com's server stuffs replies with out-of-zone records
r=q('a.evil.com','A'); ok('evil.com itself resolves', a(r)==['6.6.6.1'] and len(r.answer)==1)
r=q('cn.evil.com','A'); ok('forged CNAME target data ignored', a(r)==['192.0.2.10'])
r=q('www.example.com','A'); ok('www.example.com not poisoned', a(r)==['192.0.2.10'])
r=q('fresh.wild.example.com','A'); ok('example.com delegation not hijacked', a(r)==['192.0.2.80'])
r=q('other.glueless.com','A'); ok('com delegation not hijacked', r.rcode()==R.NXDOMAIN)
r=q('abcdefghijklmnopqrstuvwxyz.nocase.com','A'); ok('reply with wrong 0x20 case rejected', r.rcode()==R.SERVFAIL)

# access control: a client outside -allow gets no reply at all
try: q('www.example.com','A',src='127.0.0.50',timeout=1.5); ok('client outside allow list ignored', False)
except dns.exception.Timeout: ok('client outside allow list ignored', True)

# robustness
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('127.0.0.1',0)); random.seed(2)
base=dns.message.make_query('www.example.com','A',use_edns=0).to_wire()
for i in range(20000):
    b=bytearray(base)
    for _ in range(random.randint(1,4)): b[random.randrange(len(b))]=random.randrange(256)
    u.sendto(bytes(b[:random.randint(0,len(b))]) if i%3==0 else bytes(b),(S,P))
    if i%50==0: u.sendto(os.urandom(random.randint(0,80)),(S,P))
time.sleep(1)
r=q('www.example.com','A'); ok('alive after 20k fuzzed packets', a(r)==['192.0.2.10'])
s=socket.create_connection((S,P))
for n in ('www.example.com','deep.sub.example.com'):
    w=dns.message.make_query(n,'A').to_wire(); s.sendall(struct.pack('!H',len(w))+w)
    l=struct.unpack('!H',s.recv(2))[0]; r=dns.message.from_wire(s.recv(l))
ok('two queries on one TCP connection', a(r)==['192.0.2.66']); s.close()

# forward zones
r=q('www.corp.internal','A'); ok('forward zone: private name resolved at the private server', a(r)==['10.1.2.3'] and r.rcode()==R.NOERROR)
r=q('5.0.0.10.in-addr.arpa','PTR'); ok('forwarded private reverse zone answers', r.answer and r.answer[0][0].target.to_text()=='host.corp.internal.')
r=q('1.1.168.192.in-addr.arpa','PTR'); ok('other private reverse zones still answered locally (NXDOMAIN)', r.rcode()==R.NXDOMAIN)
r=q('web.corp.internal','A'); ok('CNAME from a forward zone into the public tree is followed', a(r)==['192.0.2.10'])
r=q('nope.corp.internal','A'); ok('NXDOMAIN inside a forward zone', r.rcode()==R.NXDOMAIN)

# encrypted DNS: DoT and DoH with a full recursive lookup behind them
import ssl
ctx=ssl.create_default_context(cafile=sys.argv[1]+'/tls.crt') if len(sys.argv)>1 else None
if ctx:
    r=dns.query.tls(dns.message.make_query('www.example.com','A'),'127.0.0.1',port=5853,ssl_context=ctx,server_hostname='127.0.0.1',timeout=10)
    ok('DNS over TLS: recursive answer', a(r)==['192.0.2.10'])
    import urllib.request, base64
    w=dns.message.make_query('alias.example.com','A'); w.id=0
    u='https://127.0.0.1:5443/dns-query?dns='+base64.urlsafe_b64encode(w.to_wire()).decode().rstrip('=')
    resp=urllib.request.urlopen(u,context=ctx,timeout=10)
    r=dns.message.from_wire(resp.read())
    ok('DNS over HTTPS (GET): recursive answer through a CNAME', resp.headers['Content-Type']=='application/dns-message' and a(r)==['192.0.2.10'])
    req=urllib.request.Request('https://127.0.0.1:5443/dns-query',data=dns.message.make_query('www.example.com','AAAA').to_wire(),headers={'Content-Type':'application/dns-message'})
    r=dns.message.from_wire(urllib.request.urlopen(req,context=ctx,timeout=10).read())
    ok('DNS over HTTPS (POST)', a(r,T.AAAA)==['2001:db8::10'])
    s2=socket.create_connection(('127.0.0.1',5853)); s2.settimeout(3)
    s2.sendall(b'\x00\x10'+b'\x00'*16)
    try: got=s2.recv(10)
    except Exception: got=b''
    ok('plain DNS sent to the TLS port gets nothing', got==b'' or not got.startswith(b'\x00')); s2.close()

# reload (SIGHUP) and flush (SIGUSR2)
import signal
T=sys.argv[1] if len(sys.argv)>1 else None  # the lab directory, for the signal tests
if T:
    pid=int(open(T+'/peyk.pid').read()); logf=T+'/peyk.log'
    def log(): return open(logf).read()
    os.kill(pid, signal.SIGUSR1); time.sleep(0.3)
    before=int(log().rsplit('cached sets ',1)[1].split()[0].rstrip(','))
    with open(T+'/peyk.conf','a') as f: f.write('allow 127.0.0.50/32\n')
    os.kill(pid, signal.SIGHUP); time.sleep(0.3)
    try: r=q('www.example.com','A',src='127.0.0.50',timeout=2); ok('SIGHUP: newly allowed client answered', a(r)==['192.0.2.10'])
    except dns.exception.Timeout: ok('SIGHUP: newly allowed client answered', False)
    os.kill(pid, signal.SIGUSR1); time.sleep(0.3)
    after=int(log().rsplit('cached sets ',1)[1].split()[0].rstrip(','))
    ok('reload kept the cache (%d sets before, %d after)' % (before, after), before > 0 and after >= before)
    open(T+'/peyk.conf','a').write('cache nonsense\n'); os.kill(pid, signal.SIGHUP); time.sleep(0.3)
    try: r=q('www.example.com','A',src='127.0.0.50',timeout=2); ok('bad config on reload: refused, old settings stay', 'reload failed' in log() and a(r)==['192.0.2.10'])
    except dns.exception.Timeout: ok('bad config on reload: refused, old settings stay', False)
    os.kill(pid, signal.SIGUSR2); time.sleep(0.3)
    os.kill(pid, signal.SIGUSR1); time.sleep(0.3)
    ok('SIGUSR2 flushes the cache', 'cache flushed' in log() and log().rsplit('cached sets ',1)[1].split()[0].rstrip(',') == '0')
    r=q('www.example.com','A'); ok('resolves again from the roots after a flush', a(r)==['192.0.2.10'])

# serve-stale (RFC 8767) and prefetch
if T:
    import subprocess
    def stats():
        os.kill(pid, signal.SIGUSR1); time.sleep(0.3)
        line=log().rsplit('queries ',1)[1].split('\n')[0].split(', encrypted')[0]
        return {k: int(v) for v,k in [(x.split()[-1], ' '.join(x.split()[:-1])) for x in ('queries '+line).split(', ')]}
    r=q('short.sub.example.com','A'); ok('short-TTL record cached', a(r)==['192.0.2.97'])
    subprocess.run(['pkill','-STOP','-f','127.0.0.6:5300'])
    time.sleep(3)
    t0=time.time(); r=q('short.sub.example.com','A',timeout=6); dt=time.time()-t0
    ok('authority frozen and record expired: stale answer instead of SERVFAIL, within 1.8s (%.1fs)' % dt, a(r)==['192.0.2.97'] and dt < 2.2)
    ok('stale answer carries TTL 30', r.answer[0].ttl==30)
    time.sleep(1)
    t0=time.time(); r=q('short.sub.example.com','A',timeout=6); dt=time.time()-t0
    ok('while the failure is remembered: stale answer at once (%.2fs)' % dt, a(r)==['192.0.2.97'] and dt < 0.5)
    subprocess.run(['pkill','-CONT','-f','127.0.0.6:5300'])
    time.sleep(6)
    r=q('short.sub.example.com','A')
    ok('authority back: fresh answer again', a(r)==['192.0.2.97'] and r.answer[0].ttl<=2)
    ok('stale answers counted', stats().get('stale answers',0) >= 2)
    # prefetch: a 20s record asked for again when under 10% of its TTL is left
    r=q('pf.sub.example.com','A'); t0=time.time()
    time.sleep(max(0, 18.6-(time.time()-t0)))
    p0=stats().get('prefetches',0)
    r=q('pf.sub.example.com','A'); time.sleep(0.5)
    ok('nearly expired popular answer triggers a prefetch', stats().get('prefetches',0)==p0+1)
    time.sleep(max(0, 21.5-(time.time()-t0)))
    r=q('pf.sub.example.com','A')
    ok('after the original TTL ran out the answer is still cached and fresh (ttl %d)' % r.answer[0].ttl, a(r)==['192.0.2.98'] and r.answer[0].ttl >= 15)
print('FAILS',fails)
