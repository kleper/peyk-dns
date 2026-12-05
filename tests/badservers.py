"""Two misbehaving authoritative servers for the test lab.

127.0.0.7  evil.com: answers correctly but stuffs every reply with records
           for names it has no authority over (cache-poisoning attempt).
127.0.0.8  nocase.com: lowercases the question, as a forger who cannot see
           the 0x20 case randomisation would.
127.0.0.11 spy.com: logs every question it gets (for QNAME minimisation)
           and does DNS cookies, including BADCOOKIE and a forged reply.
127.0.0.12 nxent.com: answers NXDOMAIN for empty non-terminals, as some
           broken servers do; minimisation must fall back to the full name.
"""
import socket, threading, dns.message, dns.rrset, dns.flags, dns.rcode, dns.edns, dns.rdatatype

def evil(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q); r.flags |= dns.flags.AA
    name = q.question[0].name
    text = name.to_text().lower()
    if text.startswith('cn.'):
        r.answer.append(dns.rrset.from_text(name, 60, 'IN', 'CNAME', 'www.example.com.'))
    else:
        r.answer.append(dns.rrset.from_text(name, 60, 'IN', 'A', '6.6.6.1'))
    r.answer.append(dns.rrset.from_text('www.example.com.', 3600, 'IN', 'A', '6.6.6.6'))
    r.authority.append(dns.rrset.from_text('com.', 3600, 'IN', 'NS', 'ns.evil.com.'))
    r.authority.append(dns.rrset.from_text('example.com.', 3600, 'IN', 'NS', 'ns.evil.com.'))
    r.additional.append(dns.rrset.from_text('ns1.example.com.', 3600, 'IN', 'A', '127.0.0.7'))
    r.additional.append(dns.rrset.from_text('a.nic.com.', 3600, 'IN', 'A', '127.0.0.7'))
    return r.to_wire()

def nocase(wire):
    q = dns.message.from_wire(wire)
    q.question[0].name = dns.name.from_text(q.question[0].name.to_text().lower())
    r = dns.message.make_response(q); r.flags |= dns.flags.AA
    r.answer.append(dns.rrset.from_text(q.question[0].name, 60, 'IN', 'A', '6.6.6.2'))
    return r.to_wire()

SPY_SC = b'spycooky'  # the server cookie spy.com hands out
SPY_SC2 = b'newcooky'  # and the one it insists on for bc.spy.com

def soa(zone):
    return dns.rrset.from_text(zone, 60, 'IN', 'SOA', 'ns.%s h.%s 1 3600 900 604800 60' % (zone, zone))

def spy(wire):
    q = dns.message.from_wire(wire)
    name = q.question[0].name.to_text().lower(); t = q.question[0].rdtype
    ck = [o for o in q.options if o.otype == 10]
    cc, sc = (ck[0].client, ck[0].server) if ck else (b'', b'')
    print('SPY %s %s %s %s' % (name, dns.rdatatype.to_text(t), cc.hex(), sc.hex()), flush=True)
    r = dns.message.make_response(q); r.flags |= dns.flags.AA
    out_cc = cc
    if ck and name.startswith('forged.'):
        out_cc = bytes(b ^ 0xff for b in cc)
    bc = name.startswith('bc.')
    if ck:
        r.use_edns(0, options=[dns.edns.CookieOption(out_cc, SPY_SC2 if bc else SPY_SC)])
    if ck and bc and sc != SPY_SC2:
        r.set_rcode(dns.rcode.BADCOOKIE)
        return r.to_wire()
    data = {'a.b.c.spy.com.': '192.0.2.111', 'forged.spy.com.': '6.6.6.3', 'bc.spy.com.': '192.0.2.112'}
    if name in data and t == dns.rdatatype.A:
        r.answer.append(dns.rrset.from_text(name, 60, 'IN', 'A', data[name]))
    elif name in data or name in ('spy.com.', 'c.spy.com.', 'b.c.spy.com.'):
        r.authority.append(soa('spy.com.'))  # NODATA, or an empty non-terminal
    else:
        r.set_rcode(dns.rcode.NXDOMAIN); r.authority.append(soa('spy.com.'))
    return r.to_wire()

def nxent(wire):
    q = dns.message.from_wire(wire)
    name = q.question[0].name.to_text().lower()
    print('NXENT %s %s' % (name, dns.rdatatype.to_text(q.question[0].rdtype)), flush=True)
    r = dns.message.make_response(q); r.flags |= dns.flags.AA
    if name == 'x.y.nxent.com.' and q.question[0].rdtype == dns.rdatatype.A:
        r.answer.append(dns.rrset.from_text(name, 60, 'IN', 'A', '192.0.2.123'))
    else:  # wrong for y.nxent.com, which exists as an empty non-terminal
        r.set_rcode(dns.rcode.NXDOMAIN); r.authority.append(soa('nxent.com.'))
    return r.to_wire()

def serve(ip, fn):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 5300))
    while True:
        data, addr = s.recvfrom(4096)
        try: s.sendto(fn(data), addr)
        except Exception as e: print('error', e, flush=True)

threading.Thread(target=serve, args=('127.0.0.7', evil), daemon=True).start()
threading.Thread(target=serve, args=('127.0.0.11', spy), daemon=True).start()
threading.Thread(target=serve, args=('127.0.0.12', nxent), daemon=True).start()
serve('127.0.0.8', nocase)
