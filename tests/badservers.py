"""Two misbehaving authoritative servers for the test lab.

127.0.0.7  evil.com: answers correctly but stuffs every reply with records
           for names it has no authority over (cache-poisoning attempt).
127.0.0.8  nocase.com: lowercases the question, as a forger who cannot see
           the 0x20 case randomisation would.
"""
import socket, threading, dns.message, dns.rrset, dns.flags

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

def serve(ip, fn):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 5300))
    while True:
        data, addr = s.recvfrom(4096)
        try: s.sendto(fn(data), addr)
        except Exception as e: print('error', e, flush=True)

threading.Thread(target=serve, args=('127.0.0.7', evil), daemon=True).start()
serve('127.0.0.8', nocase)
