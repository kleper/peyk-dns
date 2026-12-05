"""A downgrade attacker for the DNSSEC lab, at 127.0.0.29:25300.

strip.test is a properly signed zone with a DS record in its parent. This
server answers its DNSKEY query honestly (signed), but strips the
signatures from every other answer and the NSEC records from its denials,
as an attacker on the path would to pass off forged data. A validator
must refuse all of it.
usage: dnssec_bad.py SIGNED-ZONE-FILE
"""
import socket, sys, dns.message, dns.zone, dns.flags, dns.rcode, dns.rdatatype

zone = dns.zone.from_file(sys.argv[1], origin='strip.test.', relativize=False)

def rrsets(name, t, sigs):
    node = zone.get_node(name)
    if node is None: return []
    out = []
    for rds in node.rdatasets:
        if rds.rdtype == t or (sigs and rds.rdtype == dns.rdatatype.RRSIG and rds.covers == t):
            out.append(dns.rrset.from_rdata_list(name, rds.ttl, list(rds)) if rds.rdtype != dns.rdatatype.RRSIG
                       else _sig(name, rds))
    return out

def _sig(name, rds):
    rs = dns.rrset.RRset(name, rds.rdclass, rds.rdtype, rds.covers); rs.update(rds); return rs

def answer(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q); r.flags |= dns.flags.AA
    name = q.question[0].name; t = q.question[0].rdtype
    soa = rrsets(zone.origin, dns.rdatatype.SOA, False)
    if t == dns.rdatatype.DNSKEY and name == zone.origin:
        r.answer.extend(rrsets(name, t, True))         # honest, so the keys check out
    elif zone.get_node(name) is not None:
        got = rrsets(name, t, False)                     # signatures stripped
        r.answer.extend(got)
        if not got: r.authority.extend(soa)              # NODATA without its NSEC
    else:
        r.set_rcode(dns.rcode.NXDOMAIN); r.authority.extend(soa)  # NXDOMAIN without NSEC
    return r.to_wire()

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.29', 25300))
while True:
    data, addr = s.recvfrom(4096)
    try: s.sendto(answer(data), addr)
    except Exception as e: print('error', e, flush=True)
