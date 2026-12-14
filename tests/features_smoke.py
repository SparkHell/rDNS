#!/usr/bin/env python3
"""Exercise access/GeoIP, DoH pools, GFWList fallback and actual proxy tunnels."""
import base64
from collections import Counter
from contextlib import closing
import concurrent.futures
import http.client
import http.server
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request

from smoke import BIN, api, certificate, expect_http_error, port, query, rcode, udp, read_exact, fake_forwarder


def xdb(version):
    head = bytearray(256 + 256 * 256 * 8)
    struct.pack_into('<HHI', head, 0, 3, 1, int(time.time()))
    struct.pack_into('<HH', head, 16, version, 4)
    if version == 4:
        first, last = socket.inet_aton('8.8.0.0')[::-1], socket.inet_aton('8.8.255.255')[::-1]
        prefix = 8 * 256 + 8
    else:
        first = socket.inet_pton(socket.AF_INET6, '2001:4860::')
        last = socket.inet_pton(socket.AF_INET6, '2001:4860:ffff:ffff:ffff:ffff:ffff:ffff')
        prefix = 0x2001
    text = '中国|广东省|深圳市|电信|CN'.encode()
    start = len(head)
    record = first + last + struct.pack('<HI', len(text), start + len(first) * 2 + 6)
    struct.pack_into('<II', head, 8, start, start)
    struct.pack_into('<II', head, 256 + prefix * 8, start, start)
    return bytes(head) + record + text


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.counts['GET'+self.path] += 1
        if self.path == getattr(self.server, 'paused_path', None):
            self.server.download_started.set()
            assert self.server.resume_download.wait(8)
        data = self.server.resources.get(self.path, b'<html>invalid</html>')
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        packet = self.rfile.read(int(self.headers['Content-Length']))
        self.server.counts[self.path] += 1
        assert self.headers['Content-Type'] == 'application/dns-message'
        if self.path in ['/fail', '/bad']:
            self.send_error(503)
            return
        if self.path == '/slow':
            time.sleep(0.5)
        question = packet[12:]
        p = 12
        while packet[p]:
            p += packet[p] + 1
        qtype = struct.unpack_from('!H', packet, p + 1)[0]
        # Keep only the question: EDNS follows it on validating requests.
        question = packet[12:p+5]
        self.server.questions[question] += 1
        fixture = next((name for name in (b'prefetch-fixture', b'coalesce-fixture') if name in question), None)
        attempt = self.server.questions[question]
        if fixture == b'prefetch-fixture' and attempt == 2:
            self.server.prefetch_started.set()
            assert self.server.release_prefetch.wait(.8)
        if fixture == b'coalesce-fixture':
            time.sleep(.18)
        if qtype == 28:
            value = socket.inet_pton(socket.AF_INET6, '2001:db8::1')
        elif qtype == 65:
            value = b'\0\1\0' + struct.pack('!HH', 5, 5) + b'\0\3ech'
        elif qtype == 2:
            value = b'\x02ns\x04test\0'
        else:
            value = socket.inet_aton('198.51.100.21' if self.path == '/one' else '198.51.100.22')
        if fixture == b'prefetch-fixture':
            value = socket.inet_aton('192.0.2.90' if attempt == 1 else '192.0.2.91')
        ttl = 10 if fixture == b'prefetch-fixture' else 2 if b'radar-hot' in question else 60
        answer = packet[:2] + struct.pack('!5H', 0x81a0, 1, 1, 0, 0) + question
        answer += b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, ttl, len(value)) + value
        if question.startswith(b'\x10upstream-missing'):
            answer = packet[:2] + struct.pack('!5H', 0x8183, 1, 0, 0, 0) + question
        self.send_response(200)
        self.send_header('Content-Type', 'application/dns-message')
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        try:
            self.wfile.write(answer)
        except (ConnectionError, ssl.SSLError):
            pass

    def log_message(self, *_):
        pass


def relay(a, b):
    with b:
        while True:
            ready, _, _ = select.select([a, b], [], [], 4)
            if not ready:
                return
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                (b if source is a else a).sendall(data)


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(5)
        if self.server.kind == 'http':
            header = b''
            while not header.endswith(b'\r\n\r\n'):
                header += read_exact(stream, 1)
            assert header.startswith((b'CONNECT localhost:', b'CONNECT www.cloudflare.com:443 '))
            self.server.requests.append(header.split(b'\r\n')[0].decode())
            stream.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
        else:
            assert read_exact(stream, 1) == b'\x05'
            methods = read_exact(stream, 1)[0]
            read_exact(stream, methods)
            stream.sendall(b'\x05\x00')
            assert read_exact(stream, 4) == b'\x05\x01\x00\x03', 'SOCKS must resolve the domain at the proxy'
            host = read_exact(stream, read_exact(stream, 1)[0]).decode()
            assert host in ['localhost','www.cloudflare.com']
            read_exact(stream, 2)
            self.server.requests.append(host)
            stream.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
        remote = socket.create_connection(('127.0.0.1', self.server.upstream_port), timeout=5)
        relay(stream, remote)


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def run():
    with tempfile.TemporaryDirectory(prefix='rdns-features-') as tmp:
        directory = Path(tmp)
        cert, key = certificate(directory, 'localhost','DNS:localhost,DNS:www.cloudflare.com')
        dns_port, admin_port, doh_port = port(), port(), port()
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server.counts = Counter()
        server.questions = Counter()
        server.resources = {'/list': base64.b64encode(b'[AutoProxy 0.2.9]\n||blocked.target.test\n@@||safe.blocked.target.test\n'), '/v4': xdb(4), '/v6': xdb(6)}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base_upstream = f'https://localhost:{server.server_port}'
        proxies = []
        for kind in ['http', 'socks5']:
            proxy = ProxyServer(('127.0.0.1', 0), Proxy)
            proxy.kind, proxy.requests, proxy.upstream_port = kind, [], server.server_port
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            proxies.append(proxy)
        # Keep recursion offline so a public NXDOMAIN cannot win the parallel lookup.
        (directory / 'named.root').write_text(
            'A.ROOT-SERVERS.NET. 3600 A 127.0.0.201\n'
            'B.ROOT-SERVERS.NET. 3600 A 127.0.0.202\n'
        )
        config = directory / 'config.toml'
        config.write_text(
            f'database="db.sqlite3"\nadmin="127.0.0.1:{admin_port}"\n'
            f'dns_udp="127.0.0.1:{dns_port}"\ndoh="127.0.0.1:{doh_port}"\n'
            f'certificate="{cert.name}"\nprivate_key="{key.name}"\nsubscription_ca="{cert.name}"\n'
            'allowed_clients=["127.0.0.0/8"]\nroot_hints="named.root"\n'
        )
        with config.open('a') as f:
            f.write('[warmup]\nenabled=false\nhistory_limit=1\ndomains=["startup.test"]\n')
        # Seed the previous rules schema, including nullable duplicate keys.
        with closing(sqlite3.connect(directory / 'db.sqlite3')) as db, db:
            db.execute('CREATE TABLE rules (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, domain TEXT NOT NULL, record_type TEXT, value TEXT, ttl INTEGER, UNIQUE(kind,domain,record_type,value))')
            for kind, value in [('allow', None), ('block', None), ('forward', '127.0.0.1:53')]:
                db.executemany('INSERT INTO rules(kind,domain,value) VALUES(?,?,?)', [(kind, 'legacy.test', value)] * 2)
            db.execute("INSERT INTO rules(kind,domain,value) VALUES('forward','legacy.test','127.0.0.2:53')")
        subprocess.run([str(BIN), 'init-admin', str(config), 'admin'], input=b'x', check=True, stdout=subprocess.DEVNULL)
        output = (directory / 'server.log').open('w+')
        process = subprocess.Popen([str(BIN), str(config)], stdout=output, stderr=output)
        base = f'http://127.0.0.1:{admin_port}'
        try:
            for _ in range(100):
                try:
                    token = api(base, '/login', {'username': 'admin', 'password': 'x'})['token']
                    break
                except (OSError, KeyError):
                    time.sleep(.05)
            else:
                raise AssertionError('service did not start')
            for proxy in proxies:
                address=f'{proxy.kind}://127.0.0.1:{proxy.server_address[1]}'
                assert api(base,'/proxy/test',{'address':address},token)['elapsed_ms'] >= 0
                assert 'www.cloudflare.com' in proxy.requests[-1]
                proxy.requests.clear()
            assert api(base,'/features',token=token)['settings']['proxy_url'] == ''
            expect_http_error(400, lambda: api(base,'/proxy/test',{'address':''},token))
            expect_http_error(502, lambda: api(base,'/proxy/test',{'address':'http://127.0.0.1:1'},token))
            migrated = api(base, '/rules', token=token)
            assert sorted(r['id'] for r in migrated) == [1, 3, 5, 7], migrated
            for rule in migrated:
                expect_http_error(409, lambda: api(base, '/rules', rule, token))
            def status(): return api(base, '/features', token=token)
            settings = status()['settings']
            original = json.loads(json.dumps(settings))
            def save(): return api(base, '/features', settings, token, 'PUT')
            def doh(packet, method='POST', forwarded='8.8.8.8', path='/dns-query'):
                headers = {'Content-Type': 'application/dns-message', 'X-Forwarded-For':forwarded}
                url = f'https://localhost:{doh_port}{path}'
                if method == 'GET': url += '?dns=' + base64.urlsafe_b64encode(packet).decode().rstrip('=')
                request = urllib.request.Request(url, data=packet if method=='POST' else None, headers=headers, method=method)
                with urllib.request.urlopen(request, context=ssl.create_default_context(cafile=str(cert)), timeout=5) as response:
                    return response.read()
            def portal_call(endpoint, body=None, cookie='', method=None):
                request = urllib.request.Request(f'https://localhost:{doh_port}/portal/api/{endpoint}',
                    data=json.dumps(body).encode() if body is not None else None,
                    headers={'Content-Type':'application/json', 'Cookie':cookie}, method=method)
                with urllib.request.urlopen(request, context=ssl.create_default_context(cafile=str(cert)), timeout=5) as response:
                    return json.load(response), response.headers.get('Set-Cookie', '').split(';')[0]
            def register_portal(username):
                _, cookie = portal_call('register', {'username':username, 'password':'feature-test-password'})
                return cookie, portal_call('me', cookie=cookie)[0]['path']
            member_cookie, member_path = register_portal('policy-member')
            other_cookie, other_path = register_portal('other-member')
            def personal(name, path=member_path, *, qtype=1):
                return doh(query(name, qtype), forwarded='127.0.0.1', path=path)
            def preferences(adguard=False, gfwlist=False):
                values = dict(adguard=adguard, gfwlist=gfwlist)
                assert portal_call('dns-settings', values, member_cookie, 'PUT')[0] == values
            def group(name, paths, proxy=''):
                return {'name': name, 'servers': [{'url': base_upstream+p, 'bootstrap_ips': ['127.0.0.1']} for p in paths], 'proxy': proxy, 'timeout_ms': 1000}
            settings['access']['mode'] = 'open'
            settings['groups'] = [group('default', ['/one', '/two']), group('special', ['/fail'])]
            settings['resolution'].update(mode='doh', group='default', validate_dnssec=False)
            settings['gfwlist'].update(url=base_upstream+'/list', group='special')
            settings['geo'].update(ipv4_url=base_upstream+'/v4', ipv6_url=base_upstream+'/v6')
            save()
            # Real stored configuration: the group name has two trailing spaces.
            settings['groups'][0]['name'] = 'default  '
            settings['gfwlist'].update(enabled=True,group='default')
            settings['resolution'].update(mode='recursive',group='default')
            canonical = save()['settings']
            assert canonical['groups'][0]['name'] == canonical['gfwlist']['group'] == 'default'
            with closing(sqlite3.connect(directory/'db.sqlite3')) as db:
                assert json.loads(db.execute("SELECT value FROM runtime_settings WHERE key='features'").fetchone()[0])['groups'][0]['name'] == 'default'
            settings['groups'][0]['name'] = 'default'
            settings['gfwlist'].update(enabled=False,group='special')
            settings['resolution']['mode'] = 'doh'
            save()
            for i in range(4):
                answer = udp(query(f'rr{i}.test'), dns_port)
                assert rcode(answer) == 0 and not (answer[3] & 0x20), 'unvalidated upstream AD must be cleared'
            assert server.counts['/one'] == 2 and server.counts['/two'] == 2, server.counts
            groups_before = sorted(status()['groups'], key=lambda g: g['name'])
            settings['access']['cidrs'] = ['127.0.0.1/32']
            save()
            assert sorted(status()['groups'], key=lambda g: g['name']) == groups_before
            root = query('.', 2)
            for answer in [udp(root, dns_port), doh(root)]:
                assert rcode(answer) == 0 and answer[12:17] == root[12:] and b'\x02ns\x04test\0' in answer
            before = sum(server.counts.values())
            assert rcode(udp(query('rr0.test'), dns_port)) == 0
            assert sum(server.counts.values()) == before, 'DoH answer cache missed'
            if os.environ.get('RDNS_LATENCY_BASELINE') == '1':
                api(base, '/rules', {'kind':'local', 'domain':'local.test', 'record_type':'A', 'value':'192.0.2.1'}, token)
                for name in ['local.test', 'rr0.test']:
                    packet = query(name)
                    samples = []
                    for _ in range(500):
                        start = time.perf_counter_ns()
                        assert rcode(udp(packet, dns_port)) == 0
                        samples.append((time.perf_counter_ns() - start) / 1e6)
                    samples.sort()
                    print(f'{name} UDP milliseconds (500 sequential): P95={samples[474]:.3f} P99={samples[494]:.3f}')
                return
            # Raising or lowering background concurrency preserves an already warm cache.
            snapshot = api(base, '/cache', token=token)
            changed = {**snapshot['settings'], 'background_concurrency':1, 'refresh_ttl_min_pct':40, 'refresh_ttl_max_pct':50}
            assert api(base,'/cache',changed,token,'PUT')['settings']['background_concurrency']==1
            assert api(base, '/cache', token=token)['disk_entries'] >= snapshot['disk_entries']
            expect_http_error(400, lambda: api(base,'/cache',dict(changed,background_concurrency=0),token,'PUT'))
            server.prefetch_started, server.release_prefetch = threading.Event(),threading.Event()
            packet = query('prefetch-fixture.test')
            old, new = socket.inet_aton('192.0.2.90'),socket.inet_aton('192.0.2.91')
            inserted=time.monotonic()
            assert udp(packet,dns_port).endswith(old)
            assert server.questions[packet[12:]]==1
            # This instance is configured to refresh between 4 and 5 seconds.
            time.sleep(max(0,inserted+5.15-time.monotonic()))
            try:
                assert udp(packet,dns_port).endswith(old)
                assert server.prefetch_started.wait(.45), 'late cache hit did not go to the upstream'
                assert udp(packet,dns_port).endswith(old)
                assert rcode(udp(query('foreground-while-refreshing.test'),dns_port))==0
            finally:
                server.release_prefetch.set()
            for _ in range(30):
                if udp(packet,dns_port).endswith(new): break
                time.sleep(.02)
            else: raise AssertionError('refresh did not publish fresh DNS data')
            assert server.questions[packet[12:]]==2

            shared=query('coalesce-fixture.test')
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                assert all(rcode(response)==0 for response in executor.map(lambda _:udp(shared,dns_port), range(10)))
            assert server.questions[shared[12:]]==1, 'concurrent cache misses did not share a lookup'
            # Local-only warmup uses actual queries and retains the requested RR type.
            local_warm = dict(ns=False,radar=False,regions=[],local_hot_enabled=True,
                              warm_domain_limit=1,local_window_hours=1,local_min_queries=12)
            local_packet=query('local-favorite.test',65)
            for _ in range(14):
                assert rcode(udp(local_packet,dns_port))==0
            for _ in range(60):
                if sum(row['domain']=='local-favorite.test' for row in api(base,'/logs',token=token))>=14:break
                time.sleep(.05)
            else: raise AssertionError('client query log did not persist')
            api(base,'/cache/automation',local_warm,token,'PUT')
            for _ in range(60):
                candidates=api(base,'/cache',token=token)['automation']['warm_candidates']
                if candidates and candidates['local_domains']==1:break
                time.sleep(.05)
            else: raise AssertionError('local hot data not admitted to warmup')
            assert candidates['public_domains']==0
            assert candidates['local_preview']==[{'domain':'local-favorite.test','count':14,'kinds':['HTTPS']}],candidates
            api(base,'/cache/automation',dict(local_warm,local_hot_enabled=False,warm_domain_limit=1000,local_window_hours=24,local_min_queries=3),token,'PUT')
            https = udp(query('ech.test', 65), dns_port)
            assert rcode(https) == 0 and b'ech' in https, 'HTTPS/ECH record lost'

            # Wildcard rules use real DNS requests with an isolated DoH fallback.
            def add_rule(kind, domain, **fields):
                return api(base,'/rules',dict(kind=kind,domain=domain,**fields),token)
            add_rule('block',' *.Wild-Filter.test. ')
            for domain in ['a.wild-filter.test','x.a.wild-filter.test']:
                assert rcode(udp(query(domain),dns_port))==3, domain
            for domain in ['wild-filter.test','notwild-filter.test','a.notwild-filter.test']:
                assert rcode(udp(query(domain),dns_port))==0, domain
            add_rule('allow','*.allowed.wild-filter.test')
            assert rcode(udp(query('a.allowed.wild-filter.test'),dns_port))==0
            assert rcode(udp(query('allowed.wild-filter.test'),dns_port))==3
            expect_http_error(409,lambda:add_rule('block','*.wild-filter.test'))
            for pattern in ['x.*.wild-filter.test','wild-*.test','*.*.test','*. test']:
                expect_http_error(400,lambda:add_rule('block',pattern))
            def import_rules(text, actor=token):
                return api(base, '/rules/import', {'text':text}, actor)
            add_rule('allow','batch.test')
            assert import_rules("""[Rule]
DOMAIN-SUFFIX,batch.test,DIRECT
DOMAIN-SUFFIX,BATCH.TEST.,REJECT
DOMAIN,login.batch.test,DIRECT
""") == {'count':2}
            def rule_status(name):
                return rcode(udp(query(name),dns_port))
            assert rule_status('batch.test') == 3
            assert rule_status('login.batch.test') == 0
            assert rule_status('child.login.batch.test') == 3
            assert rule_status('notbatch.test') == 0
            assert import_rules("""rules:
  - 'DOMAIN-SUFFIX,batch.test,REJECT' # Overrides the earlier exact allow
  - DOMAIN,exact.test,REJECT
""") == {'count':2}
            assert rule_status('login.batch.test') == 3
            assert rule_status('exact.test') == 3
            assert rule_status('child.exact.test') == 0
            assert import_rules(r"""DOMAIN-WILDCARD,pixel-?.example.test,REJECT
DOMAIN-WILDCARD,*.pattern.test,REJECT
DOMAIN-REGEX,^api[0-9]{1,2}\.pattern\.test$,DIRECT
""") == {'count':3}
            assert rule_status('pixel-a.example.test') == 3
            assert rule_status('pixel-ab.example.test') == 0
            assert rule_status('x.y.pattern.test') == 3
            assert rule_status('api12.pattern.test') == 0
            assert rule_status('api123.pattern.test') == 3
            assert rule_status('pattern.test') == 0
            expect_http_error(400, lambda: import_rules('DOMAIN,exact.test,DIRECT\nDOMAIN-REGEX,[,REJECT'))
            expect_http_error(400, lambda: import_rules('DOMAIN,exact.test,DIRECT\nIP-CIDR,192.0.2.0/24,REJECT'))
            assert rule_status('exact.test') == 3
            for name,value in [('*.wild-local.test','192.0.2.50'),('*.deep.wild-local.test','192.0.2.51'),('fixed.deep.wild-local.test','192.0.2.52')]:
                add_rule('local',name,record_type='A',value=value,ttl=60)
            for name,value in [('a.wild-local.test','192.0.2.50'),('b.deep.wild-local.test','192.0.2.51'),('fixed.deep.wild-local.test','192.0.2.52')]:
                answer=udp(query(name),dns_port)
                assert rcode(answer)==0 and answer.endswith(socket.inet_aton(value))
            assert not udp(query('wild-local.test'),dns_port).endswith(socket.inet_aton('192.0.2.50'))
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as forwarder:
                forwarder.bind(('127.0.0.1',0))
                add_rule('forward','*.wild-forward.test',value=f'127.0.0.1:{forwarder.getsockname()[1]}')
                thread=threading.Thread(target=fake_forwarder,args=(forwarder,),daemon=True)
                thread.start()
                assert not udp(query('wild-forward.test'),dns_port).endswith(socket.inet_aton('198.51.100.7'))
                assert udp(query('x.y.wild-forward.test'),dns_port).endswith(socket.inet_aton('198.51.100.7'))
                thread.join(timeout=1)

            # An obsolete download cannot publish after its source changes, and
            # a paused network read must not block unrelated settings writes.
            for path, field, key, endpoint, payload in [
                ('/list', 'gfwlist', 'url', '/gfwlist/refresh', {}),
                ('/v4', 'geo', 'ipv4_url', '/geoip/refresh', {'ip_version': 4}),
            ]:
                server.paused_path = path
                server.download_started, server.resume_download = threading.Event(), threading.Event()
                before = status()
                with concurrent.futures.ThreadPoolExecutor() as executor:
                    old = executor.submit(expect_http_error, 502, lambda: api(base, endpoint, payload, token))
                    try:
                        assert server.download_started.wait(3)
                        settings[field][key] = base_upstream + '/invalid'
                        save()
                        settings[field][key] = base_upstream + path
                        save()
                    finally:
                        server.resume_download.set()
                    old.result()
                server.paused_path = None
                after = status()
                assert after['geo_meta'] == before['geo_meta'] and after['gfwlist'] == before['gfwlist']
                assert after['geo']['ipv4']['available'] == before['geo']['ipv4']['available']
            server.paused_path = '/list'
            server.download_started, server.resume_download = threading.Event(), threading.Event()
            with concurrent.futures.ThreadPoolExecutor() as executor:
                refresh = executor.submit(api, base, '/gfwlist/refresh', {}, token)
                try:
                    assert server.download_started.wait(3)
                    settings['access']['cidrs'] = ['127.0.0.0/8']
                    save()
                finally:
                    server.resume_download.set()
                assert refresh.result()['gfwlist']['count'] == 2
            server.paused_path = None
            settings['gfwlist']['enabled'] = True
            save()
            assert portal_call('dns-settings', cookie=other_cookie)[0]['preferences'] == dict(adguard=False,gfwlist=False)
            assert rcode(personal('blocked.target.test')) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'doh'
            preferences(gfwlist=True)
            assert rcode(personal('blocked.target.test')) == 0
            logs = api(base, '/logs', token=token)
            assert logs[0]['outcome'] == 'gfw_fallback_doh' and logs[0]['upstream'] == 'default', logs[0]
            assert server.counts['/fail'] == 1
            special = next(g for g in status()['groups'] if g['name'] == 'special')
            assert special['servers'][0]['failures'] > 0 and special['servers'][0]['cooldown_until'] > 0
            save()
            assert next(g for g in status()['groups'] if g['name'] == 'special') == special
            personal('safe.blocked.target.test')
            assert server.counts['/fail'] == 1, 'GFWList exception ignored'
            settings['groups'][1] = group('special', ['/one'])
            save()
            domain = 'sub.blocked.target.test'
            assert rcode(personal(domain)) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'gfw_doh'
            assert rcode(personal(domain, other_path)) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'doh'
            assert rcode(doh(query(domain))) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'doh'
            assert rcode(udp(query(domain), dns_port)) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'doh'
            override = 'personal-override.test'
            record, _ = portal_call('dns-records', dict(domain=override, record_type='A',value='192.0.2.88'),member_cookie)
            values = socket.inet_aton('192.0.2.88')
            assert personal(override).endswith(values)
            for outside in [personal(override, other_path), doh(query(override)), udp(query(override), dns_port)]:
                assert rcode(outside) == 0 and not outside.endswith(values)
            portal_call('dns-records/'+str(record['id']), cookie=member_cookie, method='DELETE')
            assert not personal(override).endswith(values)
            preferences()
            assert rcode(personal(domain)) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'doh'
            preferences(gfwlist=True)
            settings['groups'][1] = group('special', ['/slow'])
            settings['resolution']['timeout_ms'] = 300
            save()
            assert rcode(personal('timeout.blocked.target.test')) == 0, 'special group consumed default fallback budget'
            assert api(base, '/logs', token=token)[0]['outcome'] == 'gfw_fallback_doh'
            settings['groups'][1] = group('special', ['/one'])
            settings['resolution']['timeout_ms'] = 15000
            old_count = status()['gfwlist']['count']
            settings['gfwlist']['url'] = base_upstream+'/invalid'
            save()
            expect_http_error(502, lambda: api(base, '/gfwlist/refresh', {}, token))
            assert status()['gfwlist']['count'] == old_count, 'bad update replaced active GFWList'

            settings['gfwlist']['enabled'] = False
            for proxy in proxies:
                settings['proxy_url'] = f'{proxy.kind}://127.0.0.1:{proxy.server_address[1]}'
                settings['groups'][0] = dict(group('default', ['/two']),use_proxy=True)
                save()
                assert rcode(udp(query(f'{proxy.kind}.test'), dns_port)) == 0
                assert proxy.requests, f'{proxy.kind} proxy was bypassed'
            server.resources['/proxy-ads'] = b'||ads.test^'
            settings['adguard']['urls'] = [base_upstream+'/proxy-ads']*2
            settings['gfwlist']['url'] = base_upstream+'/list'
            previous = settings['gfwlist'].copy()
            custom = api(base,'/subscriptions',{'url':base_upstream+'/proxy-ads'},token)['id']
            for enabled in [True,False]:
                settings['proxy_subscriptions'] = enabled
                save()
                for route,payload in [('adguard',{}),('gfwlist',{}),('geoip',{'ip_version':4}),('geoip',{'ip_version':6}),(f'subscriptions/{custom}',{})]:
                    count = len(proxy.requests)
                    api(base,'/'+route+'/refresh',payload,token)
                    assert (len(proxy.requests)>count) == enabled, (route,payload,enabled)
            api(base,f'/subscriptions/{custom}',token=token,method='DELETE')
            settings['gfwlist'].update(previous)
            settings['groups'][0] = group('default', ['/fail', '/two'])
            save()
            assert rcode(udp(query('failover.test'), dns_port)) == 0
            settings['groups'][0] = group('default', ['/slow', '/two'])
            settings['groups'][0]['timeout_ms'] = 300
            save()
            assert rcode(udp(query('timeoutfailover.test'), dns_port)) == 0, 'timed-out source prevented failover'
            settings['groups'][0] = group('default', ['/fail'])
            settings['gfwlist']['enabled'] = True
            settings['groups'][1] = group('special', ['/fail'])
            save()
            assert rcode(personal('noresult.blocked.target.test')) == 2, 'failed GFW routes must not recurse'
            settings['gfwlist']['enabled'] = False
            settings['groups'][0] = group('default', ['/two'])
            save()
            settings['resolution']['mode'] = 'parallel'
            settings['resolution']['priority_ms'] = 25
            save()
            answer = udp(query('parallel.test'), dns_port)
            assert rcode(answer) == 0 and socket.inet_aton('198.51.100.22') in answer, 'parallel lookup missed the /two DoH answer'
            settings['resolution']['mode'] = 'doh'
            save()

            for version in [4, 6]: api(base, '/geoip/refresh', {'ip_version': version}, token)
            assert status()['geo']['ipv4']['available'] and status()['geo']['ipv6']['available']
            # The loaded reader must survive an unrelated settings save even
            # if the backing file is temporarily unavailable.
            ipv4_path = Path(settings['geo']['ipv4_path'])
            offline_path = ipv4_path.with_suffix('.offline')
            ipv4_path.rename(offline_path)
            try:
                settings['access']['cidrs'] = ['127.0.0.1/32']
                save()
                assert api(base, '/geoip/lookup', {'ip':'8.8.8.8'}, token)['location']['country_code'] == 'CN'
            finally:
                offline_path.rename(ipv4_path)
            for ip in ['8.8.8.8', '2001:4860:4860::8888']:
                result = api(base, '/geoip/lookup', {'ip': ip}, token)
                assert result['location']['country_code'] == 'CN' and result['location']['province'] == '广东省', result
            settings['geo']['ipv4_url'] = base_upstream+'/invalid'
            save()
            expect_http_error(502, lambda: api(base, '/geoip/refresh', {'ip_version': 4}, token))
            assert status()['geo']['ipv4']['available'], 'invalid XDB replaced active reader'

            settings['access']['mode'] = 'blacklist'
            settings['access']['cidrs'] = ['127.0.0.0/8']
            save()
            assert rcode(udp(query('denied.test'), dns_port)) == 5
            assert api(base, '/logs', token=token)[0]['outcome'] == 'client_blacklist'
            settings['access'].update(mode='whitelist', cidrs=['10.0.0.0/8'])
            save()
            assert rcode(udp(query('denied2.test'), dns_port)) == 5
            settings['access'].update(mode='open', region_mode='allow', regions=[{'country':'CN','province':'广东省'}], allow_unknown=False)
            save()
            assert rcode(udp(query('unknown.test'), dns_port)) == 5
            with closing(http.client.HTTPSConnection(
                'localhost', doh_port, source_address=('127.0.0.2', 0),
                context=ssl.create_default_context(cafile=str(cert)), timeout=5,
            )) as direct:
                direct.request('POST', '/dns-query', query('untrusted-peer.test'), {
                    'Content-Type': 'application/dns-message', 'X-Forwarded-For': '8.8.8.8',
                })
                response = direct.getresponse()
                assert response.status == 200 and rcode(response.read()) == 5
                assert api(base, '/logs', token=token)[0]['client'] == '127.0.0.2'
            defaults = ['127.0.0.1/32', '::1/128']
            assert status()['settings']['access']['trusted_proxies'] == defaults
            for method in ['GET','POST']:
                forwarded = 'invalid-prefix, 8.8.8.8' if method == 'POST' else '8.8.8.8'
                assert rcode(doh(query(f'geo{method}.test'), method, forwarded)) == 0, 'default proxy source IP was ignored'
                log = api(base, '/logs', token=token)[0]
                assert log['client']=='8.8.8.8' and log['province']=='广东省', log
            settings['access']['trusted_proxies'] = []
            save()
            assert status()['settings']['access']['trusted_proxies'] == []
            assert rcode(doh(query('proxy-trust-disabled.test'))) == 5
            assert api(base, '/logs', token=token)[0]['client'] == '127.0.0.1'
            settings['access']['trusted_proxies'] = defaults
            settings['access']['regions'] = [{'country':'CN','province':'浙江省'}]
            save()
            assert rcode(doh(query('wrongprovince.test'))) == 5
            settings['access'].update(region_mode='block', regions=[{'country':'CN','province':''}])
            save()
            assert rcode(doh(query('countryblocked.test'))) == 5
            settings['access'].update(region_mode='allow', regions=[{'country':'CN','province':'广东省'}])
            settings['access']['allow_unknown'] = True
            save()
            assert rcode(udp(query('unknownallowed.test'), dns_port)) == 0
            assert process.poll() is None, 'settings change restarted the service'
            assert any(region['province']=='广东省' for region in api(base, '/stats', token=token)['regions'])

            # REST role enforcement and persistence across process restart.
            api(base, '/accounts', {'username':'viewer','password':'x','role':'viewer'}, token)
            viewer = api(base, '/login', {'username':'viewer','password':'x'})['token']
            expect_http_error(403, lambda: import_rules('DOMAIN,exact.test,DIRECT', viewer))
            expect_http_error(403, lambda: api(base, '/features', settings, viewer, 'PUT'))
            assert 'groups' not in api(base, '/features', token=viewer)['settings']
            hot = query('recent-hot.test', 65)
            seed = query('startup.test')
            for _ in range(12):
                assert rcode(udp(hot, dns_port)) == 0
            assert not server.questions[seed[12:]]
            process.terminate(); process.wait(timeout=5)
            config.write_text(config.read_text().replace('enabled=false', 'enabled=true'))
            with closing(sqlite3.connect(directory/'db.sqlite3')) as db, db:
                db.execute('DELETE FROM cache_entries')
                # Limit history to a controlled sample even during optional latency runs.
                db.execute("DELETE FROM query_log WHERE domain != 'recent-hot.test'")
            process = subprocess.Popen([str(BIN), str(config)], stdout=output, stderr=output)
            for _ in range(100):
                try:
                    if status()['settings']['access']['allow_unknown']: break
                except OSError: pass
                time.sleep(.05)
            else: raise AssertionError('settings were not persisted')
            automation = api(base, '/cache', token=token)['automation']
            assert automation['settings'] == {'ns': False, 'radar': False, 'global_top_1000': False, 'regions': [], 'local_hot_enabled':False, 'warm_domain_limit':1000,'local_window_hours':24,'local_min_queries':3}
            assert server.questions[hot[12:]] == 1 and server.questions[seed[12:]] == 0
            options = dict(ns=False, radar=False, regions=['TW','US'])
            def configure(options, actor=token): return api(base, '/cache/automation', options, actor, 'PUT')['automation']
            expect_http_error(403, lambda: configure(options, viewer))
            expect_http_error(400, lambda: configure(dict(options,ns=True)))
            expect_http_error(400, lambda: configure(dict(options,radar=True)))
            assert configure(dict(options,token='local-test-token'))['token_configured']
            with closing(sqlite3.connect(directory/'db.sqlite3')) as db, db:
                for region in options['regions']:
                    db.execute('INSERT INTO radar_rankings(region,domains,attempted_at) VALUES(?,?,?)',
                               (region,json.dumps(['radar-hot.test']),int(time.time())))
                snapshot = dict(version=1,hosts={'radar-hot.test':['cdn.radar-hot.test']},updated_at=int(time.time()),attempted_at=int(time.time()),error=None)
                db.execute("INSERT INTO runtime_settings(key,value) VALUES('umbrella_hosts',?)",(json.dumps(snapshot),))
            before_logs = api(base, '/stats', token=token)['total']
            result = configure(dict(options,radar=True))
            assert 'local-test-token' not in json.dumps(result)
            for _ in range(120):
                if all(server.questions[query(name,kind)[12:]] >= 2 for kind in [1,28] for name in ['radar-hot.test','cdn.radar-hot.test']): break
                time.sleep(.05)
            else: raise AssertionError('saved regional rankings did not warm A and AAAA at TTL expiry')
            assert api(base, '/stats', token=token)['total'] == before_logs
            assert not configure(dict(options,token=''))['token_configured']
            settings['adguard'].update(enabled=True,urls=[base_upstream+'/ads',base_upstream+'/hosts'])
            server.resources.update({
                '/ads': (
                    b'! filter\n||ad.test^\n@@||ok.ad.test^\n||ad.test^\n'
                    b'/^regex[0-9]+\\.test$/\n||pixel-*.test^\n'
                    b'@@||pixel-ok*.test^\n@@/^safe[0-9]+\\.pixel-metrics\\.test$/\n'
                    b'||limited.test^$dnstype=A\n/regex/$denyallow=allowed.test'
                ),
                '/hosts':b'0.0.0.0 tracker.test',
            })
            save()
            adguard = api(base, '/adguard/refresh', {}, token)['adguard']
            assert (adguard['count'], adguard['exceptions'], adguard['skipped']) == (5, 3, 1), adguard
            assert rcode(personal('child.ad.test')) == 0
            preferences(adguard=True, gfwlist=True)
            assert rcode(personal('child.ad.test')) == 3
            assert rcode(personal('child.ad.test', other_path)) == 0
            assert rcode(doh(query('child.ad.test'))) == 0
            assert rcode(udp(query('child.ad.test'), dns_port)) == 0
            assert rcode(personal('ok.ad.test')) == 0
            assert rcode(personal('tracker.test')) == 3
            assert rcode(personal('regex123.test')) == 3
            assert rcode(personal('host.regex123.test')) == 0
            assert rcode(personal('deep.pixel-metrics.test')) == 3
            assert rcode(personal('badpixel-metrics.test')) == 0
            assert rcode(personal('pixel-okay.test')) == 0
            assert rcode(personal('safe1.pixel-metrics.test')) == 0
            assert rcode(personal('limited.test', qtype=1)) == 3
            assert rcode(personal('limited.test', qtype=28)) == 0
            server.resources['/hosts'] = b'invalid'
            expect_http_error(502, lambda: api(base,'/adguard/refresh',{},token))
            assert rcode(personal('tracker.test')) == 3
            preferences(gfwlist=True)
            assert rcode(personal('tracker.test')) == 0
            preferences(adguard=True, gfwlist=True)
            settings['adguard']['enabled'] = False
            save()
            assert rcode(personal('tracker.test')) == 0
            assert status()['gfwlist']['count'] == old_count
            assert api(base, '/geoip/lookup', {'ip':'8.8.8.8'}, token)['location']['country_code'] == 'CN'
            # The scheduler must refresh a due source on startup without a manual request.
            settings['gfwlist'].update(enabled=True, url=base_upstream+'/list')
            # A failed download after startup must retain and recompile the cached patterns.
            settings['adguard']['enabled'] = True
            save()
            server.resources['/list'] = base64.b64encode(b'[AutoProxy 0.2.9]\n||scheduled.target.test\n')
            previous_updates = server.counts['GET/list']
            with closing(sqlite3.connect(directory/'db.sqlite3')) as connection, connection:
                connection.execute("UPDATE runtime_settings SET value=? WHERE key='gfwlist_meta'", (json.dumps({'attempted_at':0}),))
            process.terminate(); process.wait(timeout=5)
            process = subprocess.Popen([str(BIN), str(config)], stdout=output, stderr=output)
            for _ in range(100):
                try:
                    if status()['gfwlist']['count']==1 and server.counts['GET/list'] > previous_updates: break
                except OSError: pass
                time.sleep(.05)
            else: raise AssertionError('scheduled GFWList update did not run')
            assert rule_status('login.batch.test') == 3
            assert rule_status('child.exact.test') == 0
            assert rule_status('x.y.pattern.test') == 3
            assert rule_status('api12.pattern.test') == 0
            assert rcode(personal('regex123.test')) == 3
            assert rcode(personal('safe1.pixel-metrics.test')) == 0
            assert portal_call('dns-settings', cookie=member_cookie)[0]['preferences'] == dict(adguard=True,gfwlist=True)
            assert rcode(personal('scheduled.target.test'))==0
            assert api(base, '/logs', token=token)[0]['outcome']=='gfw_fallback_doh', 'scheduled list match did not use the configured default DoH fallback'
            def upload(source, data, actor=token):
                request = urllib.request.Request(
                    base + '/api/v1/sources/' + source, data=data,
                    headers={'Authorization':f'Bearer {actor}', 'Content-Type':'application/octet-stream'},
                )
                with urllib.request.urlopen(request, timeout=8) as response:
                    return json.load(response)
            expect_http_error(403, lambda: upload('adguard/upload', b'||manual-ad.test^', viewer))
            assert upload('adguard/upload', b'||manual-ad.test^')['adguard']['meta']['manual']
            assert rcode(personal('manual-ad.test')) == 3
            assert rcode(personal('tracker.test')) == 0
            expect_http_error(400, lambda: upload('adguard/upload', b'bad data'))
            assert rcode(personal('manual-ad.test')) == 3
            text = b'[AutoProxy 0.2.9]\n||manual-route.test\n'
            assert upload('gfwlist/upload', text)['gfwlist']['meta']['manual']
            assert rcode(personal('manual-route.test')) == 0
            assert api(base, '/logs', token=token)[0]['outcome'] == 'gfw_fallback_doh'
            for version in (4, 6):
                payload = upload(f'geoip{version}/upload', xdb(version))
                assert payload['geo_meta'][str(version)]['manual']
                expect_http_error(400, lambda: upload(f'geoip{version}/upload', xdb(10-version)))
                assert status()['geo_meta'][str(version)]['manual']
            assert api(base, '/geoip/lookup', {'ip':'8.8.8.8'}, token)['location']['country_code'] == 'CN'
            first = upload('custom/upload?name=local-rules.txt', b'first-custom.test\n')
            second = upload('custom/upload?name=local-rules.txt', b'second-custom.test\n')
            assert first['id'] == second['id'] and second['count'] == 1
            assert rule_status('first-custom.test') == 0
            assert rule_status('second-custom.test') == 3
            def diagnostic(name, actor=token):
                return api(base, '/dns/lookup', {'domain':name,'qtype':'A'}, actor)
            expect_http_error(401, lambda: diagnostic('batch.test', None))
            for name, reason in (
                ('batch.test', 'imported_rule'),
                ('a.wild-filter.test', 'blacklist'),
                ('second-custom.test', 'subscription'),
                ('upstream-missing.test', None),
            ):
                diagnosis = diagnostic(name, viewer)
                assert diagnosis['response']['rcode'] == 'NXDOMAIN', diagnosis
                assert diagnosis['block_reason'] == reason, diagnosis
            result, _ = portal_call('lookup', {'domain':'manual-ad.test','qtype':'A'}, member_cookie)
            assert result['response']['rcode'] == 'NXDOMAIN' and result['block_reason'] == 'adguard'
            assert diagnostic('manual-ad.test')['block_reason'] is None
            simulated = api(base, '/dns/lookup', {'domain':'manual-ad.test','qtype':'A','adguard':True}, token)
            assert simulated['response']['rcode'] == 'NXDOMAIN' and simulated['block_reason'] == 'adguard'
            expect_http_error(400, lambda: api(base, f"/subscriptions/{second['id']}/refresh", {}, token))

            # Even a due subscription must retain its manual file across startup.
            with closing(sqlite3.connect(directory/'db.sqlite3')) as connection, connection:
                for key in ('adguard_meta', 'gfwlist_meta'):
                    connection.execute("UPDATE runtime_settings SET value=json_set(value,'$.attempted_at',0) WHERE key=?", (key,))
            previous_downloads = [server.counts['GET'+name] for name in ('/list','/ads')]
            process.terminate(); process.wait(timeout=5)
            process = subprocess.Popen([str(BIN), str(config)], stdout=output, stderr=output)
            for _ in range(100):
                try:
                    assert status()['gfwlist']['meta']['manual']
                    break
                except OSError:
                    time.sleep(.05)
            else: raise AssertionError('service did not restart with uploaded sources')
            assert rcode(personal('manual-ad.test')) == 3
            assert rule_status('second-custom.test') == 3
            assert [server.counts['GET'+name] for name in ('/list','/ads')] == previous_downloads
            assert not api(base, '/gfwlist/refresh', {}, token)['gfwlist']['meta']['manual']
            expect_http_error(502, lambda: api(base, '/geoip/refresh', {'ip_version':4}, token))
            assert status()['geo_meta']['4']['manual']
            settings['geo']['ipv4_url'] = base_upstream+'/v4'
            save()
            for version in (4, 6):
                assert not api(base, '/geoip/refresh', {'ip_version':version}, token)['geo_meta'][str(version)]['manual']
            assert status()['adguard']['meta']['manual']
            if os.environ.get('RDNS_FEATURE_UI') == '1':
                cache_before = api(base, '/cache', token=token)['settings']
                subprocess.run(['node', str(Path(__file__).with_name('feature-ui-smoke.mjs'))], check=True,
                    env={**os.environ, 'RDNS_UI_BASE':base, 'RDNS_UI_UPSTREAM':base_upstream})
                assert api(base, '/cache', token=token)['settings'] == cache_before
            print('PASS: DoH round robin/cache/ECH, GFWList exceptions/fallback/retained updates, HTTP+SOCKS5 tunnels, IPv4+IPv6 XDB, access modes/regions, roles and restart persistence')
        except Exception:
            output.flush(); output.seek(0)
            print(output.read()[-6000:])
            raise
        finally:
            process.terminate(); process.wait(timeout=5)
            output.close()
            server.shutdown()
            for proxy in proxies: proxy.shutdown()


if __name__ == '__main__':
    run()
