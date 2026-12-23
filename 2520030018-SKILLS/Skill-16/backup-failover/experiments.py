import argparse
import hashlib
import heapq
import ipaddress
import json
import math
import os
import re
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

BASE = Path(__file__).resolve().parent
ARGS = argparse.ArgumentParser()
ARGS.add_argument('skill', type=int)
ARGS.add_argument('action')
OPTIONS = ARGS.parse_args()
TAG = f'{OPTIONS.skill}-{OPTIONS.action}'
RESULT = {}
LOG = BASE / f'{TAG}.log'


def say(*values):
    line = ' '.join(map(str, values))
    print(line, flush=True)
    with LOG.open('a') as f:
        f.write(line + '\n')


def capture(stage):
    (BASE / f'{TAG}-{stage}.ready').touch()
    deadline = time.monotonic() + 45
    while not (BASE / f'{TAG}-{stage}.continue').exists():
        if time.monotonic() > deadline:
            raise TimeoutError(f'Capture checkpoint {stage}')
        time.sleep(.025)


def command(*args, show=True, check=True, timeout=35, stdin=None, output=True):
    args = [str(a) for a in args]
    if show: say('$', ' '.join(args))
    p = subprocess.run(args, input=stdin, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=timeout)
    if p.stdout:
        if output and show: say(p.stdout.rstrip())
        else:
            with LOG.open('a') as f: f.write('$ '+' '.join(args)+'\n'+p.stdout)
    if check and p.returncode:
        raise RuntimeError(f'Command failed ({p.returncode}): {args}\n{p.stdout}')
    return p


def ns(name, *args, **kwargs):
    return command('ip','netns','exec',name,*args,**kwargs)


@contextmanager
def topology(names, links):
    processes=[]
    try:
        for name in names:
            command('ip','netns','add',name,show=False)
            ns(name,'ip','link','set','lo','up',show=False)
        for a,b,ia,ib,aa,ab in links:
            command('ip','link','add',ia,'type','veth','peer','name',ib,show=False)
            for name,interface,address in ((a,ia,aa),(b,ib,ab)):
                command('ip','link','set',interface,'netns',name,show=False)
                ns(name,'ip','link','set',interface,'up',show=False)
                if address: ns(name,'ip','addr','add',address,'dev',interface,show=False)
        say('Isolated Ubuntu topology:', ', '.join(names))
        yield processes
    finally:
        for p in processes:
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=4)
                except subprocess.TimeoutExpired: p.kill();p.wait()
        for name in reversed(names):
            for pid in command('ip','netns','pids',name,show=False,check=False).stdout.split():
                try: os.kill(int(pid),15)
                except ProcessLookupError: pass
            command('ip','netns','del',name,show=False,check=False)


def pair(k, aa=None, ab=None):
    a,b=f'cn{k}a',f'cn{k}b'
    return a,b,topology([a,b],[(a,b,'va','vb',aa or f'10.{k}.0.1/24',ab or f'10.{k}.0.2/24')])


def bg(procs,name,*args,show=True):
    args=[str(a) for a in args]
    if show: say('$ ip netns exec',name,' '.join(args),'&')
    p=subprocess.Popen(['ip','netns','exec',name,*args],stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT,text=True)
    procs.append(p);time.sleep(.25)
    if p.poll() not in (None,0): raise RuntimeError(p.communicate()[0])
    return p


def reassembly():
    expected=1000; buffer={}; delivered=bytearray()
    for seq,data in [(1005,b'WORLD'),(1010,b'!!!'),(1000,b'HELLO'),(1000,b'HELLO'),(1011,b'!!cd')]:
        for i,value in enumerate(data,seq):
            if i>=expected: buffer.setdefault(i,value)
        while expected in buffer:
            delivered.append(buffer.pop(expected));expected+=1
        say(f'Segment {seq}: {data.decode():5} | ACK={expected} | delivered={delivered.decode()}')
    assert delivered==b'HELLOWORLD!!!cd' and expected==1015
    say('Reassembly, duplicate suppression, overlap trimming: PASS')
    RESULT.update(delivered=delivered.decode(),ack=expected)


def tcp(mode):
    name=f'cntun{mode}'
    with topology([name],[]) as procs:
        ns(name,'ip','tuntap','add','dev','tun0','mode','tun',show=False)
        ns(name,'ip','addr','add','10.90.0.1/24','dev','tun0',show=False)
        ns(name,'ip','link','set','tun0','up',show=False)
        say('TUN: Linux 10.90.0.1 <-> Python TCP 10.90.0.2:8080')
        if mode=='impaired':
            ns(name,'tc','qdisc','add','dev','tun0','root','netem','delay','50ms','20ms','loss','10%')
        stack=bg(procs,name,'python3','-u',BASE/'tun_tcp.py',mode)
        payload=(b'Hello CNNP TCP state test!' if mode=='normal' else
                 b'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' if mode!='impaired' else
                 b''.join(f'line-{i:02d}\n'.encode() for i in range(1,51)))
        script=('import socket; s=socket.create_connection(("10.90.0.2",8080),10); '
                's.settimeout(15); payload='+repr(payload)+'; s.sendall(payload); data=b""; '
                'exec("while len(data)<len(payload):\\n chunk=s.recv(4096)\\n if not chunk: break\\n data+=chunk"); '
                'print("Client echo bytes:",len(data),"verified:",data==payload); '
                'print("Unique line IDs:",len(set(data.splitlines()))); assert data==payload; '
                's.shutdown(socket.SHUT_WR); print("EOF:",s.recv(1)); s.close()')
        say('$ Linux TCP echo client -> 10.90.0.2:8080')
        response=ns(name,'python3','-c',script,show=False,timeout=25)
        output=stack.communicate(timeout=10)[0]
        for line in output.splitlines():
            if mode=='impaired' and line.startswith('RTT sample'):
                continue
            if mode=='fast' and line.startswith('Duplicate ACK') and not line.endswith(('count 1','count 2','count 3')):
                continue
            say(line[:150])
        say(response.stdout.rstrip())
        assert 'verified: True' in response.stdout and 'STATE CLOSED' in output
        if mode=='timeout': assert 'TIMEOUT RETRANSMIT' in output
        if mode=='fast': assert 'FAST RETRANSMIT' in output
        if mode=='impaired':
            ns(name,'tc','-s','qdisc','show','dev','tun0')
            assert 'Unique line IDs: 50' in response.stdout
        RESULT.update(mode=mode,bytes=len(payload),verified=True,stack=output,
                      unique_lines=len(set(payload.splitlines())))


def estimator():
    srtt=var=None;rto=1000; values=[]
    say('Initial RTO: 1000 ms | min 200 ms | max 60000 ms')
    for sample in (100,140,60):
        if srtt is None: srtt=sample;var=sample/2
        else: var=.75*var+.25*abs(srtt-sample);srtt=.875*srtt+.125*sample
        rto=max(200,min(60000,srtt+4*var));values.append(rto)
        say(f'RTT={sample:3} ms SRTT={srtt:7.3f} RTTVAR={var:6.3f} RTO={rto:8.3f} ms')
    backoff=[]
    for n in (1,2):
        rto=min(60000,2*rto);backoff.append(rto);say(f'Timeout {n}: RTO={rto:.3f} ms')
    assert values==[300,295,286.875]
    RESULT.update(rto=values,backoff=backoff)


def perf_summary(data,intervals=True):
    receiver=data['end']['sum_received']['bits_per_second']/1e6
    sender=data['end']['sum_sent']['bits_per_second']/1e6
    retrans=data['end']['sum_sent'].get('retransmits',0)
    for interval in data['intervals'] if intervals else []:
        streams=interval['streams']
        cwnd=' '.join(f'{s.get("snd_cwnd",0)/1024:.1f}' for s in streams)
        rate=interval['sum']['bits_per_second']/1e6
        say(f'{interval["sum"]["start"]:4.1f}-{interval["sum"]["end"]:4.1f}s  {rate:6.2f} Mbit/s  cwnd KiB: {cwnd}')
    say(f'Sender {sender:.2f} Mbit/s | Receiver {receiver:.2f} Mbit/s | retransmits {retrans}')
    return receiver,sender,retrans


def ping_stats(output):
    match=re.search(r'= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms',output)
    if not match: raise RuntimeError('Ping RTT statistics missing')
    for line in output.splitlines():
        if 'packets transmitted' in line or 'rtt min' in line: say(line)
    return float(match.group(2))


def buffer_trial(limit, loaded=True, brief=False):
    a,b,top=pair(11)
    with top as procs:
        for name, interface in [(a,'va'),(b,'vb')]:
            ns(name,'ethtool','-K',interface,'tso','off','gso','off','gro','off',show=False)
        say('TSO, GSO and GRO off on both veth interfaces')
        ns(a,'tc','qdisc','add','dev','va','root','netem','delay','30ms','rate','5mbit','limit',limit,show=not brief)
        ns(b,'tc','qdisc','add','dev','vb','root','netem','delay','30ms',show=False)
        bg(procs,b,'iperf3','-s','-1',show=False)
        ping=bg(procs,a,'ping','-c','10','-i','.4','10.11.0.2',show=False) if loaded else None
        raw=ns(a,'iperf3','-c','10.11.0.2','-C','reno','-P','2','-t','6','-J',output=False,show=not brief)
        receiver,sender,retrans=perf_summary(json.loads(raw.stdout),intervals=not brief)
        probe=ping.communicate(timeout=15)[0] if loaded else ns(a,'ping','-c','3','10.11.0.2',output=False).stdout
        say('Loaded RTT probes' if loaded else 'Post-test RTT probes')
        rtt=ping_stats(probe)
        qdisc=ns(a,'tc','-s','qdisc','show','dev','va',show=not brief)
        drops=int(re.search(r'dropped (\d+)',qdisc.stdout).group(1))
        RESULT.update(limit=limit,receiver=receiver,sender=sender,retrans=retrans,mean_rtt=rtt,drops=drops,loaded=loaded)


def buffer_compare():
    measurements=[]
    for limit in (10,200):
        say('Loaded buffer test, queue limit:', limit, 'packets')
        buffer_trial(limit,loaded=True,brief=True)
        measurements.append(dict(RESULT))
    say('\nQueue limit   Receiver Mbit/s   Mean RTT ms   Drops')
    for item in measurements:
        say(f'{item["limit"]:11}   {item["receiver"]:15.2f}   {item["mean_rtt"]:11.3f}   {item["drops"]:5}')
    RESULT.clear();RESULT['measurements']=measurements


def mathis_trial(loss):
    a,b,top=pair(12)
    prediction=1.22*1460*8/(.04*math.sqrt(loss))/1e6
    with top as procs:
        ns(a,'tc','qdisc','add','dev','va','root','netem','delay','20ms','loss',f'{loss*100:g}%')
        ns(b,'tc','qdisc','add','dev','vb','root','netem','delay','20ms',show=False)
        say(f'Mathis prediction: {prediction:.2f} Mbit/s (MSS=1460, RTT=40 ms)')
        ping=ns(a,'ping','-c','3','10.12.0.2',output=False)
        rtt=ping_stats(ping.stdout)
        bg(procs,b,'iperf3','-s','-1',show=False)
        raw=ns(a,'iperf3','-c','10.12.0.2','-C','reno','-M','1460','-t','6','-J',output=False)
        receiver,sender,retrans=perf_summary(json.loads(raw.stdout))
        RESULT.update(loss=loss,prediction=prediction,receiver=receiver,sender=sender,mean_rtt=rtt,retrans=retrans)


def tls():
    a,b,top=pair(12)
    cert,key=BASE/'tls-cert.pem',BASE/'tls-key.pem'
    with top as procs:
        command('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=cnnp-lab','-keyout',key,'-out',cert,output=False)
        bg(procs,b,'openssl','s_server','-accept','8443','-cert',cert,'-key',key,'-www',show=False)
        response=ns(a,'openssl','s_client','-connect','10.12.0.2:8443','-CAfile',cert,'-verify_hostname','cnnp-lab','-verify_return_error','-brief',stdin='Q\n')
        assert 'Verification: OK' in response.stdout
        RESULT.update(protocol=re.search(r'Protocol version: (.*)',response.stdout).group(1),
                      cipher=re.search(r'Ciphersuite: (.*)',response.stdout).group(1),verified=True)


def vlsm():
    block=ipaddress.ip_network('10.13.0.0/24');cursor=int(block.network_address);allocations=[]
    for name,hosts in [('Engineering',100),('Operations',50),('Sales',25),('Admin',12),('WAN',2)]:
        prefix=32-math.ceil(math.log2(hosts+2));network=ipaddress.ip_network((cursor,prefix))
        allocations.append(network);cursor+=network.num_addresses
        say(f'{name:11} {network!s:16} required={hosts:3} usable={network.num_addresses-2:3}')
        say(f'  Host range: {network.network_address+1} to {network.broadcast_address-1}')
    overlap=any(a.overlaps(b) for i,a in enumerate(allocations) for b in allocations[i+1:])
    free=int(block.broadcast_address)+1-cursor
    say('Overlapping allocations:',overlap)
    say('Unallocated addresses:',free)
    say('Exact summaries:',', '.join(map(str,ipaddress.collapse_addresses(allocations))))
    say('Aggregate:',block)
    assert not overlap and free==12
    RESULT.update(free=free,overlap=overlap,aggregate=str(block),networks=list(map(str,allocations)))


def dhcp():
    a,b='cn14a','cn14b'
    lease=BASE/'client.leases';pid=BASE/'client.pid';hook=BASE/'dhcp-hook.sh'
    hook.write_text('#!/bin/sh\ncase "$reason" in BOUND|RENEW|REBIND) ip addr replace "$new_ip_address/24" dev "$interface"; ip route replace default via "$new_routers" dev "$interface";; esac\n')
    hook.chmod(0o755)
    with topology([a,b],[(a,b,'va','vb','192.168.14.1/24',None)]) as procs:
        args=['dhclient','-d','-1','-v','-sf',hook,'-lf',lease,'-pf',pid,'vb']
        say('DHCP server deliberately stopped')
        failure=ns(b,'timeout','6',*args,check=False,show=False)
        for line in failure.stdout.splitlines():
            if 'DHCPDISCOVER' in line or 'No DHCPOFFERS' in line: say(line)
        say('Attempt exit:',failure.returncode)
        before=ns(b,'ip','-br','addr','show','dev','vb')
        assert '192.168.14.' not in before.stdout
        capture('failure')
        server=bg(procs,a,'dnsmasq','--no-daemon','--user=root','--group=root','--port=0','--interface=va','--bind-interfaces','--dhcp-range=192.168.14.100,192.168.14.150,255.255.255.0,1h','--dhcp-option=3,192.168.14.1','--dhcp-leasefile='+str(BASE/'dnsmasq.leases'),'--log-dhcp',show=False)
        say('$ dnsmasq --interface=va --dhcp-range=192.168.14.100,192.168.14.150,255.255.255.0,1h')
        say('$ dhclient -d -1 -v vb')
        client=ns(b,'timeout','8',*args,check=False,show=False)
        for line in client.stdout.splitlines():
            if any(token in line for token in ('DHCPDISCOVER','DHCPOFFER','DHCPREQUEST','DHCPACK','bound to')): say(line)
        address=ns(b,'ip','-br','addr','show','dev','vb')
        route=ns(b,'ip','route','show')
        capture('lease')
        ping=ns(b,'ping','-c','2','192.168.14.1')
        server.terminate();server_output=server.communicate(timeout=5)[0]
        for line in server_output.splitlines():
            if re.search(r'DHCP(DISCOVER|OFFER|REQUEST|ACK)\(va\)',line): say(line)
        ip=re.search(r'192\.168\.14\.\d+/24',address.stdout).group(0)
        assert 'default via 192.168.14.1' in route.stdout and '2 received' in ping.stdout
        RESULT.update(lease=ip,gateway='192.168.14.1',verified=True,failure=failure.returncode)


def lpm_spf():
    routes=[('0.0.0.0/0','default'),('10.0.0.0/8','R1'),('10.1.0.0/16','R2'),('10.1.2.0/24','R3')]
    for address in ('10.1.2.50','10.1.3.1','10.2.0.1','8.8.8.8'):
        prefix,router=max([(ipaddress.ip_network(n),r) for n,r in routes if ipaddress.ip_address(address) in ipaddress.ip_network(n)],key=lambda pair:pair[0].prefixlen)
        say(f'Lookup {address:12} -> {str(prefix):16} via {router}')
    graph={'A':{'B':2,'C':5},'B':{'A':2,'C':1,'D':5},'C':{'A':5,'B':1,'D':1},'D':{'B':5,'C':1}}
    queue=[(0,'A',[])];done={}
    say('Dijkstra SPF from router A')
    while queue:
        cost,node,path=heapq.heappop(queue)
        if node in done:continue
        done[node]=cost;path=path+[node];say('Node',node,'cost',cost,'path','-'.join(path))
        for nxt,w in graph[node].items():heapq.heappush(queue,(cost+w,nxt,path))
    assert done=={'A':0,'B':2,'C':3,'D':4}
    RESULT.update(costs=done)


def count_infinity():
    a,b=16,2
    say('Destination failed. RIP infinity = 16.')
    say('Round  Router-A  Router-B')
    for i in range(1,16):
        a=min(16,b+1);b=min(16,a+1);say(f'{i:5}  {a:8}  {b:8}')
        if a==b==16:break
    assert i==8
    say('Both routers mark the destination unreachable.')
    RESULT.update(round=i,metric=16)


def nat():
    a,r,b='cn16a','cn16r','cn16b'
    with topology([a,r,b],[(a,r,'va','vr1','10.16.0.2/24','10.16.0.1/24'),(r,b,'vr2','vb','192.0.2.1/24','192.0.2.2/24')]):
        ns(a,'ip','route','add','default','via','10.16.0.1',show=False)
        ns(r,'sysctl','-w','net.ipv4.ip_forward=1',show=False)
        say('Before source NAT: external host has no private return route.')
        before=ns(a,'ping','-c','2','-W','1','192.0.2.2',check=False)
        ns(r,'nft','add','table','ip','cnnp_nat',show=False)
        ns(r,'nft','add','chain','ip','cnnp_nat','postrouting','{ type nat hook postrouting priority srcnat; }',show=False)
        ns(r,'nft','add','rule','ip','cnnp_nat','postrouting','oifname','vr2','counter','masquerade')
        after=ns(a,'ping','-c','2','192.0.2.2')
        ns(r,'nft','list','table','ip','cnnp_nat')
        assert '0 received' in before.stdout and '2 received' in after.stdout
        RESULT.update(before=0,after=2)


def route_repair():
    a,b,top=pair(16)
    with top:
        ns(b,'ip','addr','add','192.0.2.2/32','dev','lo',show=False)
        ns(a,'ip','route','add','192.0.2.2/32','via','10.16.0.2')
        ns(a,'ping','-c','1','192.0.2.2',output=False)
        ns(a,'ip','route','del','192.0.2.2/32');start=time.monotonic()
        fail=ns(a,'ping','-c','1','-W','1','192.0.2.2',check=False)
        time.sleep(.2)
        ns(a,'ip','route','add','192.0.2.2/32','via','10.16.0.2')
        ns(a,'ping','-c','1','192.0.2.2')
        recovery=(time.monotonic()-start)*1000
        say(f'Explicit route restoration + successful probe: {recovery:.2f} ms')
        assert fail.returncode!=0
        RESULT.update(recovery_ms=recovery,failed_probe=fail.returncode)


def vxlan():
    a,b,top=pair(16)
    with top:
        for n,local,remote,dev,addr in [(a,'10.16.0.1','10.16.0.2','va','172.16.16.1/24'),(b,'10.16.0.2','10.16.0.1','vb','172.16.16.2/24')]:
            ns(n,'ip','link','add','vx16','type','vxlan','id','16','local',local,'remote',remote,'dev',dev,'dstport','4789',show=False)
            ns(n,'ip','addr','add',addr,'dev','vx16',show=False)
            ns(n,'ip','link','set','vx16','up',show=False)
        link=ns(a,'ip','-br','link','show','vx16')
        mtu=ns(a,'cat','/sys/class/net/vx16/mtu')
        good=ns(a,'ping','-c','1','-M','do','-s','1422','172.16.16.2')
        bad=ns(a,'ping','-c','1','-M','do','-s','1472','172.16.16.2',check=False)
        assert '1450' in mtu.stdout and bad.returncode!=0
        RESULT.update(mtu=int(mtu.stdout.strip()),good=1422,bad=1472)


def backup():
    a,b='cn16fa','cn16fb'
    with topology([a,b],[(a,b,'v1a','v1b','10.66.1.1/24','10.66.1.2/24'),(a,b,'v2a','v2b','10.66.2.1/24','10.66.2.2/24')]):
        ns(b,'ip','addr','add','10.66.99.1/32','dev','lo',show=False)
        for gw,metric in [('10.66.1.2','10'),('10.66.2.2','100')]: ns(a,'ip','route','add','10.66.99.1/32','via',gw,'metric',metric)
        ns(a,'ip','route','get','10.66.99.1')
        ns(a,'ping','-c','1','10.66.99.1',output=False)
        ns(a,'sysctl','-w','net.ipv4.conf.all.ignore_routes_with_linkdown=1',show=False)
        ns(a,'ip','link','set','v1a','down');start=time.monotonic()
        selected=ns(a,'ip','route','get','10.66.99.1')
        say('Probing at 50 ms intervals after primary link withdrawal')
        probe=None
        for attempt in range(1,11):
            time.sleep(.05)
            probe=ns(a,'ping','-c','1','-W','1','10.66.99.1',check=False)
            if probe.returncode==0:break
        elapsed=(time.monotonic()-start)*1000
        say(f'First successful backup probe: {elapsed:.2f} ms (attempt {attempt})')
        assert 'via 10.66.2.2' in selected.stdout
        assert probe.returncode==0
        RESULT.update(recovery_ms=elapsed,backup='10.66.2.2',probe_interval_ms=50,attempt=attempt)


actions={(9,'reassembly'):reassembly,(9,'tcp'):lambda:tcp('normal'),
         (10,'estimator'):estimator,(10,'timeout'):lambda:tcp('timeout'),(10,'fast'):lambda:tcp('fast'),(10,'impaired'):lambda:tcp('impaired'),
         (11,'small'):lambda:buffer_trial(10),(11,'large'):lambda:buffer_trial(200),
         (11,'small-unloaded'):lambda:buffer_trial(10,False),(11,'large-unloaded'):lambda:buffer_trial(200,False),
         (11,'compare'):buffer_compare,
         (12,'low-loss'):lambda:mathis_trial(.001),(12,'high-loss'):lambda:mathis_trial(.01),(12,'tls'):tls,
         (13,'vlsm'):vlsm,(14,'dhcp'):dhcp,(15,'lpm-spf'):lpm_spf,(15,'count-infinity'):count_infinity,
         (16,'nat'):nat,(16,'repair'):route_repair,(16,'vxlan'):vxlan,(16,'backup'):backup}
say(f'CNNP SKILL {OPTIONS.skill} | Roll 2520030018 | {OPTIONS.action}')
actions[(OPTIONS.skill,OPTIONS.action)]()
say('Experiment checks passed.')
(BASE/f'{TAG}.json').write_text(json.dumps(RESULT,indent=2))
capture('complete')
