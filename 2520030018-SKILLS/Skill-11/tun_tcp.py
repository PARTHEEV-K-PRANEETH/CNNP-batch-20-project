import os,socket,struct,fcntl,time,select,sys,random
from collections import OrderedDict
IP_SRC=socket.inet_aton('10.90.0.2')
IP_DST=socket.inet_aton('10.90.0.1')
def checksum(data):
    if len(data)%2:data+=b'\x00'
    s=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535
fd=os.open('/dev/net/tun',os.O_RDWR)
fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'tun0',0x1001))
mode=sys.argv[1]
state='LISTEN'; remote=0; snd=1000; nxt=0; buf={}; pending=OrderedDict(); dup=0; lastack=1000; dropped=False; rto=1.0; srtt=None; var=None; fin_sent=0
rng=random.Random(7)
def emit(seq,ack,flags,data=b''):
    tcp=struct.pack('!HHIIBBHHH',8080,remote,seq,ack,80,flags,65535,0,0)+data
    pseudo=IP_SRC+IP_DST+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),234,0,64,6,0,IP_SRC,IP_DST)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    os.write(fd,ip+tcp)
def send_data(data):
    global snd,dropped
    seq=snd; snd+=len(data)
    if (mode in ('timeout','fast') and not dropped) or (mode=='impaired' and rng.random()<.1):
        dropped=True
        print('Injected drop seq',seq,'length',len(data),flush=True)
    else: emit(seq,nxt,0x18,data)
    pending[seq]=[data,time.monotonic(),False]
print('STATE LISTEN mode',mode,flush=True)
end=time.monotonic()+40
while time.monotonic()<end:
    ready,_,_=select.select([fd],[],[],.02)
    if ready:
        packet=os.read(fd,65535)
        if len(packet)<40 or packet[9]!=6:continue
        off=(packet[0]&15)*4
        sport,dport,seq,ack,offset,flags,win,cs,urg=struct.unpack('!HHIIBBHHH',packet[off:off+20])
        if dport!=8080:continue
        data=packet[off+(offset>>4)*4:]
        if flags&2 and state=='LISTEN':
            remote=sport;nxt=seq+1;emit(snd,nxt,0x12);snd+=1;state='SYN_RCVD';print('STATE SYN_RCVD SYN-ACK seq',snd-1,'ack',nxt,flush=True);continue
        if flags&2 and state=='SYN_RCVD' and sport==remote:
            emit(snd-1,nxt,0x12);continue
        if sport!=remote:continue
        if state=='SYN_RCVD' and flags&16:
            state='ESTABLISHED';lastack=ack;print('STATE ESTABLISHED ack',ack,flush=True)
        if flags&16 and pending:
            if ack>lastack:
                dup=0;lastack=ack
                for key in list(pending):
                    d,ts,retr=pending[key]
                    if key+len(d)<=ack:
                        del pending[key]
                        if not retr:
                            sample=time.monotonic()-ts
                            if srtt is None:srtt=sample;var=sample/2
                            else:var=.75*var+.25*abs(srtt-sample);srtt=.875*srtt+.125*sample
                            rto=max(.2,min(60,srtt+4*var));print('RTT sample ms',round(sample*1000,2),'RTO ms',round(rto*1000,2),flush=True)
                        else: print('Karn: ignored RTT for retransmitted seq',key,flush=True)
            elif ack==lastack:
                dup+=1;print('Duplicate ACK',ack,'count',dup,flush=True)
                if dup==3 and ack in pending:
                    d,ts,retr=pending[ack];emit(ack,nxt,0x18,d);pending[ack]=[d,time.monotonic(),True];print('FAST RETRANSMIT',ack,flush=True)
        if data and state=='ESTABLISHED':
            for i,v in enumerate(data,seq):
                if i>=nxt:buf.setdefault(i,v)
            delivered=bytearray()
            while nxt in buf:delivered.append(buf.pop(nxt));nxt+=1
            emit(snd,nxt,0x10)
            if delivered:
                print('Delivered',bytes(delivered),'ACK',nxt,flush=True)
                if mode in ('fast','impaired'):
                    chunk=4 if mode=='fast' else 40
                    for i in range(0,len(delivered),chunk):send_data(bytes(delivered[i:i+chunk]))
                else:send_data(bytes(delivered))
        if flags&1 and state=='ESTABLISHED':
            nxt+=1;emit(snd,nxt,0x11);snd+=1;state='LAST_ACK';fin_sent=time.monotonic();print('STATE LAST_ACK',flush=True)
        elif state=='LAST_ACK' and ack==snd:
            print('STATE CLOSED',flush=True);break
    if pending:
        key=next(iter(pending));d,ts,retr=pending[key]
        if time.monotonic()-ts>=rto:
            emit(key,nxt,0x18,d);rto=min(60,rto*2);pending[key]=[d,time.monotonic(),True];print('TIMEOUT RETRANSMIT seq',key,'RTO ms',round(rto*1000),flush=True)
    if state=='LAST_ACK' and time.monotonic()-fin_sent>.8:
        emit(snd-1,nxt,0x11);fin_sent=time.monotonic()
os.close(fd)
