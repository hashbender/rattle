#!/usr/bin/env python3
"""Linux x86-64, Python 3.12 stdlib. Observe an existing job PID through exit; never launches the job.
Run as root with -I. Run-specific output on stdout; no argv values leave the process except
allowlisted structural tokens and workspace-relative Go suite IDs. Use only in a dedicated lab VM.
"""
import argparse, ctypes as C, json, os, re, resource, selectors, signal, socket, stat, struct as S, time
from collections import Counter
from pathlib import Path
P = Path('/proc')
mono = time.monotonic_ns
cg = Path('/sys/fs/cgroup') / (P/'self/cgroup').read_text().strip().split('::')[1].lstrip('/')
pack, unpack = S.pack, S.unpack_from

def attr(i, val):
    return pack('HH', 4+len(val), i) + val + bytes(-len(val) % 4)

def attrs(buf):
    offset = 0
    while offset+4 <= len(buf):
        n, i = unpack('HH', buf, offset)
        if n < 4 or n+offset > len(buf): raise ValueError('invalid netlink attribute')
        yield i & 0x3fff, buf[offset+4:offset+n]
        offset += (n+3) & ~3

def send(s, kind, data, flags=1):
    s.sendto(pack('IHHII',16+len(data),kind,flags,1,s.getsockname()[0])+data, (0,0))

def listener(proto, group):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, proto)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
    s.bind((0,group)); s.settimeout(1)
    return s

def ack(s):
    a = s.recv(65536)
    if unpack('H',a,4)[0]==2:
        code = -unpack('i',a,16)[0]
        if code: raise OSError(code, os.strerror(code))
    return a

def connector():
    s = listener(11,1)
    send(s, 3, pack('IIIIHHI',1,1,1,0,4,0,1))
    s.setblocking(False)
    return s

def taskstats():
    s = listener(16,0)
    send(s,16,pack('BBH',3,1,0)+attr(2,b'TASKSTATS\0'))
    family, = unpack('H',dict(attrs(ack(s)[20:]))[1])
    mask = Path('/sys/devices/system/cpu/online').read_bytes().strip()+b'\0'
    def reg(i): send(s,family,pack('BBH',1,1,0)+attr(i,mask),5)
    reg(3); ack(s); s.setblocking(False)
    return s,lambda:reg(4)

def task_events(buf):
    # Linux UAPI linux/taskstats.h v12+, x86-64. Use AGGR_PID ONCE per TID, never add AGGR_TGID.
    for kind, group in attrs(buf[20:]):
        if kind != 4: continue
        t = dict(attrs(group))[3]
        if len(t)<384 or unpack('H',t)[0]<12: raise ValueError('unsupported taskstats ABI')
        tid,ppid = unpack('II',t,128)
        tgid, elapsed = unpack('I4xQ',t,368)
        u,s = unpack('QQ',t,152)
        yield tgid,tid,ppid,elapsed,u,s,unpack('Q',t,200)[0],bool(t[8]&32),unpack('I',t,4)[0],*unpack('QQ',t,64)

def info(pid):
    row = (P/str(pid)/'stat').read_text().rsplit(')',1)[1].split()
    return dict(parent=int(row[1]),ticks=int(row[11])+int(row[12]),state=row[0],start=int(row[19]))

# Values are never persisted. Job arguments are classified here while /proc is still readable.
known=set('sh bash dash env go compile link vet asm gcc cc cc1 ld cgo python python3 python3.12 pytest node npm npx docker curl sudo tar cp mount umount psql sqitch jq apt-get time sleep true timeout tee git cat awk rm mountpoint du cut chmod sed mkdir dirname basename uname grep tr id touch sort head tail date find xargs perl ssh ssh-keygen openssl uname'.split())
flags=set('-e -u -c -p -d --password --name --format --user -H --header --token --env --url -test.timeout -test.paniconexit0 -test.testlogfile -test.v -test.run -test.count -test.outputdir -test.coverprofile -test.gocoverdir -test.parallel -test.skip -test.fuzz -test.bench -test.cpuprofile -test.memprofile -tags -n -I --maxWorkers --pool --junitxml --reporter'.split())
relpat=r'[a-zA-Z0-9_+.-]+(?:/[a-zA-Z0-9_+.-]+)*'
def command(pid, workspace):
    d=P/str(pid)
    try:
        wd=os.readlink(d/'cwd')
        with (d/'cmdline').open('rb') as f: raw=f.read(16384)
    except OSError: return {'name':'unreadable'}
    if not raw: return {'name':'unreadable'}
    av=raw.rstrip(b'\0').decode('utf8','replace').split('\0')
    name=os.path.basename(av[0]); args=av[1:]
    rel=os.path.relpath(wd,workspace)
    valid=not rel.startswith('..') and re.fullmatch(relpat,rel) and len(rel)<240
    is_test=name.endswith('.test') and bool(re.search(r'/go-build\d+/b\d+/[^/]+\.test$',av[0]))
    result={'name':'.test' if is_test else name if name in known else 'other', 'argc':len(av),'cwd':'workspace' if valid else 'outside'}
    if is_test and valid:
        result.update(pkg=rel,basename_matches=name==os.path.basename(wd)+'.test')
    if name=='go' and args and args[0] in ('test','version','env','list'): result['sub']=args[0]
    if name=='bash' and any(re.fullmatch(r'.*/_temp/[0-9a-f-]{36}\.sh',a) for a in args): result['step']=True
    if name.startswith('python') and any(a.endswith('/run_job.py') for a in args): result['harness']=True
    if any('execnet' in a for a in args): result['worker']='execnet'
    if any('tinypool' in a for a in args): result['worker']='tinypool'
    tokens=[]; shapes=set()
    for a in args:
        k,eq,_=a.partition('=')
        if k in flags: tokens.append(k+('=<hidden>' if eq else ''))
        elif not tokens or tokens[-1]!='*': tokens.append('*')
        if re.search('password|secret|token|auth|api[_-]?key',a,re.I): shapes.add('sensitive-key')
        if re.match('^[A-Za-z_][A-Za-z0-9_]*=',a): shapes.add('assignment')
        if re.match('^https?://',a): shapes.add('url')
        if a in ('-u','--password','-H','-e','--env','--token','--header'): shapes.add('separate-value')
        if a in ('-c','--eval','-e') and name in ('bash','sh','dash','node','python','python3'): shapes.add('possible-script')
        if re.search(r'\.(test|spec)\.[jt]sx?$|\btest_\w+\.py\b',a): shapes.add('testfile-arg')
        if '-test.run' in a or re.search(r'\bTest[A-Z]\w+',a): shapes.add('test-filter-or-name')
    result.update(argv=tokens[:24],patterns=sorted(shapes),bounded=len(raw)==16384)
    return result

def sample():
    t=mono(); statlines=(P/'stat').read_text().splitlines()
    vals=list(map(int,statlines[0].split()[1:9])); mem=dict(re.findall(r'^(MemAvailable|MemTotal):\s+(\d+)',(P/'meminfo').read_text(),re.M))
    disk=[l.split() for l in (P/'diskstats').read_text().splitlines() if re.fullmatch('vd[a-z]+',l.split()[2])]
    psi={k:int(re.search(r'total=(\d+)',(P/'pressure'/k).read_text()).group(1)) for k in ('cpu','io','memory')}
    return dict(t=t,busy=sum(vals[:3]+vals[5:7]),total=sum(vals),mem=(int(mem['MemTotal'])-int(mem['MemAvailable']))*1024,
        read=sum(int(d[5]) for d in disk)*512,write=sum(int(d[9]) for d in disk)*512,psi_us=psi,
        runnable=int(next(l.split()[1] for l in statlines if l.startswith('procs_running'))))

def cgsnap(peak,reset=False):
    if reset: peak.write('0'); peak.flush()
    peak.seek(0)
    return dict(usage_us=int((cg/'cpu.stat').read_text().split()[1]),memory_peak_B=int(peak.read()),current_B=int((cg/'memory.current').read_text()))

def reports(ws, start, seen):
    # Bound traversal to directories below a pinned workspace fd. No symlink traversal or device reads.
    if not os.path.isdir(ws): return
    for root,dirs,files,dirfd in os.fwalk(ws,follow_symlinks=False):
        dirs[:]=sorted(set(dirs)-{'.git','node_modules','.venv'})
        for n in sorted(files):
            if not re.search(r'\.(?:xml|json|ndjson|jsonl|out|cov|info|lcov|cover|profile)$|^\.coverage$',n,re.I): continue
            try:
                st=os.stat(n,dir_fd=dirfd,follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_mtime_ns<start: continue
                key=(st.st_dev,st.st_ino,st.st_mtime_ns,st.st_size)
                if key in seen: continue
                seen.add(key)
                fd=os.open(n,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=dirfd)
                try:
                    cur=os.fstat(fd)
                    if not stat.S_ISREG(cur.st_mode) or (cur.st_dev,cur.st_ino,cur.st_mtime_ns,cur.st_size)!=key: continue
                    b=os.read(fd,512).lstrip()
                finally: os.close(fd)
            except OSError: continue
            fmt=None
            if re.match(br'(?:<\?xml[^>]*>\s*)?<testsuites?\b',b): fmt='junit'
            elif b.startswith(b'{') and b'"Action"' in b and b'"Package"' in b: fmt='go-json'
            elif b.startswith(b'mode: ') and b.splitlines()[0] in (b'mode: set',b'mode: atomic',b'mode: count'): fmt='go-cover'
            elif b.startswith((b'TN:',b'SF:')): fmt='lcov'
            elif re.match(br'(?:<\?xml[^>]*>\s*)?<coverage\b',b): fmt='coverage-xml'
            elif n=='.coverage' and b.startswith(b'SQLite format 3'): fmt='possible-coverage-db'
            if fmt: yield dict(kind='report',path=os.path.relpath(os.path.join(root,n),ws),fmt=fmt,bytes=st.st_size,mtime_ns=st.st_mtime_ns)

def cache_records(path,module):
    # Optional existing log source, kept distinct from process evidence. Never persist the raw log.
    pattern=re.compile(r'\S+Z ok\s+'+re.escape(module)+r'/('+relpat+r')\s+\(cached\)\s*$')
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,encoding='utf-8',errors='replace') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): return
        for i,line in enumerate(f):
            if len(line)>1024: continue
            m=pattern.fullmatch(line)
            if m: yield dict(kind='explicit_cache',pkg=m[1],line=i+1)

def watch(pid,ws,ready,interval,log,module):
    selector=selectors.DefaultSelector(); cn=connector(); ts,unreg=taskstats()
    selector.register(cn,1); selector.register(ts,1)
    peak=(cg/'memory.peak').open('r+')
    init=time.time_ns(); start=mono(); seen=set(); stats=Counter(); stats['loops']=0
    # SIGTERM ends observation cleanly: the loop stops, open processes are written as incomplete, then health.
    stop_requested=[]; signal.signal(signal.SIGTERM, lambda *_: stop_requested.append(mono()))
    def emit(**kw): print(json.dumps(kw,separators=(',',':')))
    active={pid:dict(pid=pid,ppid=info(pid)['parent'],start=start,execs=[],root=True)}
    emit(kind='meta',root=pid,start=start,epoch_ns=init,cores=os.cpu_count(),kernel=os.uname().release,proc_interval_ms=interval)
    nextsample=start; nextpoll=start; stopping=None
    if ready is not None: os.write(ready,b'1'); os.close(ready)
    def finish(k):
        r=active.get(k)
        if not r or not r.get('last_task') or r.get('threads')!=r.get('exits'): return
        if 'cg_start' in r: r['cg_end']=cgsnap(peak)
        emit(kind='process',**active.pop(k)); stats['processes']+=1
    # Two independently buffered netlink sockets: a short child can finish before we drain its FORK.
    pending={}
    def account(event):
        k,tid,parent,elapsed,u,sy,rss,last,status,cpu,scheduled=event
        active[k]['scheduled_ns']=active[k].get('scheduled_ns',0)+scheduled
        r=active[k]; r['threads']=r.get('threads',0)+1
        r['user_us']=r.get('user_us',0)+u; r['sys_us']=r.get('sys_us',0)+sy
        r['runtime_ns']=r.get('runtime_ns',0)+cpu
        r['rss_kib']=max(r.get('rss_kib',0),rss)
        if last: r.update(last_task=True,elapsed_us=elapsed,group_status=status)
        finish(k)
    while True:
        now=mono()
        if stopping is not None and now>=stopping: break
        if stop_requested and stopping is None: stopping=now; stats['stopped_by_signal']=1
        if now>=nextsample:
            emit(kind='sample',**sample()); nextsample+=10**9
        if interval and now>=nextpoll:
            t=time.process_time_ns()
            for k in (cg/'cgroup.procs').read_text().split():
                try: row=info(k)
                except (OSError,ValueError): continue
                if int(k) in active and row['state']!='Z': active[int(k)]['polled']=True
            stats['poll_cpu_ns']+=time.process_time_ns()-t; stats['polls']+=1
            nextpoll=now+int(interval*1e6)
        if stopping is None and (pid not in active or not (P/str(pid)).exists()): stopping=now+150000000
        wake=min(nextsample,nextpoll if interval else nextsample,stopping or nextsample)
        for key,_ in selector.select(max(0,(wake-mono())/1e9)):
            s=key.fileobj
            for _ in range(128):
                try: msg,src=s.recvfrom(65536)
                except BlockingIOError: break
                except OSError as e:
                    if e.errno!=105: raise
                    stats['overruns']+=1; break
                if src[0]: continue
                if s is cn:
                    if len(msg)<52: continue
                    ev,cpu,t=unpack('IIQ',msg,36)
                    if ev==1:
                        _,parent,tid,k=unpack('IIII',msg,52)
                        if tid==k and parent in active:
                            if k in active: stats['reuses']+=1
                            active[k]=dict(pid=k,ppid=parent,start=t,execs=[])
                            for event in pending.pop(k,[]): account(event)
                        continue
                    if ev not in (2,0x80000000): continue
                    tid,k=unpack('II',msg,52)
                    if k not in active: continue
                    r=active[k]
                    if ev==2:
                        cmd=command(k,ws); r['execs'].append(dict(t=t,**cmd))
                        if cmd.get('step'): r['cg_start']=cgsnap(peak,True)
                    else:
                        r['end']=max(t,r.get('end',0)); r['exits']=r.get('exits',0)+1
                        if tid==k:
                            r['exit_status']=unpack('I',msg,60)[0]
                            if interval:
                                try: r['exit_ticks']=info(k)['ticks']
                                except (OSError,ValueError): pass
                        finish(k)
                else:
                    for event in task_events(msg):
                        k=event[0]
                        if k in active: account(event)
                        else:
                            if len(pending)>1024: stats['pending_dropped']+=len(pending.pop(next(iter(pending))))
                            if len(pending.setdefault(k,[]))<512: pending[k].append(event)
                            else: stats['pending_dropped']+=1
        stats['loops']+=1
    unreg(); emit(kind='sample',**sample())
    for r in active.values(): emit(kind='process',incomplete=True,**r)
    for report in reports(ws,init,seen): emit(**report)
    if log and module:
        try:
            for rec in cache_records(log,module): emit(**rec)
        except OSError: stats['log_unavailable']+=1
    ru=resource.getrusage(resource.RUSAGE_SELF)
    lost=sum(1 for r in active.values() if r.get('exits') and not r.get('last_task'))
    emit(kind='health',open=len(active),lost_exit_accounting=lost,pending_unmatched=sum(map(len,pending.values())),user_s=ru.ru_utime,sys_s=ru.ru_stime,rss_kib=ru.ru_maxrss,**stats)

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('pid',type=int); ap.add_argument('workspace'); ap.add_argument('--ready',type=int); ap.add_argument('--poll-ms',type=float,default=0)
    ap.add_argument('--log'); ap.add_argument('--module')
    args=ap.parse_args(); watch(args.pid,os.path.abspath(args.workspace),args.ready,args.poll_ms,args.log,args.module)
