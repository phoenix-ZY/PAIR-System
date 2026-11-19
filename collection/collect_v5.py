from pathlib import Path
import os,json,time,subprocess,shutil,signal,hashlib,queue,threading,re,sys
from resident_capture_v3 import PerfRecord,thread_identity
from pmu import PersistentCounters
SOURCE=Path(__file__).resolve().parent
P=Path(os.environ['PAIR_RUN_DIR']).resolve()
PLAN=json.loads((P/'plan.json').read_text())
def save(p,v):
 t=p.with_name(p.name+'.partial');t.write_text(json.dumps(v,indent=2));t.replace(p)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def stat():
 return {v[0]:list(map(int,v[1:9])) for x in Path('/proc/stat').read_text().splitlines() if (v:=x.split()) and v[0].startswith('cpu') and v[0]!='cpu'}
def expand(s):
 out=[]
 for x in s.split(','):
  if '-' in x:a,b=map(int,x.split('-'));out.extend(range(a,b+1))
  else:out.append(int(x))
 return out
def choose():
 a=stat();time.sleep(.5);b=stat();busy={int(k[3:]):1-(b[k][3]+b[k][4]-v[3]-v[4])/max(1,sum(b[k])-sum(v)) for k,v in a.items()}
 good=[]
 for c in sorted(os.sched_getaffinity(0)):
  sib=expand(Path(f'/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list').read_text().strip())
  if c>=4 and max(busy[x] for x in sib)<=.05:good.append(c)
 if len(good)<3:raise RuntimeError('Not enough quiet logical CPUs')
 c=good[0];sib=expand(Path(f'/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list').read_text().strip())
 other=[x for x in good if x not in sib];return c,other[0],other[1],busy
class MI:
 def __init__(self,exe,args,cwd,cpu,stdin=None):
  self.stop_events=[];self.q=queue.Queue();self.lines=[];self.pid=None;self.token=0
  self.p=subprocess.Popen(['gdb','--nx','-q','--interpreter=mi2','--args',exe,*args],cwd=cwd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1,start_new_session=True)
  def read():
   for line in self.p.stdout:
    self.lines.append(line.rstrip());self.q.put(line)
    m=re.search(r'=thread-group-started,.*pid="(\d+)"',line)
    if m:self.pid=int(m.group(1))
  wrapper="taskset -c "+str(cpu)
  self.t=threading.Thread(target=read,daemon=True);self.t.start()
  for cmd in ['-gdb-set pagination off','-gdb-set confirm off','-gdb-set mi-async on','-gdb-set disable-randomization on',f'-gdb-set exec-wrapper {wrapper}','-gdb-set environment OMP_NUM_THREADS=1','-gdb-set environment OPENBLAS_NUM_THREADS=1','-gdb-set environment LC_ALL=C']:self.cmd(cmd)
 def cmd(self,s,timeout=10):
  self.token+=1;tok=str(self.token);self.p.stdin.write(tok+s+'\n');self.p.stdin.flush();end=time.monotonic()+timeout
  while time.monotonic()<end:
   try:line=self.q.get(timeout=.2)
   except queue.Empty:continue
   if line.startswith('*stopped'):self.stop_events.append(line)
   if line.startswith(tok+'^'):
    if '^error' in line:raise RuntimeError(line.strip())
    return line
  raise RuntimeError('gdb command timeout '+s)
 def stop(self,timeout=180):
  if self.stop_events:
   line=self.stop_events.pop(0)
   if 'exited' in line:raise RuntimeError(line.strip())
   return line
  end=time.monotonic()+timeout
  while time.monotonic()<end:
   try:line=self.q.get(timeout=.2)
   except queue.Empty:continue
   if line.startswith('*stopped'):
    if 'exited' in line:raise RuntimeError(line.strip())
    return line
  raise RuntimeError('gdb stop timeout')
 def close(self):
  if self.p.poll() is None:
   try:self.cmd('-gdb-exit',3)
   except Exception:os.killpg(self.p.pid,signal.SIGKILL)
  try:self.p.wait(timeout=3)
  except subprocess.TimeoutExpired:os.killpg(self.p.pid,signal.SIGKILL);self.p.wait()
def inputs(root,name,d):
 bench=root/'benchspec/CPU'/name;seen={}
 for scope in ['all','refrate']:
  base=bench/'data'/scope/'input'
  if not base.exists():continue
  for f in sorted(base.rglob('*')):
   if f.is_file():
    rel=f.relative_to(base);dst=d/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(f,dst);seen[str(rel)]={'sha256':sha(dst),'source':str(f)}
 return seen
if __name__=='__main__':
 if not PLAN.get('cases'):raise ValueError('Fill plan.json with local workload cases before collection')
 pebs_enabled=PLAN.get('pebs_enabled',False)
 if not isinstance(pebs_enabled,bool):raise ValueError('pebs_enabled must be a JSON boolean')
 if list(P.glob('capture_v5_*.json')):raise FileExistsError('Use a new run directory')
 for bank in ['branch','cache']:
  cmd=['gcc','-O2','-shared','-fPIC',str(SOURCE/f'pmu_{bank}.c'),'-o',str(P/f'pmu_{bank}.so')];r=subprocess.run(cmd,capture_output=True,text=True);save(P/f'build_{bank}.json',{'argv':cmd,'rc':r.returncode,'stderr':r.stderr});r.check_returncode()
 root=Path(os.environ['PAIR_SPEC_ROOT']).resolve()
 if not (root/'benchspec/CPU').is_dir():raise FileNotFoundError(root)
 mode=sys.argv[1] if len(sys.argv)>1 else 'full';tasks=[]
 for case in PLAN['cases']:
  for region,hit in enumerate(case['hits']):
   for rep in range(PLAN['repeats']):tasks.append((case,region,hit,rep))
 if mode=='pilot':tasks=tasks[:1]
 out={'scope':PLAN['scope'],'tasks':[],'mode':mode}
 for case,region,hit,rep in tasks:
  if case["benchmark"]=="544.nab_r" and hit==100:continue
  tag=f"aligned-{case['benchmark']}-p{region}-r{rep}";d=P/tag
  attempt=1
  while d.exists():
   if (d/'manifest.json').exists() and 'error' in json.loads((d/'manifest.json').read_text()):attempt+=1;d=P/(tag+f'-attempt{attempt}')
   else:break
  if d.exists():continue
  d.mkdir();row={'tag':tag,'case':case,'region':region,'hit':hit,'repeat':rep};out['tasks'].append(row);g=rec=None
  try:
   c,controller,recorder,busy=choose();row.update(cpu=c,controller=controller,recorder=recorder,busy_before=busy)
   os.sched_setaffinity(0,set(PLAN.get('controller_allowed',list(range(os.cpu_count())))))
   exe=P/'portable_small'/case['benchmark'];exe.chmod(0o755)
   row.update(exe=str(exe),binary_sha256=sha(exe),inputs=inputs(root,case['benchmark'],d))
   g=MI(str(exe),case['args'],d,c,case.get('stdin'))
   g.cmd('-break-insert -t main');g.cmd('-interpreter-exec console '+json.dumps('run < '+case['stdin']) if case.get('stdin') else '-exec-run');row['main_stop']=g.stop()
   line=g.cmd('-break-insert -h '+json.dumps(case['symbol']));bid=re.search(r'number="(\d+)"',line).group(1)
   g.cmd(f'-break-after {bid} {hit-1}');g.cmd('-exec-continue');row['anchor_stop']=g.stop();row['tid']=g.pid
   if 'breakpoint-hit' not in row['anchor_stop']:raise RuntimeError('not a breakpoint anchor: '+row['anchor_stop'])
   row['anchor_pc']=int(re.search(r'addr="(0x[0-9a-f]+)"',row['anchor_stop']).group(1),16)
   g.cmd('-break-delete '+bid)
   row['identity']=thread_identity(g.pid)
   if len(row['identity'])!=1:raise RuntimeError('not single thread')
   (d/'maps.txt').write_text(Path(f'/proc/{g.pid}/maps').read_text())
   bank='branch' if rep==0 else 'cache';row['bank']=bank
   with PersistentCounters([g.pid],P/f'pmu_{bank}.so') as pm:
    row['pebs_enabled']=pebs_enabled
    argv=['perf','record','--no-inherit','-e','intel_pt/cyc=1/u']
    if pebs_enabled:
     argv.extend(['-e','cpu/event=0xd0,umask=0x81,period=10007/upp','-d'])
    argv.extend(['--per-thread','-T','--sample-cpu','--switch-events','-m','256,8192','-t',str(g.pid),'-o',str(d/'trace.data')])
    rec=PerfRecord(argv,d/'record',cpu=recorder);row['argv']=rec.argv
    row['A']=pm.snapshot().as_dict();row['enable']=rec.control('enable');row['B']=pm.snapshot().as_dict()
    row['resume_ns']=time.monotonic_ns();g.cmd('-exec-continue');time.sleep(PLAN['capture_s']);os.kill(g.p.pid,signal.SIGSTOP);g.suspended=True
    stopdeadline=time.monotonic()+2
    while time.monotonic()<stopdeadline:
     if re.search(r'State:\s+T',Path(f'/proc/{g.p.pid}/status').read_text()):break
     time.sleep(.001)
    else:raise RuntimeError('debugger did not freeze')
    os.kill(g.pid,signal.SIGSTOP)
    deadline=time.monotonic()+2
    while time.monotonic()<deadline:
     state=Path(f'/proc/{g.pid}/status').read_text();row['end_proc_status']=state
     if re.search(r'State:\s+[Tt]',state):break
     time.sleep(.001)
    else:raise RuntimeError('Target did not enter kernel stopped state')
    row['stopped_ns']=time.monotonic_ns()
    row['C']=pm.snapshot().as_dict();row['disable']=rec.control('disable');row['D']=pm.snapshot().as_dict();row['counter_plateau']=row['C']['records'][0]['raw']==row['D']['records'][0]['raw'];row['record_rc']=rec.close()
    if not row['counter_plateau']:raise RuntimeError('target executed after frozen-stop snapshot')
   row['trace_bytes']=(d/'trace.data').stat().st_size
   (d/'trace.data').chmod(0o644)
   with (d/'pebs.txt').open('x') as fo:
    row['pebs_rc']=None
    if pebs_enabled:
     cmd=['perf','script','--ns','-i',str(d/'trace.data'),'--itrace=oe','-F','comm,tid,cpu,time,event,ip,addr,period,weight,data_src']
     with (d/'pebs.stderr').open('x') as fe:row['pebs_rc']=subprocess.run(cmd,stdout=fo,stderr=fe,timeout=20).returncode
  except Exception as e:row['error']=repr(e)
  finally:
   if rec:rec.close()
   if g and getattr(g,'suspended',False):os.kill(g.p.pid,signal.SIGCONT)
   if g:g.close();(d/'gdb.log').write_text('\n'.join(g.lines))
   save(d/'manifest.json',row);save(P/'capture_progress.json',{'last':tag,'error':row.get('error'),'finished':len(out['tasks'])})
   print(json.dumps({'tag':tag,'error':row.get('error'),'bytes':row.get('trace_bytes')}),flush=True)
 save(P/('capture_v5_'+mode+'.json'),out)
