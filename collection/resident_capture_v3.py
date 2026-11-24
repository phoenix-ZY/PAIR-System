"""Persistent PT recording and continuously counted user PMU with boundary reads.

Rotating the disabled PT session gives each burst its own self-contained file.
PMU bounds are gate-count bounds, not a claim of exact decoded trace coverage.
"""
from pathlib import Path
import hashlib,json,os,queue,select,signal,subprocess,threading,time

ROOT=Path(__file__).resolve().parent
def ns():return time.monotonic_ns()
def save(p,v):Path(p).write_text(json.dumps(v,indent=2),encoding='utf-8')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

class PerfExited(RuntimeError):
    """The recording process ended; keep its exit status distinct from I/O errors."""
    def __init__(self, returncode, operation):
        self.returncode = returncode
        self.operation = operation
        super().__init__(f'perf exited {returncode} during {operation}')

class PerfRecord:
    def __init__(self,argv,prefix,cpu=45):
        self.prefix=Path(prefix);self.messages=queue.Queue();self.closed=False
        cr,self.ctl=os.pipe();self.ack,aw=os.pipe()
        out=self.prefix.with_suffix('.stdout').open('x')
        self.err=self.prefix.with_suffix('.stderr').open('x')
        self.times=self.prefix.with_suffix('.stderr_timing.jsonl').open('x')
        self.argv=['taskset','-c',str(cpu)]+list(map(str,argv))+['--control',f'fd:{cr},{aw}','-D','-1']
        self.launch_ns=ns()
        try:self.p=subprocess.Popen(self.argv,stdout=out,stderr=subprocess.PIPE,text=True,bufsize=1,pass_fds=(cr,aw),start_new_session=True)
        except BaseException:
            self.err.close();self.times.close();os.close(self.ctl);os.close(self.ack);self.closed=True
            raise
        finally:out.close();os.close(cr);os.close(aw)
        def drain():
            try:
                for line in self.p.stderr:
                    item={'received_ns':ns(),'line':line.rstrip('\n')}
                    self.err.write(line);self.err.flush();self.times.write(json.dumps(item)+'\n');self.times.flush()
                    self.messages.put(item)
            finally:self.err.close();self.times.close();self.p.stderr.close()
        self.thread=threading.Thread(target=drain,daemon=True);self.thread.start()
        try:self.ready=self.control('disable')
        except BaseException:self.close();raise
        self.ready_ns=ns()
    def check_exit(self,operation,wait=False):
        if wait and self.p.poll() is None:
            try:self.p.wait(timeout=.25)
            except subprocess.TimeoutExpired:pass
        if self.p.poll() is not None:raise PerfExited(self.p.returncode,operation)
    def control(self,cmd):
        self.check_exit(cmd)
        r={'command':cmd,'before_ns':ns()}
        try:os.write(self.ctl,(cmd+'\n').encode())
        except BrokenPipeError:
            self.check_exit(cmd,wait=True)
            raise
        r['written_ns']=ns()
        if not select.select([self.ack],[],[],5)[0]:
            self.check_exit(cmd)
            raise RuntimeError('perf control ACK timeout '+cmd)
        raw=os.read(self.ack,64);r['ack_ns']=ns();r['ack']=raw.decode(errors='replace')
        if raw.strip(b'\0\r\n')!=b'ack':
            self.check_exit(cmd,wait=not raw)
            raise RuntimeError('Unexpected ACK '+repr(raw))
        return r
    def rotate(self):
        # Caller has already disabled PT and read PMU outer boundary D.
        r={'signal_before_ns':ns()}
        try:self.p.send_signal(signal.SIGUSR2)
        except ProcessLookupError:
            self.check_exit('rotate',wait=True)
            raise
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            self.check_exit('rotate')
            try:item=self.messages.get(timeout=min(.2,max(0,deadline-time.monotonic())))
            except queue.Empty:continue
            line=item['line'].strip()
            if line.startswith('[ perf record: Dump ') and line.endswith(' ]'):
                path=Path(line[len('[ perf record: Dump '):-2])
                if path.parent.resolve()!=self.prefix.parent.resolve():raise RuntimeError('rotation path outside owned directory')
                r.update(dump=item,file=str(path))
                r['barrier']=self.control('ping')
                if not path.is_file():raise RuntimeError('rotated file missing')
                r['bytes']=path.stat().st_size;r['finished_ns']=ns();return r
        raise RuntimeError('rotation Dump timeout')
    def close(self):
        if self.closed:return self.p.returncode
        self.closed=True
        try:
            if self.p.poll() is None:
                try:self.p.send_signal(signal.SIGINT)
                except ProcessLookupError:pass
            try:self.p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:os.killpg(self.p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                self.p.wait(timeout=5)
        finally:
            self.thread.join(timeout=2)
            os.close(self.ctl);os.close(self.ack)
        return self.p.returncode

def thread_identity(pid):
    out={}
    for p in sorted(Path(f'/proc/{pid}/task').glob('*')):
        try:
            s=(p/'stat').read_text();z=s.rsplit(')',1)[1].split()
            out[p.name]={'comm':s.split('(',1)[1].rsplit(')',1)[0],'start_ticks':int(z[19])}
        except FileNotFoundError:pass
    return out

def pt_argv(tids,d):
    return ['perf','record','--no-inherit','-e','intel_pt//u','--per-thread','-T','--sample-cpu','--switch-events',
            '-m','256,8192','-t',','.join(map(str,tids)),'-o',str(d/'trace.data'),
            '--switch-output=signal','--no-no-buildid','--no-no-buildid-cache']

def capture_burst(pt,pm,snapshot,d,index,duration):
    b={'id':index,'requested_seconds':duration,'begin_ns':ns()}
    try:
        b['A']=snapshot();b['enable']=pt.control('enable');b['B']=snapshot()
        b['sleep_before_ns']=ns();time.sleep(duration);b['sleep_after_ns']=ns()
        b['C']=snapshot();b['disable']=pt.control('disable');b['D']=snapshot()
        b['gate_finished_ns']=ns()
        b['rotation']=pt.rotate();b['file']=b['rotation']['file'];b['bytes']=b['rotation']['bytes']
    except BaseException as exc:
        b['error']=repr(exc)
        try:b['emergency_disable']=pt.control('disable')
        except BaseException as e:b['emergency_disable_error']=repr(e)
        raise
    finally:
        b['finished_ns']=ns();save(d/f'burst-{index}.json',b)
    return b
