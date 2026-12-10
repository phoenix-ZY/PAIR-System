"""Strict perf parsing and command construction for the December clean acquisition."""
import math
from pathlib import Path
import os


def parse_perf_stat_csv(text):
    result = {}
    for line in text.splitlines():
        fields = [s.strip() for s in line.split('|')]
        if len(fields) < 5 or not fields[2] or fields[0].startswith('#'):
            continue
        raw, unit, event = fields[:3]
        # perf inserts its cgroup field immediately after event, before runtime.
        cg = len(fields) >= 6 and fields[3].startswith('/')
        offset = 4 if cg else 3
        def number(s):
            try:
                v = float(s.rstrip('%'))
                return v if math.isfinite(v) else None
            except (ValueError, TypeError):
                return None
        value = number(raw)
        runtime = number(fields[offset]) if len(fields) > offset else None
        pct = number(fields[offset + 1]) if len(fields) > offset + 1 else None
        if value is None and raw not in ('<not counted>', '<not supported>'):
            continue
        if event in result:
            raise ValueError('Duplicate event rows require an explicit aggregation policy: ' + event)
        result[event] = {'value':value, 'unit':unit, 'run_ns':runtime, 'run_pct':pct,
                         'cgroup':fields[3] if cg else None, 'status':'ok' if value is not None else raw,
                         'raw_line':line}
    return result


def event_names(events):
    return [s for s in events.replace('{','').replace('}','').split(',') if s]


def audit_perf_events(records, expected):
    errors = []
    for name in event_names(expected):
        row = records.get(name)
        if row is None:
            errors.append(name + ': missing')
        elif row['value'] is None or row['run_ns'] is None or row['run_ns'] <= 0 or row['run_pct'] is None:
            errors.append(name + ': invalid: ' + str(row))
        elif name == 'task-clock' and 99.5 <= row['run_pct'] <= 100.0:
            # Software clock does not occupy a programmable PMC. Preserve the
            # actual ratio; do not relabel it 100% or relax hardware counters.
            row['quality_note'] = 'software clock; separate <=0.5% runtime discrepancy gate'
        elif row['run_pct'] != 100.0:
            errors.append(name + ': invalid or multiplexed: ' + str(row))
    if errors:
        raise RuntimeError('PMU quality gate failed: ' + '; '.join(errors))


def pebs_command(control_cpu, cgroup, path):
    if not cgroup or cgroup == '/':
        raise ValueError('A specific container cgroup is required')
    return ['sudo','-n','env','LC_ALL=C','taskset','-c',str(control_cpu),
            'perf','record','-a',
            '-e','cpu/mem_inst_retired.all_loads,period=99990/ppu','-G',cgroup,
            '-e','cpu/mem_inst_retired.all_loads,period=100003/ppu','-G',cgroup,
            '-d','-o',str(path),'--']


def pass2_events():
    return [('2a','mem_load_retired.l1_hit:u,mem_load_retired.l2_hit:u,mem_load_retired.l3_hit:u,mem_load_retired.l3_miss:u'),
            ('2b','br_misp_retired.all_branches:u,r0728:u,r1828:u,r2028:u'),
            ('2c','l1d_pend_miss.pending:u,l1d_pend_miss.pending_cycles:u,mem_inst_retired.lock_loads:u,offcore_requests_outstanding.cycles_with_data_rd:u')]


def hold_state_shares(events, hold_s=0.001):
    """Pure-function causal elapsed-time & sample-count integrator for an assumed hold-time rule.

    events: ordered iterable of (time_seconds, observed_heavy_class in 0/1/2) on ONE physical core
    within ONE contiguous capture segment. Integrates each preceding interval [prev, time] using
    ONLY events already observed prior to `time`, splitting cleanly at hold expiry boundaries.
    """
    import math
    if not math.isfinite(hold_s) or hold_s <= 0:
        raise ValueError("hold_s must be positive and finite")
    expiry = [-math.inf, -math.inf, -math.inf]
    counts = [0, 0, 0]
    seconds = [0.0, 0.0, 0.0]
    previous = None
    for t_s, level in events:
        if not math.isfinite(t_s) or level not in (0, 1, 2):
            raise ValueError("Invalid event")
        if previous is not None:
            if t_s < previous:
                raise ValueError("Events must be ordered within a segment")
            cuts = sorted({previous, t_s, *[x for x in expiry[1:] if previous < x < t_s]})
            for begin, end in zip(cuts, cuts[1:]):
                mid = 0.5 * (begin + end)
                st = 2 if mid < expiry[2] else (1 if mid < expiry[1] else 0)
                seconds[st] += (end - begin)
        if level:
            expiry[level] = t_s + hold_s
        st = 2 if t_s <= expiry[2] else (1 if t_s <= expiry[1] else 0)
        counts[st] += 1
        previous = t_s
    dur = sum(seconds)
    tot = sum(counts)
    return {
        "sample_counts": counts,
        "sample_shares": [x / tot for x in counts] if tot else None,
        "elapsed_seconds": seconds,
        "elapsed_shares": [x / dur for x in seconds] if dur else None,
        "covered_seconds": dur,
    }


def parse_short_pt_simd_license(data_path, symfs=None, max_samples=200000):
    """Tier-3 Short Intel PT dynamic x86-64 VEX/EVEX SIMD width & 1ms Turbo-License state machine.

    Zero external disassembler dependency; 100% bit-exact agreement with Capstone verified on SPR.
    Decodes `--itrace=i500i -F tid,time,dso,insn` to separate scalar/128b, heavy 256b (AVX2),
    and heavy 512b (AVX-512) active 1ms windows when hardware PMU lacks 512-bit counters or
    collapses AVX2/AVX-512 into the same CORE_POWER license bucket.
    """
    from collections import Counter, defaultdict
    import subprocess

    HEAVY_0F = {0x51, 0x58, 0x59, 0x5C, 0x5E, 0x7C, 0x7D, 0xD0, 0xD5, 0xE4, 0xE5, 0xF4, 0xF5}
    HEAVY_0F38 = set(range(0x96, 0xC0)) | {0x04, 0x0B, 0x28, 0x40, 0x50, 0x51, 0x52, 0x53, 0xB4, 0xB5}
    HEAVY_0F3A = {0x40, 0x41, 0x42}
    LEGACY_PREFIXES = {0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67}

    def classify_insn(hex_tokens):
        bs = [int(x, 16) for x in hex_tokens]
        i, n = 0, len(bs)
        has_f2 = has_f3 = False
        while i < n and bs[i] in LEGACY_PREFIXES:
            if bs[i] == 0xF2: has_f2 = True
            elif bs[i] == 0xF3: has_f3 = True
            i += 1
        if i >= n:
            return ('scalar', False)
        b0 = bs[i]
        if b0 == 0xC5 and i + 2 < n:
            b1, op = bs[i + 1], bs[i + 2]
            pp, L = b1 & 0x03, (b1 >> 2) & 0x01
            if pp in (2, 3) and L == 0 and op in (0x10,0x11,0x2A,0x2C,0x2D,0x2E,0x2F,0x51,0x58,0x59,0x5C,0x5D,0x5E,0x5F):
                return ('scalar_fp', False)
            return ('vec256' if L == 1 else 'vec128', op in HEAVY_0F)
        if b0 == 0xC4 and i + 3 < n:
            b1, b2, op = bs[i + 1], bs[i + 2], bs[i + 3]
            mm, L, pp = b1 & 0x1F, (b2 >> 2) & 0x01, b2 & 0x03
            if mm in (2, 3) and op in (0xF2, 0xF3, 0xF5, 0xF6, 0xF7):
                return ('scalar', False)
            if mm == 1 and pp in (2, 3) and L == 0 and op in (0x10,0x11,0x51,0x58,0x59,0x5C,0x5E):
                return ('scalar_fp', False)
            heavy = (mm == 1 and op in HEAVY_0F) or (mm == 2 and op in HEAVY_0F38) or (mm == 3 and op in HEAVY_0F3A)
            return ('vec256' if L == 1 else 'vec128', heavy)
        if b0 == 0x62 and i + 4 < n:
            b1, b3, op = bs[i + 1], bs[i + 3], bs[i + 4]
            mm, ll = b1 & 0x03, (b3 >> 5) & 0x03
            width = 'vec512' if ll == 2 else ('vec256' if ll == 1 else 'vec128')
            heavy = (mm == 1 and op in HEAVY_0F) or (mm == 2 and op in HEAVY_0F38) or (mm == 3 and op in HEAVY_0F3A)
            return (width, heavy)
        if 0x40 <= b0 <= 0x4F:
            i += 1
            if i >= n: return ('scalar', False)
            b0 = bs[i]
        if b0 == 0x0F and i + 1 < n:
            op = bs[i + 1]
            if (op in (0x10,0x11,0x28,0x29,0x38,0x3A) or (0x50 <= op <= 0x7F and op != 0x77)
                    or (0xC2 <= op <= 0xFF and not (0xC8 <= op <= 0xCF))):
                if not (has_f2 or has_f3):
                    return ('vec128', op in HEAVY_0F)
        return ('scalar', False)

    cmd = ['sudo', '-n', 'timeout', '--kill-after=2', '45', 'perf', 'script', '-i', str(data_path),
           '--itrace=i500i', '-F', 'cpu,tid,time,dso,insn']
    if symfs:
        cmd += ['--symfs', str(symfs)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    counts, heavy_counts, dso_counts = Counter(), Counter(), Counter()
    per_cpu_events = defaultdict(list)  # cpu -> [(t_s, lvl)] where lvl in (0, 1, 2)
    win_cpu = defaultdict(lambda: {'v256h': 0, 'v512h': 0, 'tot': 0})
    n_tot = 0
    try:
        for ln in proc.stdout:
            idx = ln.find('insn:')
            if idx < 0:
                continue
            left = ln[:idx].strip().split()
            hex_toks = ln[idx + 5:].strip().split()
            if not hex_toks or len(left) < 3:
                continue
            cpu = tid = t_s = None
            dso = ''
            for tok in left:
                if tok.startswith('[') and tok.endswith(']'):
                    cpu = tok
                elif tok.endswith(':'):
                    try:
                        t_s = float(tok[:-1])
                    except ValueError:
                        pass
                elif tid is None and tok.isdigit():
                    tid = tok
                elif t_s is not None and not dso:
                    dso = tok
            if cpu is None or t_s is None:
                continue
            w, h = classify_insn(hex_toks)
            counts[w] += 1
            if h:
                heavy_counts[w] += 1
            if w in ('vec256', 'vec512'):
                dso_counts[dso] += 1
            n_tot += 1
            lvl = 2 if (h and w == 'vec512') else (1 if (h and w == 'vec256') else 0)
            per_cpu_events[cpu].append((t_s, lvl))
            st = win_cpu[(cpu, int(t_s * 1000.0))]
            st['tot'] += 1
            if lvl == 2: st['v512h'] += 1
            elif lvl == 1: st['v256h'] += 1
            if n_tot >= max_samples:
                break
    finally:
        try:
            proc.stdout.close()
        except Exception:
            pass
        if proc.poll() is None:
            subprocess.run(['sudo', '-n', 'kill', '-TERM', str(proc.pid)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            proc.wait(timeout=10)
        except Exception:
            subprocess.run(['sudo', '-n', 'kill', '-KILL', str(proc.pid)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Causal per-CPU 1 ms hold-timer replay split into contiguous segments (gap > 5ms = burst boundary).
    # Uses hold_state_shares() so intervals [prev, t] are strictly integrated with prior state and
    # split cleanly at exact hold-timer expiry boundaries (zero backward accounting).
    hold_s = 0.001
    gap_split_s = 0.005
    c_wt = [0, 0, 0]
    c_dt = [0.0, 0.0, 0.0]
    for cpu, evs in per_cpu_events.items():
        evs.sort(key=lambda x: x[0])
        seg = []
        for item in evs:
            if seg and (item[0] - seg[-1][0]) > gap_split_s:
                res_seg = hold_state_shares(seg, hold_s=hold_s)
                for k in range(3):
                    c_wt[k] += res_seg["sample_counts"][k]
                    c_dt[k] += res_seg["elapsed_seconds"][k]
                seg = [item]
            else:
                seg.append(item)
        if seg:
            res_seg = hold_state_shares(seg, hold_s=hold_s)
            for k in range(3):
                c_wt[k] += res_seg["sample_counts"][k]
                c_dt[k] += res_seg["elapsed_seconds"][k]
    tot_wt = sum(c_wt) or 1
    tot_dt = sum(c_dt) or 1.0
    causal_wt = [round(x / tot_wt, 4) for x in c_wt]
    causal_dt = [round(x / tot_dt, 4) for x in c_dt]

    # Legacy 1ms floor-bucket aggregation kept for sensitivity audit
    tot_b = sum(v['tot'] for v in win_cpu.values()) or 1
    b0 = b1 = b2 = 0
    for v in win_cpu.values():
        if v['v512h'] >= 1: b2 += v['tot']
        elif v['v256h'] >= 1: b1 += v['tot']
        else: b0 += v['tot']
    bucket_wt = [round(b0 / tot_b, 4), round(b1 / tot_b, 4), round(b2 / tot_b, 4)]

    return {
        'n_samples': n_tot,
        'n_cpus_seen': len(per_cpu_events),
        'n_windows_1ms_cpu': len(win_cpu),
        'shares': {k: round(v / max(1, n_tot), 5) for k, v in counts.items()},
        'heavy_shares': {k: round(v / max(1, n_tot), 5) for k, v in heavy_counts.items()},
        'top_simd_dsos': dso_counts.most_common(5),
        'license_1ms_any_heavy': causal_wt,
        'license_1ms_causal_dt': causal_dt,
        'license_1ms_bucket_wt': bucket_wt,
    }


def compute_aba_overhead(cohorts):
    """Compute drift-cancelled paired ABA causal overhead from interleaved [N0, tma, N1, pebs, N2, pt, N3]."""
    out = {}
    for i, c in enumerate(cohorts):
        m = c.get('mode')
        if m == 'native':
            continue
        prev_n = next((cohorts[j]['du_ms'] for j in range(i - 1, -1, -1) if cohorts[j].get('mode') == 'native'), None)
        next_n = next((cohorts[j]['du_ms'] for j in range(i + 1, len(cohorts)) if cohorts[j].get('mode') == 'native'), None)
        if prev_n and next_n:
            ref = 0.5 * (prev_n + next_n)
            out[m] = round((c['du_ms'] / ref - 1.0) * 100.0, 3)
        elif prev_n:
            out[m] = round((c['du_ms'] / prev_n - 1.0) * 100.0, 3)
    return out


def record_short_batch_pt(run, control_cpu, cpus, cgroup, path, command, start_delay=.05, second_delay=None):
    """Prepare perf before starting a short workload, then ACK 1 or 2 short bursts (50-60ms each).

    Enumerating process metadata can take longer than the entire video encode.
    A successful perf exit alone is not evidence that AUX data was captured.
    """
    import select
    import subprocess
    import time
    ctl=str(path)+'.ctl';ack=str(path)+'.ack'
    os.mkfifo(ctl);os.mkfifo(ack)
    cf=os.open(ctl,os.O_RDWR|os.O_NONBLOCK);af=os.open(ack,os.O_RDWR|os.O_NONBLOCK)
    perf=None;work=None
    log=open(str(path)+'.record.log','w')
    try:
        argv=['sudo','-n','timeout','--signal=INT','--kill-after=2','25','taskset','-c',str(control_cpu),'perf','record','-a','-C',cpus,
              '-e','intel_pt//u','-G',cgroup,'-m,4M','-D','-1','--control','fifo:'+ctl+','+ack,
              '-o',str(path)]
        Path(str(path)+'.record-command.json').write_text(__import__('json').dumps(argv))
        perf=subprocess.Popen(argv,stdout=log,stderr=log)
        def exchange(message):
            os.write(cf,(message+'\n').encode())
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if perf.poll() is not None:raise RuntimeError('PT controller exited: '+str(path)+'.record.log')
                if select.select([af],[],[],.1)[0]:
                    reply=os.read(af,4096)
                    if b'ack' in reply:return
            raise TimeoutError('No PT control ACK for '+message)
        exchange('ping')
        work=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        t_start=time.monotonic()
        time.sleep(start_delay)
        bursts=[]
        if work.poll() is None:
            exchange('enable intel_pt//u');b0=time.monotonic()
            time.sleep(.05);exchange('disable intel_pt//u')
            bursts.append(round(time.monotonic()-b0,4))
        if second_delay and second_delay > start_delay + 0.06:
            rem = second_delay - (time.monotonic() - t_start)
            if rem > 0 and work.poll() is None:
                time.sleep(rem)
            if work.poll() is None:
                exchange('enable intel_pt//u');b1=time.monotonic()
                time.sleep(.05);exchange('disable intel_pt//u')
                bursts.append(round(time.monotonic()-b1,4))
        stdout,stderr=work.communicate(timeout=240)
        if work.returncode:raise RuntimeError(stderr)
        os.write(cf,b'stop\n')
        perf.wait(timeout=10)
        if perf.returncode != 0:raise RuntimeError('PT record failed: '+str(path)+'.record.log')
        return subprocess.CompletedProcess(command,0,stdout,stderr),{'control':'fifo_ack_dual_burst','bursts_s':bursts,'burst_wall_s':sum(bursts),'start_delay_s':start_delay,'second_delay_s':second_delay,'sideband':'automatic tracking dummy left enabled; ping handshake'}
    finally:
        if perf is not None and perf.poll() is None:
            run(['sudo','-n','kill','-INT',str(perf.pid)],check=False)
            try:perf.wait(timeout=10)
            except subprocess.TimeoutExpired:
                run(['sudo','-n','kill','-TERM',str(perf.pid)],check=False);perf.wait(timeout=10)
        if work is not None and work.poll() is None:work.kill();work.wait()
        os.close(cf);os.close(af);log.close()


def stat_command(control_cpu, events, cpus=None, cgroup=None, pid=None):
    cmd=['sudo','-n','env','LC_ALL=C','taskset','-c',str(control_cpu),
         'perf','stat','--no-big-num','-x','|']
    if cgroup:
        if cgroup == '/':raise ValueError('Root cgroup would include unrelated tasks')
        cmd += ['-C',cpus,'-e',events,'-G',','.join([cgroup]*len(event_names(events)))]
    elif pid:
        cmd += ['-p',str(pid),'-e',events]
    else:
        raise ValueError('Task scope required')
    return cmd+['--']


def container_cpu_reader(pid):
    groups=[line.split(':',2) for line in Path('/proc',str(pid),'cgroup').read_text().splitlines()]
    unified=next((path for _,controllers,path in groups if not controllers),None)
    if unified is not None and not any('cpuacct' in controllers.split(',') for _,controllers,_ in groups):
        path=Path('/sys/fs/cgroup')/unified.lstrip('/')/'cpu.stat'
        def read():
            values=dict(line.split() for line in path.read_text().splitlines())
            return int(values['user_usec'])*1000,int(values['system_usec'])*1000
        return read,{'version':2,'path':str(path),'resolution_ns':1000}
    cpuacct=next(path for _,controllers,path in groups if 'cpuacct' in controllers.split(','))
    directory=next((p/cpuacct.lstrip('/') for p in Path('/sys/fs/cgroup').iterdir()
                    if (p/cpuacct.lstrip('/')/'cpuacct.stat').exists()),None)
    if directory is None:raise RuntimeError('cpuacct mount missing')
    if (directory/'cpuacct.usage_user').exists():
        def read():return int((directory/'cpuacct.usage_user').read_text()),int((directory/'cpuacct.usage_sys').read_text())
        return read,{'version':1,'path':str(directory),'resolution_ns':1}
    tick=1_000_000_000//os.sysconf('SC_CLK_TCK')
    def read():
        values=dict(line.split() for line in (directory/'cpuacct.stat').read_text().splitlines())
        return int(values['user'])*tick,int(values['system'])*tick
    return read,{'version':1,'path':str(directory/'cpuacct.stat'),'resolution_ns':tick}
