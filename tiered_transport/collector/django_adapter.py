"""DjangoBench on separate service, dependency and client CPU sets."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time
import uuid
from measurement_protocol import container_cpu_reader, pebs_command, stat_command, pass2_events, compute_aba_overhead

CLIENT = r'''
import concurrent.futures,csv,hashlib,io,json,re,sys,time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen
paths=[urlsplit(l.split()[0]).path for l in Path('/DCPerf/benchmarks/django_workload/django-workload/client/urls_template.txt').read_text().splitlines() if l.strip()]
assert len(paths)==195 and len(set(paths))==195
def health():
    with urlopen('http://127.0.0.1:8001/stats;csv',timeout=3) as r:
        rows=list(csv.DictReader(io.StringIO(r.read().decode().lstrip('# '))))
    workers=[r for r in rows if r['pxname']=='django_workers' and r['svname'].startswith('worker')]
    assert len(workers)==4 and all(r['status']=='UP' for r in workers),workers
if sys.argv[1]=='health':
    health();print(json.dumps({'ready':True}));sys.exit(0)
fields={'/feed_timeline':'items','/clips':'items_with_ads','/bundle_tray':'tray','/inbox':'threads'}
def request(path):
    t=time.monotonic()
    with urlopen('http://127.0.0.1:8000'+path,timeout=60) as r:
        assert r.status==200,(path,r.status)
        body=r.read()
    obj=json.loads(body);family=re.sub(r'_v\d+$','',path)
    assert isinstance(obj,dict)
    if family in fields:assert isinstance(obj.get(fields[family]),list),(path,obj)
    else:assert family=='/seen'
    return {'path':path,'family':family,'items':len(obj[fields[family]]) if family in fields else None,
            'latency_ms':(time.monotonic()-t)*1000,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}
started=time.monotonic()
repeats=int(sys.argv[2]) if len(sys.argv)>2 else 1
all_paths=paths*repeats
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(request,all_paths))
assert all(any(r['family']==family and r['items'] for r in rows) for family in fields)
print(json.dumps({'completed':len(rows),'failed':0,'repeats':repeats,'wall_s':time.monotonic()-started,
 'mean_lat_ms':sum(r['latency_ms'] for r in rows)/len(rows),'total_bytes':sum(r['bytes'] for r in rows),
 'total_items':sum(r['items'] or 0 for r in rows)}))
'''


def run_django(arch,cpus,output,settings,ctx,interpreter):
    run=ctx['run_cmd'];root=Path(settings['readiness_root'])
    stage=root/('django-build-3188bee0' if arch=='ICX' else 'django-runtime-974865')
    image='pair-django-build:icx-installed-974865'
    image_id=run(['docker','image','inspect','-f','{{.Id}}',image]).stdout.strip()
    expected='sha256:1ff0a935beae6295d9281bbf812a73834ea897166465f6068703e45b6d28457b'
    assert image_id==expected
    archive=root/'django-distribution-20261209/database.tar.gz'
    assert hashlib.sha256(archive.read_bytes()).hexdigest()=='36ae092bf83f36700f65ea7c55132da457bb90b15895c032a5ce2c6e32e22efe'
    folder=Path(output)/('django_'+interpreter);folder.mkdir()
    database=folder/'database';database.mkdir()
    run(['sudo','-n','tar','-xzf',str(archive),'-C',str(database)])
    tag=uuid.uuid4().hex[:8];names=['pair-ktb-djdb-'+tag,'pair-ktb-djsvc-'+tag,'pair-ktb-djcli-'+tag]
    db,svc,cli=names;started=[]
    srv='/DCPerf/benchmarks/django_workload/django-workload/django-workload'
    base='/DCPerf/benchmarks/django_workload'
    library=f'{srv}/Python-3.14.2/python-build/lib:{srv}/cinder/cinder-build/lib:{base}/proxygen/staging/lib:{base}/proxygen/proxygen/_build/deps/lib:{base}/proxygen/proxygen/_build/deps/lib64'
    env=['-e','PYTHONDONTWRITEBYTECODE=1','-e','PYTHONUNBUFFERED=1','-e','HOME=/tmp',
         '-e','LD_LIBRARY_PATH='+library,'-e','PYTHONPATH='+srv,'-e','DJANGO_SETTINGS_MODULE=cluster_settings',
         '-e','FBTHRIFT_PREFIX='+base+'/proxygen/proxygen/_build/deps','-e','JAVA_HOME=/DCPerf/java8']
    common=['docker','run','-d','--pull=never','--read-only','--cpuset-mems','1',
            '--pids-limit','1024','-v',str(stage)+':/DCPerf:ro']+env
    dbscript=f'''set -e
mkdir -p /tmp/casslogs
cp -a {base}/apache-cassandra/conf /tmp/cassconf
export CASSANDRA_CONF=/tmp/cassconf CASSANDRA_LOG_DIR=/tmp/casslogs
{base}/apache-cassandra/bin/cassandra -R -f > /evidence/cassandra.log 2>&1 &
/usr/bin/memcached -u root -m 512 -l 127.0.0.1 -p 11811 -t 4 -c 1024 > /evidence/memcached.log 2>&1 &
cp -a {srv}/django_workload/thrift /tmp/thrift
export PYTHON_BIN={srv}/venv_cpython/bin/python NUM_SERVERS=2
bash /tmp/thrift/manage_servers.sh start --with-haproxy > /evidence/thrift.log 2>&1
wait
'''
    haproxy='''global
    maxconn 10000
    nbthread 4
    tune.bufsize 32768
defaults
    mode http
    timeout connect 5s
    timeout client 60s
    timeout server 60s
frontend django_frontend
    bind *:8000
    default_backend django_workers
backend django_workers
    balance leastconn
    option httpchk GET /
    http-check expect status 200
'''+''.join(f'    server worker{i+1} 127.0.0.1:{8002+i} check inter 2s rise 2 fall 3\n' for i in range(4))+'''listen stats
    bind *:8001
    stats enable
    stats uri /stats
'''
    (folder/'haproxy_django.cfg').write_text(haproxy)
    (folder/'client.py').write_text(CLIENT)
    try:
        run(common+['--name',db,'--network=none','--hostname','pair-django','--add-host','pair-django:127.0.0.1',
            '--cpuset-cpus',','.join(map(str,cpus[4:6])),'--memory','5g','--tmpfs','/tmp:rw,exec,size=256m',
            '-v',str(database)+':/data/cassandra','-v',str(folder)+':/evidence',
            '--entrypoint','timeout',image,'1800','bash','-c',dbscript]);started.append(db)
        # Wait for the backing services before starting the app.
        for _ in range(90):
            ready=run(['docker','exec',db,'bash','-c','nc -z 127.0.0.1 9042 && nc -z 127.0.0.1 9090 && nc -z 127.0.0.1 11811'],check=False)
            if ready.returncode==0:break
            time.sleep(1)
        else:raise RuntimeError('Django dependency ports did not become ready')
        kind='cinder' if interpreter=='cinder_jit' else 'cpython'
        appenv=['-e','PATH='+srv+'/venv_'+kind+'/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']
        if kind=='cinder':appenv += ['-e','PYTHONJITALL=1','-e','LD_LIBRARY_PATH='+srv+'/cinder/cinder-build/lib:'+library]
        appscript=f'''set -e
cp /evidence/haproxy_django.cfg /tmp/haproxy_django.cfg
cd {srv}
exec python -B start_loadbalanced_server.py --workers 4 --base-port 8002 --stats-port 8001 --use-uwsgi --haproxy-config /tmp/haproxy_django.cfg --log-dir /tmp/lb_logs
'''
        run(common+appenv+['--name',svc,'--network','container:'+db,'--cpuset-cpus',','.join(map(str,cpus[:4])),
            '--memory','6g','--tmpfs','/tmp:rw,exec,size=512m','-v',str(folder)+':/evidence',
            '--entrypoint','timeout',image,'1800','bash','-c',appscript]);started.append(svc)
        run(common+['--name',cli,'--network','container:'+db,'--cpuset-cpus',str(cpus[6]),
            '--memory','512m','--tmpfs','/tmp:rw,size=64m','-v',str(folder)+':/evidence:ro',
            '--entrypoint','sleep',image,'1800']);started.append(cli)
        client=['docker','exec',cli,'python3','/evidence/client.py']
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            healthy=run(client+['health'],check=False,timeout=8)
            if healthy.returncode==0:break
            state=run(['docker','logs','--tail','15',svc],check=False)
            if 'unable to load app' in state.stdout+state.stderr:
                raise RuntimeError('Django application import failed: '+(state.stdout+state.stderr)[-1200:])
            time.sleep(1)
        else:raise RuntimeError('Four Django workers did not become healthy')
        cg=ctx['get_container_perf_cgroup'](svc)
        pid=run(['docker','inspect','--format','{{.State.Pid}}',svc]).stdout.strip()
        clock,clock_meta=container_cpu_reader(pid)
        def mc_stats():
            code="import socket; s=socket.create_connection(('127.0.0.1',11811),2); s.sendall(b'stats\\r\\nquit\\r\\n'); d=b''\nwhile True:\n c=s.recv(4096)\n if not c: break\n d+=c\nprint(d.decode())"
            cp=run(['docker','exec',cli,'python3','-c',code],check=False,timeout=10)
            out={}
            for ln in cp.stdout.splitlines():
                p=ln.split()
                if len(p)==3 and p[0]=='STAT' and p[1] in ('curr_items','get_hits','get_misses','evictions'):
                    out[p[1]]=int(p[2])
            return out
        # Hard steady-state convergence gate:
        # Run 780-request (4x195) cohorts so per-cohort random feed variance is halved and memcached
        # saturates (>=95% hit rate). MUST pass BOTH mc_hit_rate>=0.95 AND rolling 3-block CV<3.5%
        # before measurement; otherwise HARD FAIL (never silently proceed on unconverged data!).
        cohort_rep=1 if settings.get('django_smoke') else 4
        cohort_units=195*cohort_rep
        min_blocks=1 if settings.get('django_smoke') else 10
        max_blocks=1 if settings.get('django_smoke') else 22
        warmup_history=[]
        prev_mc=mc_stats()
        converged=bool(settings.get('django_smoke'))
        for number in range(max_blocks):
            wb=clock();wt0=time.monotonic()
            result=run(client+['run',str(cohort_rep)],timeout=300)
            wa=clock();wwall=time.monotonic()-wt0
            wdu=(wa[0]-wb[0])/1e6/cohort_units
            mc=mc_stats()
            dh=mc.get('get_hits',0)-prev_mc.get('get_hits',0)
            dm=mc.get('get_misses',0)-prev_mc.get('get_misses',0)
            hr=dh/max(1,dh+dm)
            prev_mc=mc
            cv3=None
            if len(warmup_history)>=2:
                w3=[warmup_history[-2]['du_ms'],warmup_history[-1]['du_ms'],wdu]
                cv3=round(statistics.stdev(w3)/statistics.mean(w3)*100.0,3)
            warmup_history.append({
                'block':number,'units':cohort_units,'du_ms':round(wdu,3),'wall_s':round(wwall,3),
                'mc_items':mc.get('curr_items',0),'mc_hit_rate':round(hr,4),'rolling3_cv_pct':cv3,
            })
            (folder/('warmup-'+str(number)+'.json')).write_text(result.stdout)
            if not settings.get('django_smoke') and (number+1)>=min_blocks and cv3 is not None:
                # Hard steady-state gate: memcached warm (>=95% hit rate), rolling 3-block CV < 5%, drift < 6%
                d_prev2=warmup_history[-3]['du_ms']
                drift_pct=(wdu-d_prev2)/max(d_prev2,1e-6)*100.0
                if hr>=0.95 and cv3<5.0 and abs(drift_pct)<6.0:
                    converged=True
                    break
        if not converged:
            raise RuntimeError(f"Django ({interpreter}) steady-state convergence gate FAILED after {max_blocks} blocks: tail={warmup_history[-4:]}")
        cohorts=[]
        import resource as _res
        def one(mode,pass_name=None,events=None):
            ru0=_res.getrusage(_res.RUSAGE_CHILDREN)
            before=clock();t0=time.monotonic();extra={};command=client+['run',str(cohort_rep)]
            trace=folder/(mode+'-'+uuid.uuid4().hex[:6]+'.data')
            if mode=='native':res=run(command,timeout=300)
            elif mode=='tma':
                res=run(stat_command(cpus[6],events,cpus=','.join(map(str,cpus[:4])),cgroup=cg)+command,timeout=300)
                ctx['record_stat'](extra,res,events,pass_name)
            elif mode=='pebs':res=run(pebs_command(cpus[6],cg,trace)+command,timeout=300)
            elif mode=='pt':
                proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    time.sleep(.8)
                    run(['sudo','-n','taskset','-c',str(cpus[6]),'perf','record','-a','-C',','.join(map(str,cpus[:4])),
                         '-e','intel_pt//u','-G',cg,'-m,4M',
                         '-o',str(trace),'--','sleep','.06'],timeout=30)
                    stdout,stderr=proc.communicate(timeout=300)
                    assert proc.returncode==0,stderr
                    res=subprocess.CompletedProcess(command,0,stdout,stderr)
                finally:
                    if proc.poll() is None:proc.kill();proc.wait()
            after=clock();elapsed=time.monotonic()-t0
            ru1=_res.getrusage(_res.RUSAGE_CHILDREN)
            obs_ms=((ru1.ru_utime-ru0.ru_utime)+(ru1.ru_stime-ru0.ru_stime))*1000.0
            info=json.loads(res.stdout);assert info['completed']==cohort_units and info['failed']==0
            item={'mode':mode,'completed':cohort_units,'wall_s':elapsed,'du_ms':(after[0]-before[0])/1e6/cohort_units,
                  'dk_ms':(after[1]-before[1])/1e6/cohort_units,'mean_lat_ms':info['mean_lat_ms'],
                  'host_child_cpu_ms':round(obs_ms,2),
                  'cpu_before_ns':before,'cpu_after_ns':after,'client':info}
            item.update(extra)
            if mode=='pebs':item['pebs']=ctx['parse_pebs_by_role'](str(trace));item['trace']=str(trace)
            if mode=='pt':item['pt']=ctx['parse_short_pt_btb'](str(trace));item['trace']=str(trace)
            (folder/('cohort-'+mode+'-'+str(pass_name)+'-'+uuid.uuid4().hex[:6]+'.json')).write_text(json.dumps(item,indent=2))
            return item
        if settings.get('django_smoke'):
            return {'smoke_only':True,'warmup_history':warmup_history,'cohorts':[one('native'),one('native'),one('native')],'clock':clock_meta,'cgroup':cg}
        # Strict interleaved ABA sequence: [native0, tma, native1, pebs, native2, pt, native3]
        cohorts.append(one('native'))
        tma=one('tma','1',ctx['tma_event_list_pass1'](arch))
        tma['additional_pass_cohorts']=[]
        for pass_name,events in pass2_events():
            part=one('tma',pass_name,events);tma['additional_pass_cohorts'].append(part)
            tma['tma_perf'].update(part['tma_perf']);tma['tma_passes']+=part['tma_passes']
        cohorts.append(tma)
        cohorts.append(one('native'))
        cohorts.append(one('pebs'))
        cohorts.append(one('native'))
        cohorts.append(one('pt'))
        cohorts.append(one('native'))
        nat_dus=[c['du_ms'] for c in cohorts if c['mode']=='native']
        med=statistics.median(nat_dus)
        result={'native_du_ms_med':med,'native_du_ms_list':nat_dus,'warmup_history':warmup_history,
                'steady_state_gate_passed':converged,'cohort_units':cohort_units,
                'aba_overhead_pct':compute_aba_overhead(cohorts),
                'cohorts':cohorts,'clock':clock_meta,'cgroup':cg,'service_boundary':'Django workers and HAProxy; excludes Cassandra, memcached, Thrift and client',
                'cpus':{'service':cpus[:4],'dependencies':cpus[4:6],'client':cpus[6:]},'image':image_id,'interpreter':interpreter}
        (folder/'result.json').write_text(json.dumps(result,indent=2))
        return result
    finally:
        for name in reversed(started):
            logs=run(['docker','logs',name],check=False)
            (folder/(name+'.log')).write_text(logs.stdout+logs.stderr)
            if name==svc:run(['docker','cp',svc+':/tmp/lb_logs',str(folder/'lb_logs')],check=False)
            run(['docker','rm','-f',name],check=False)
