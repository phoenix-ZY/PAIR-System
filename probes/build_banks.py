from pathlib import Path
import json,hashlib,math
import argparse
p=argparse.ArgumentParser();p.add_argument('--data-dir',type=Path,required=True);p.add_argument('--output-dir',type=Path,required=True);p.add_argument('--hosts',nargs='+',choices=['SPR','ICX','SKX'],default=['SPR']);a=p.parse_args()
D=a.data_dir;B=a.output_dir;B.mkdir(exist_ok=False,parents=True);banks={}
for h,host in {'SPR':'GPUA6000','ICX':'GPU3090','SKX':'SAIL-GPU2huangtianhao'}.items():
 if h not in a.hosts:continue
 rows=[];sources={}
 for name in ['results.json','retry.json','sp_results.json','sp_retry.json']:
  f=D/host/'hardware'/name
  if f.exists():rows+=json.loads(f.read_text())['rows'];sources[name]=hashlib.sha256(f.read_bytes()).hexdigest()
 assert (D/host/'hardware/sp_results.json').exists(),'SP not complete'
 accepted={}
 for r in rows:
  key=r['protocol']['name']+':'+str(r['protocol']['bytes'])
  if r.get('accepted') and key not in accepted:accepted[key]=r
 def m(n,size=0):return accepted[n+':'+str(size)]['measurement']
 def c(n,size=0):return m(n,size)['cycles_per_operation']
 alt,ran=m('branch_alternate',32768),m('branch_random50',32768);pen=(ran['cycles']-alt['cycles'])/(ran['branch_misses']-alt['branch_misses']);assert pen>0
 cache=json.loads((D/host/'cache.json').read_text());l1=next(x['size'] for x in cache if x['level']=='1' and x['type']=='Instruction');l1=int(l1.rstrip('K'))*1024
 lines=[f'{i} {c(n+"_8")} {c(n+"_1")}' for i,n in enumerate(['addreg64','imul64','lea_simple64','sar64'])]
 lines+=[f'4 {c("mov64_8")} -1',f'5 {c("cmp64_8")} -1']
 lines += [f'{i} {c(n+"_8")} {c(n+"_1")}' for i,n in [(6,'addss'),(7,'mulss'),(8,'divss')]]
 lines += [f'9 {c("cvtsi2ss64_8")} -1',f'100 {c("pointer_1",16384)} {c("pointer_1",8388608)}',f'101 {c("pointer_8",16384)} {pen}',f'102 {l1} 0']
 lines += [f'{200+i} {c(n+"_8")} {c(n+"_1")}' for i,n in enumerate(['addsd','subsd','mulsd','divsd','addpd','mulpd'])]
 (B/(h+'.tsv')).write_text('\n'.join(lines)+'\n')
 banks[h]={'source_host':host,'accepted_conditions':len(accepted),'responses':{k:r['measurement']['cycles_per_operation'] for k,r in accepted.items()},'branch_delta_cycles_per_extra_miss':pen,'L1I_bytes':l1,'cache':cache,'records':accepted,'sha256':sources,'missing_conditions':sorted({r['protocol']['name']+':'+str(r['protocol']['bytes']) for r in rows}-set(accepted))}
neutral=[f'{i} 1 '+('-1' if i in [4,5,9] else '1') for i in range(10)]+['100 1 2','101 1 1','102 32768 0']+[f'{200+i} 1 1' for i in range(6)]
(B/'neutral.tsv').write_text('\n'.join(neutral)+'\n')
(B/'hardware_banks_full.json').write_text(json.dumps({'selection':'first quality-accepted fixed-condition measurement with at most one retry. H used only inside Phi. K responses are conditional finite-chain costs, not guaranteed exact latency/saturated throughput. cvtsi2ss throughput only; conversion roundtrip not split into individual latencies. Fixed SP exact 2 and0.5 multiplicative operands; hot memory is L1-resident conditional reference.','banks':banks},indent=2))
print(json.dumps({h:{'accepted':b['accepted_conditions'],'missing':b['missing_conditions'],'branch_delta':b['branch_delta_cycles_per_extra_miss']} for h,b in banks.items()}))
