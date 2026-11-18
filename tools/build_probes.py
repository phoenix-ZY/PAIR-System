"""Build frozen probes into a fresh run root without running a measurement."""
from pathlib import Path
import argparse,json,shutil,subprocess,sys
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run-dir',type=Path,required=True);a=p.parse_args()
source=Path(__file__).resolve().parents[1]/'probes';root=a.run_dir.resolve()/'hardware'
root.mkdir(parents=True,exist_ok=False);report=[]
for family,name in [('core','generate_probes.py'),('memory','generate.py'),('fp','generate_fp64.py'),('sp','generate.py')]:
    d=root/family;d.mkdir()
    for n in [name,'probe.c']:shutil.copy2(source/family/n,d/n)
    subprocess.run([sys.executable,str(d/name)],check=True)
    cmd=['gcc','-O2','-march=x86-64',str(d/'probe.c'),str(d/'gadgets.S'),'-lm','-o',str(d/'probe')]
    r=subprocess.run(cmd,capture_output=True,text=True);report.append({'family':family,'argv':cmd,'rc':r.returncode,'stderr':r.stderr})
    (root/'build.json').write_text(json.dumps(report,indent=2))
    r.check_returncode()
print(json.dumps({'built':len(report),'output':str(root)}))
