"""Build portable analysis tools with the selected venv's Capstone. No sudo."""
from pathlib import Path
import argparse,json,subprocess,sys
import capstone

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('build'));a=p.parse_args()
    root=Path(__file__).resolve().parents[1];out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    cs=Path(capstone.__file__).parent
    libs=sorted((cs/'lib').glob('libcapstone.so*'))
    if not libs:raise FileNotFoundError('Linux Capstone shared library in selected Python environment')
    common=['-std=c++17','-O2','-I'+str(cs/'include'),'-I'+str(root/'native')]
    link=[str(libs[0]),'-Wl,-rpath,'+str(cs/'lib')]
    targets=[('native/replay_full.cpp','replay_full',False),('native/export_trace.cpp','export_trace.so',True),('native/account.cpp','account.so',True),('diagnostics/dependency_model.cpp','dependency_model',False),('diagnostics/branch_replay.cpp','branch_replay',False),('diagnostics/branch_audit_v3.cpp','branch_audit.so',True),('diagnostics/memory_models_v2.cpp','memory_models',False),('diagnostics/memory_structure_v2.cpp','memory_structure',False),('diagnostics/control_models.cpp','control_models.so',True)]
    targets.append(('native/stream_windows.cpp','stream_windows.so',True))
    targets.append(('native/export_ranges.cpp','export_ranges.so',True))
    targets.append(('native/phase_preview.cpp','phase_preview.so',True))
    report=[]
    for src,name,shared in targets:
        cmd=['g++',*common,*(['-shared','-fPIC'] if shared else []),str(root/src),*link,'-o',str(out/name)]
        r=subprocess.run(cmd,capture_output=True,text=True)
        report.append({'source':src,'argv':cmd,'returncode':r.returncode,'stderr':r.stderr})
        if r.returncode:
            (out/'build-report.json').write_text(json.dumps(report,indent=2))
            raise RuntimeError(r.stderr)
    cmd=['gcc','-O2','-Wall','-Wextra',str(root/'collection/exec_gate.c'),'-o',str(out/'exec_gate')]
    sp=subprocess.run(cmd,capture_output=True,text=True)
    report.append({'source':'collection/exec_gate.c','argv':cmd,'returncode':sp.returncode,'stderr':sp.stderr})
    (out/'build-report.json').write_text(json.dumps(report,indent=2))
    if sp.returncode:raise RuntimeError(sp.stderr)
    cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(root/'collection/pmu_branch.c'),'-o',str(out/'pmu_branch.so')]
    sp=subprocess.run(cmd,capture_output=True,text=True)
    report.append({'source':'collection/pmu_branch.c','argv':cmd,'returncode':sp.returncode,'stderr':sp.stderr})
    (out/'build-report.json').write_text(json.dumps(report,indent=2))
    if sp.returncode:raise RuntimeError(sp.stderr)
    print(json.dumps({'built':len(report),'python':sys.executable,'capstone':capstone.__version__}))
if __name__=='__main__':main()
