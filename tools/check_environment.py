"""Print only runtime versions and import health; does not install dependencies."""
import importlib,importlib.metadata,json,os,platform,shutil,sys
mods={'numpy':'numpy','scipy':'scipy','pandas':'pandas','scikit-learn':'sklearn','matplotlib':'matplotlib','pytest':'pytest','capstone':'capstone','unicorn':'unicorn'}
rows={}
for package,module in mods.items():
    try:
        importlib.import_module(module)
        rows[package]={'version':importlib.metadata.version(package),'import':'ok'}
    except Exception as e:rows[package]={'import':'failed','error':str(e)}
print(json.dumps({'python':sys.executable,'version':platform.python_version(),'prefix':sys.prefix,'base_prefix':sys.base_prefix,'venv':sys.prefix!=sys.base_prefix,'uid':os.getuid() if hasattr(os,'getuid') else None,'packages':rows,'tools':{k:shutil.which(k) for k in ['perf','gcc','g++','docker','gdb']}},indent=2))
