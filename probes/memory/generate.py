"""Bounded, typed probes; total memory WS fixed while independent cycles vary."""
from pathlib import Path
import json
P=Path(__file__).resolve().parent
asm=['.text'];meta=[]
setup=['mov $17,%rbx']+[f'mov $1,%r{i}' for i in range(8,16)]
fp=setup+['mov $0x3fc00000,%eax','movd %eax,%xmm14','mov $0x3f2aaaab,%eax','movd %eax,%xmm15','mov $0x3f800000,%eax']+[f'movd %eax,%xmm{i}' for i in range(8)]
def emit(name,body,init,k,family,ret='mov %r8,%rax',extra=None):
 asm.extend(['.p2align 6',f'.globl {name}',f'.type {name},@function',name+':','push %rbx','push %r12','push %r13','push %r14','push %r15',*init,'.p2align 6',name+'_body:',*body,name+'_body_end:','dec %rdi',f'jnz {name}_body',ret,'pop %r15','pop %r14','pop %r13','pop %r12','pop %rbx','ret',f'.size {name},.-{name}'])
 meta.append(dict(name=name,ops=len(body),chains=k,family=family,**(extra or {})))
for k in [1,8]:
 emit(f'add_{k}',[f'add %rbx,%r{8+j%k}' for j in range(144)],setup,k,'integer_add')
 emit(f'divss_{k}',[f'divss %xmm{14 if (j//k)%2==0 else 15},%xmm{j%k}' for j in range(144)],fp,k,'scalar_sp_div',ret='movd %xmm0,%eax',extra={'fp_checksum':True})
for addn in [1,3]:
 body=[];ndiv=192//(addn+1)
 for j in range(ndiv):
  body += [f'add %rbx,%r{8+(j*addn+a)%8}' for a in range(addn)]
  body += [f'divss %xmm{14 if (j//8)%2==0 else 15},%xmm{j%8}']
 assert ndiv%16==0
 emit(f'mix_add_div_{addn}of{addn+1}',body,fp,8,'mixed_integer_sp',ret='movd %xmm0,%eax',extra={'fp_checksum':True,'add_fraction':addn/(addn+1),'div_fraction':1/(addn+1),'chains_per_family':8})
for k in [1,4,8]:
 init=[f'mov {j*8}(%rsi),%r{8+j}' for j in range(k)]
 emit(f'pointer_{k}',[f'mov (%r{8+j%k}),%r{8+j%k}' for j in range(128)],init,k,'random_pointer',extra={'total_working_set_fixed':True,'disjoint_cycles':True})
asm += ['.section .note.GNU-stack,"",@progbits']
(P/'gadgets.S').write_text('\n'.join(asm)+'\n')
h=['typedef unsigned long long (*fn_t)(unsigned long long,void**);','struct gadget {const char*name;fn_t fn;unsigned ops,chains;const char*family;int fp_checksum;};']
h += [f'extern unsigned long long {m["name"]}(unsigned long long,void**);' for m in meta]
h+=['static struct gadget gadgets[]={']+[f'{{"{m["name"]}",{m["name"]},{m["ops"]},{m["chains"]},"{m["family"]}",{int(m.get("fp_checksum",False))}}},' for m in meta]+['};']
(P/'gadgets.h').write_text('\n'.join(h)+'\n');(P/'gadget_protocol.json').write_text(json.dumps(meta,indent=2))
print(json.dumps({'gadgets':len(meta)}))
