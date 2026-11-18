"""Fixed normal-valued FP64 recurrence probes; every chain returns to exactly1."""
from pathlib import Path
import json
P=Path(__file__).resolve().parent;asm=['.text'];entries=[];meta=[]
def emit(name,body,setup,ops,k,family,verify):
 asm.extend(['.p2align 6',f'.globl {name}',f'.type {name},@function',name+':',*setup,'.p2align 6',name+'_body:',*body,name+'_body_end:','dec %rdi',f'jnz {name}_body',*verify,'ret',f'.size {name},.-{name}'])
 entries.append((name,ops,k,family))
emit('add_1',['add $1,%r8']*120,['mov $1,%r8'],120,1,'warm',['mov %r8,%rax'])
for mn in ['addsd','subsd','mulsd','divsd','addpd','mulpd']:
 for k in [1,4,8]:
  name=f'{mn}_{k}';packed=mn.endswith('pd');mult=mn.startswith(('mul','div'));c1='two' if mult else 'half';c2='half' if mult else 'negative_half'
  setup=['movapd one(%rip),%xmm'+str(i) for i in range(k)]+[f'movapd {c1}(%rip),%xmm14',f'movapd {c2}(%rip),%xmm15']
  body=[f'{mn} %xmm{14+(j//k)%2},%xmm{j%k}' for j in range(144)]
  verify=['xor %r8,%r8','movabs $0x3ff0000000000000,%rdx']
  for i in range(k):
   verify += [f'movq %xmm{i},%rax','xor %rdx,%rax','or %rax,%r8']
   if packed:verify += [f'pshufd $0x4e,%xmm{i},%xmm9','movq %xmm9,%rax','xor %rdx,%rax','or %rax,%r8']
  verify+=['mov %r8,%rax'];emit(name,body,setup,144,k,'normal_fp64_'+mn,verify)
  meta.append({'name':name,'mnemonic':mn,'chains':k,'ops_per_loop':144,'unit':'ISA instruction (packed has2 double lanes)','expected_checksum':0,'normal_value_protocol':'each chain alternates exact normal operands and returns to1 each loop; all active output lanes checked','signature':mn+' xmm,xmm','interpretation':'K1 destination recurrence; K4/K8 finite-chain response, not guaranteed saturated throughput'})
asm+=['.section .rodata','.p2align 4','one: .double 1.0,1.0','half: .double 0.5,0.5','negative_half: .double -0.5,-0.5','two: .double 2.0,2.0','.section .note.GNU-stack,"",@progbits']
h=['typedef unsigned long long (*gadget_fn)(unsigned long long,void**);','struct gadget {const char*name;gadget_fn fn;unsigned ops,chains;const char*family;};']+[f'extern unsigned long long {n}(unsigned long long,void**);' for n,o,k,f in entries]+['static struct gadget gadgets[] = {']+[f'{{"{n}",{n},{o},{k},"{f}"}},' for n,o,k,f in entries]+['};']
for name,s in [('gadgets.S','\n'.join(asm)+'\n'),('gadgets.h','\n'.join(h)+'\n'),('fp64_protocol.json',json.dumps(meta,indent=2))]:
 with (P/name).open('x') as f:f.write(s)
