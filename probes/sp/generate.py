from pathlib import Path
import json,sys
P=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent;asm=['.text'];entries=[];meta=[]
def emit(name,body,setup,k,kind,signature,unit='instruction',ops=None):
 ops=ops or len(body)
 asm.extend(['.p2align 6',f'.globl {name}',f'.type {name},@function',name+':','push %rbx','push %r12','push %r13','push %r14','push %r15',*setup,'.p2align 6',name+'_body:',*body,name+'_body_end:','dec %rdi',f'jnz {name}_body','mov %r8,%rax','pop %r15','pop %r14','pop %r13','pop %r12','pop %rbx','ret',f'.size {name},.-{name}'])
 entries.append((name,ops,k,kind));meta.append(dict(name=name,operations_per_loop=ops,chains=k,kind=kind,signature=signature,unit=unit))
gpr=['mov $17,%rbx']+[f'mov $17,%r{i}' for i in range(8,16)]
fp=gpr+['mov $0x40000000,%eax','movd %eax,%xmm14','mov $0x3f000000,%eax','movd %eax,%xmm15','mov $0x3f800000,%eax']+[f'movd %eax,%xmm{i}' for i in range(8)]
emit('add_1',['add %rbx,%r8']*120,gpr,1,'warm','add|r64,r64')
for op in ['addss','mulss','divss']:
 for k in [1,3,6,8]:
  # Alternate reciprocal-like NORMAL operands per chain, avoiding overflow/denormals.
  body=[f'{op} %xmm{14 if (j//k)%2==0 else 15},%xmm{j%k}' for j in range(144)]
  if op=='addss':body=[f'addss %xmm15,%xmm{j%k}' for j in range(144)]
  emit(f'{op}_{k}',body,fp,k,'dependent_scalar_sp_normal_operands',op+'|xmm.low32,xmm.low32')
for k in [1,3,6,8]:
 emit(f'hot_addss_{k}',[f'addss {(j%8)*64}(%rsi),%xmm{j%k}' for j in range(120)],fp+['mov (%rsi),%rsi'],k,'conditional_L1_scalar_sp','addss|xmm.low32,m32')
for bits in [32,64]:
 for k in [1,8]:
  emit(f'cvtsi2ss{bits}_{k}',[f'cvtsi2ss '+('%ebx' if bits==32 else '%rbx')+f',%xmm{j%k}' for j in range(120)],fp,k,'conversion_throughput_not_latency',f'cvtsi2ss|xmm.low32,r{bits}')
for k in [1,3,8]:
 body=[]
 for j in range(60):body += [f'cvtsi2ss %r{8+j%k}d,%xmm{j%k}',f'cvttss2si %xmm{j%k},%r{8+j%k}d']
 emit(f'cvt_roundtrip_{k}',body,fp,k,'compound_conversion_roundtrip','cvtsi2ss+cvttss2si|pair','pair',60)
for k in [1,8]:
 emit(f'movss_{k}',[f'movss %xmm14,%xmm{j%k}' for j in range(120)],fp,k,'scalar_move_throughput_not_latency','movss|xmm.low32,xmm.low32')
 emit(f'pxor_zero_{k}',[f'pxor %xmm{j%k},%xmm{j%k}' for j in range(120)],fp,k,'zero_idiom_throughput_not_latency','pxor|xmm.same,xmm.same')
 emit(f'movsxd_{k}',[f'movslq %r{8+j%k}d,%r{8+j%k}' for j in range(120)],gpr,k,'sign_extension_chain','movsxd|r64,r32')
for op,bits in [('sar',32),('sar',64),('shr',64)]:
 for k in [1,3,6,8]:
  emit(f'{op}{bits}_{k}',[f'{op} $1,%r{8+j%k}'+('d' if bits==32 else '') for j in range(120)],gpr,k,'shift_chain_fixed_count',f'{op}|r{bits},imm1')
asm+=['.section .note.GNU-stack,"",@progbits'];(P/'gadgets.S').write_text('\n'.join(asm)+'\n')
h=['typedef unsigned long long (*gadget_fn)(unsigned long long, void**);','struct gadget {const char *name;gadget_fn fn;unsigned ops,chains;const char *family;};']
h += [f'extern unsigned long long {n}(unsigned long long,void**);' for n,_,_,_ in entries]
h += ['static struct gadget gadgets[] = {']+[f'{{"{n}",{n},{o},{k},"{f}"}},' for n,o,k,f in entries]+['};']
(P/'gadgets.h').write_text('\n'.join(h)+'\n');(P/'probe_protocol.json').write_text(json.dumps(meta,indent=2))
print(json.dumps({'gadgets':len(meta)}))
