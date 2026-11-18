"""Frozen form-specific response probes; counts exclude loop control."""
import pathlib,json
root=pathlib.Path(__file__).resolve().parent;asm=['.text'];entries=[];meta=[]
regs=[f'%r{i}' for i in range(8,16)]
def emit(name,body,setup,ops,k,family,signature,kind='throughput',extra=None):
 asm.extend(['.p2align 6',f'.globl {name}',f'.type {name},@function',name+':','push %rbx','push %r12','push %r13','push %r14','push %r15',*setup,'.p2align 6',name+'_body:',*body,name+'_body_end:','dec %rdi',f'jnz {name}_body','mov %r8,%rax','pop %r15','pop %r14','pop %r13','pop %r12','pop %rbx','ret',f'.size {name},.-{name}'])
 entries.append((name,ops,k,family));meta.append(dict(name=name,operations_per_loop=ops,chains=k,family=family,signature=signature,interpretation=kind,**(extra or {})))
setup=['mov $3,%rbx']+[f'mov $1,{r}' for r in regs]
for op in ['addreg','subreg','imul','lea_simple','lea_complex']:
 for bits in ([32,64] if op in ['addreg','subreg','imul'] else [64]):
  for k in [1,3,6,8]:
   body=[]
   for j in range(120):
    r=regs[j%k]+('d' if bits==32 else '')
    if op in ['addreg','subreg']:ins=f'{op[:3]} '+('%ebx' if bits==32 else '%rbx')+f',{r}'
    elif op=='imul':ins=f'imul $3,{r},{r}'
    else:ins=f'lea '+(f'({r},%rbx)' if op=='lea_simple' else f'8({r},%rbx,2)')+f',{r}'
    body.append(ins)
   sig=(('add' if op=='addreg' else 'sub')+f'|r{bits},r{bits}') if op in ['addreg','subreg'] else f'imul|r{bits},r{bits},imm' if op=='imul' else 'lea|r64,m64'
   emit(f'{op}{bits}_{k}',body,setup,120,k,op+str(bits),sig,'dependent_chain_response')
emit('add_1',['add %rbx,%r8']*120,setup,120,1,'warm','add|r64,r64')
for bits in [32,64]:
 dst=[r+('d' if bits==32 else '') for r in regs];src='%ebx' if bits==32 else '%rbx'
 emit(f'mov{bits}_8',[f'mov {src},{dst[j%8]}' for j in range(120)],setup,120,8,'register_move',f'mov|r{bits},r{bits}','independent_write_throughput; move elimination allowed')
 for op in ['cmp','test']:
  emit(f'{op}{bits}_8',[f'{op} {src},{dst[j%8]}' for j in range(120)],setup,120,8,'flags_producer',f'{op}|r{bits},r{bits}','flags overwritten; no consumer; not flag latency')
emit('movimm32_8',[f'mov $7,{regs[j%8]}d' for j in range(120)],setup,120,8,'move_immediate','mov|r32,imm')
emit('zero32_8',[f'xor {regs[j%8]}d,{regs[j%8]}d' for j in range(120)],setup,120,8,'zero_idiom','xor|r32,r32','same-register zero idiom only')
memsetup=setup+['mov (%rsi),%rsi']
for bits in [32,64]:
 for op in ['load','store','cmpmem']:
  body=[]
  for j in range(120):
   r=regs[j%8]+('d' if bits==32 else '');addr=f'{(j%8)*64}(%rsi)'
   body.append(f'mov {addr},{r}' if op=='load' else f'mov {r},{addr}' if op=='store' else f'cmp {r},{addr}')
  sig=f'mov|r{bits},m{bits}' if op=='load' else f'mov|m{bits},r{bits}' if op=='store' else f'cmp|m{bits},r{bits}'
  emit(f'hot_{op}{bits}',body,memsetup,120,8,'hot_'+op,sig,'L1-resident independent addresses; conditional service response, not actual workload locality')
for k in [1,3,6,8]:
 emit(f'forward64_{k}',[x for j in range(60) for x in [f'mov {regs[j%k]},{64*(j%k)}(%rsi)',f'mov {64*(j%k)}(%rsi),{regs[j%k]}']],memsetup,60,k,'store_forward','store+load|64','compound store/load pair; operations count PAIRS')
for fraction in [1,2,3]:
 body=[]
 for j in range(30):
  body += [f'add %rbx,{regs[(j+x)%4]}' for x in range(fraction)]
  body += [f'imul $3,{regs[4+(j+x)%4]},{regs[4+(j+x)%4]}' for x in range(4-fraction)]
 emit(f'mix_add_imul_{fraction}of4',body,setup,120,8,'mixed_integer','mixed','separate four-chain pools',{'add_fraction':fraction/4})
# 4-byte NOP encoding is explicit; body byte size checked against symbols.
for size in [256,4096,32768,131072,524288,2097152]:
 emit('nop4_'+str(size),['.byte 0x0f,0x1f,0x40,0x00']*(size//4),setup,size//4,0,'nop4_frontend','nop|4bytes','sequential NOP reference',{'expected_body_bytes':size})
# 64B blocks: 15 exact 4B NOPs + one short JMP + 2 unreachable padding bytes.
for size in [4096,32768,131072,524288,2097152]:
 name='jump64_'+str(size);body=[];n=size//64
 for j in range(n):
  body += [f'.L_{name}_{j}:']+['.byte 0x0f,0x1f,0x40,0x00']*15
  target=f'.L_{name}_{j+1}' if j+1<n else name+'_body_end'
  body += [f'.byte 0xeb, 0x02','.byte 0x90,0x90']
 emit(name,body,setup,n*16,0,'jump_frontend','15NOP+JMP/block','direct forward branches; padding not executed',{'expected_body_bytes':size,'executed_bytes_per_loop':n*62,'branches_per_loop':n})
asm+=['.section .note.GNU-stack,"",@progbits'];(root/'gadgets.S').write_text('\n'.join(asm)+'\n')
h=['typedef unsigned long long (*gadget_fn)(unsigned long long, void**);','struct gadget {const char *name;gadget_fn fn;unsigned ops,chains;const char *family;};']
h += [f'extern unsigned long long {n}(unsigned long long,void**);' for n,_,_,_ in entries]
h += ['static struct gadget gadgets[] = {']+[f'{{"{n}",{n},{o},{k},"{f}"}},' for n,o,k,f in entries]+['};']
(root/'gadgets.h').write_text('\n'.join(h)+'\n');(root/'probe_protocol.json').write_text(json.dumps(meta,indent=2));print(json.dumps({'gadgets':len(meta)}))
