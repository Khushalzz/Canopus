"""Whole-guest typed block-local SSA. Architectural state is explicit."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Literal
import re
from ..elf import Segment,PF_W,PF_X
from ..memory import VIRTUAL_ARENA_LO,VIRTUAL_ARENA_SIZE
Ty=int|Literal['bool']
WIDTHS=(8,16,32,64)
FLAGS=('CF','PF','AF','ZF','SF','OF')
_COMMON=frozenset(('zero','sign','parity'))
ALU_FLAGS={'add':_COMMON|{'carry','overflow','aux'},'sub':_COMMON|{'borrow','overflow','aux'},'and':_COMMON,'or':_COMMON,'xor':_COMMON,'mul':frozenset(),'shl':frozenset(),'lshr':frozenset(),'ashr':frozenset()}
MAX_BLOCKS=250000;MAX_CONTEXT=32;MAX_EFFECTS=256;MAX_MEM=64*1024*1024
U64_MAX=(1<<64)-1
NAME=re.compile(r'[A-Za-z][A-Za-z0-9_]{0,31}\Z')
class InvalidIR(ValueError):pass
def mask(bits):return (1<<bits)-1
def is_bits(ty):return type(ty) is int and ty in WIDTHS
def is_type(ty):return is_bits(ty) or ty=='bool'
@dataclass(frozen=True,slots=True)
class Value:
    id:int
    ty:Ty
@dataclass(frozen=True,slots=True)
class Const:
    value:int|bool
    ty:Ty
Atom=Value|Const
@dataclass(frozen=True,slots=True,order=True)
class Key:
    pc:int
    context:tuple[int,...]=()
@dataclass(frozen=True,slots=True)
class RegDecl:
    name:str
    width:int=64
@dataclass(frozen=True,slots=True)
class ReadReg:
    out:Value
    reg:str
    lsb:int=0
@dataclass(frozen=True,slots=True)
class WriteReg:
    reg:str
    src:Atom
    policy:Literal['replace','merge','zero_extend']='replace'
    lsb:int=0
@dataclass(frozen=True,slots=True)
class ReadFlag:
    out:Value
    name:str
@dataclass(frozen=True,slots=True)
class WriteFlag:
    name:str
    src:Atom|None
@dataclass(frozen=True,slots=True)
class WriteFlagSelect:
    """Conditionally update a flag value and its definedness together."""
    name:str
    cond:Atom
    yes:Atom|None
    no:Atom|None
@dataclass(frozen=True,slots=True)
class MulHigh:
    out:Value
    lhs:Atom
    rhs:Atom
    signed:bool=False
@dataclass(frozen=True,slots=True)
class Div:
    """Whole-dividend division; zero divisor/overflow are guest traps."""
    out:Value
    lhs:Atom
    high:Atom
    rhs:Atom
    signed:bool=False
    remainder:bool=False
@dataclass(frozen=True,slots=True)
class Alu:
    out:Value
    op:str
    lhs:Atom
    rhs:Atom
    flags:tuple[tuple[str,Value],...]=()
@dataclass(frozen=True,slots=True)
class Cast:
    out:Value
    src:Atom
    kind:Literal['trunc','zext','sext']
@dataclass(frozen=True,slots=True)
class BoolNot:
    out:Value
    src:Atom
@dataclass(frozen=True,slots=True)
class Select:
    out:Value
    cond:Atom
    yes:Atom
    no:Atom
@dataclass(frozen=True,slots=True)
class Load:
    out:Value
    addr:Atom
@dataclass(frozen=True,slots=True)
class CheckTarget:
    """Compare a guest scalar to one admitted static PC; never a dispatch key."""
    src:Atom
    expected:int
@dataclass(frozen=True,slots=True)
class FSLoad:
    out:Value
    disp:int
@dataclass(frozen=True,slots=True)
class FSStore:
    disp:int
    src:Atom
@dataclass(frozen=True,slots=True)
class Store:
    addr:Atom
    src:Atom
@dataclass(frozen=True,slots=True)
class Push64:
    stack_reg:str
    src:Atom
@dataclass(frozen=True,slots=True)
class Pop64:
    out:Value
    stack_reg:str
# Vector SSA has a disjoint namespace; scalar Ty remains unchanged.
@dataclass(frozen=True,slots=True)
class VValue:
    id:int
    @property
    def ty(self):return 'v128'
@dataclass(frozen=True,slots=True)
class VRegDecl:
    name:str
    width:int=128
@dataclass(frozen=True,slots=True)
class VReadReg:
    out:VValue
    reg:str
@dataclass(frozen=True,slots=True)
class VWriteReg:
    reg:str
    src:VValue|None
@dataclass(frozen=True,slots=True)
class VConst:
    out:VValue
    data:bytes
@dataclass(frozen=True,slots=True)
class VMovD:
    out:VValue
    src:Atom
@dataclass(frozen=True,slots=True)
class VXor:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VAnd:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VOr:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VMulUDQ:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VUnpackLo32:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VCmpGt32:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPandN:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VExtractD:
    out:Value
    src:VValue
@dataclass(frozen=True,slots=True)
class VUnpackLo8:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VUnpackLo16:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VUnpackLo64:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPcmpeqB:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPaddD:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPminUB:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPminSW:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPsllDImm:
    out:VValue
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VPsraDImm:
    out:VValue
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VPsrlDImm:
    out:VValue
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VAddPD:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VMulPD:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VSubPD:
    out:VValue
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VPextrW:
    out:Value
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VPmovmskb:
    out:Value
    src:VValue
@dataclass(frozen=True,slots=True)
class VF64CmpMask:
    out:VValue
    dst:VValue
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VShuffleLo16:
    out:VValue
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VShuffle32:
    out:VValue
    src:VValue
    imm8:int
@dataclass(frozen=True,slots=True)
class VLoad:
    out:VValue
    addr:Atom
    alignment:Literal[1,16]=1
@dataclass(frozen=True,slots=True)
class VLoadQ:
    out:VValue
    addr:Atom
@dataclass(frozen=True,slots=True)
class VStoreQ:
    addr:Atom
    src:VValue
@dataclass(frozen=True,slots=True)
class VStoreD:
    addr:Atom
    src:VValue
@dataclass(frozen=True,slots=True)
class VStore:
    addr:Atom
    src:VValue
    alignment:Literal[1,16]=1
@dataclass(frozen=True,slots=True)
class VLoadD:
    out:VValue
    addr:Atom
@dataclass(frozen=True,slots=True)
class VMovSD:
    out:VValue
    dst:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VMovSS:
    out:VValue
    dst:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VF64Bin:
    out:VValue
    fop:str
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VF64Sqrt:
    out:VValue
    dst:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VF64Cmp:
    zf:Value
    pf:Value
    cf:Value
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VF64FromInt:
    out:VValue
    dst:VValue
    src:Atom
@dataclass(frozen=True,slots=True)
class VF64ToInt:
    out:Value
    src:VValue
    trunc:bool
@dataclass(frozen=True,slots=True)
class VF32Bin:
    out:VValue
    fop:str
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VF32Sqrt:
    out:VValue
    dst:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VF32Cmp:
    zf:Value
    pf:Value
    cf:Value
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VF32FromInt:
    out:VValue
    dst:VValue
    src:Atom
@dataclass(frozen=True,slots=True)
class VF32ToInt:
    out:Value
    src:VValue
    trunc:bool
@dataclass(frozen=True,slots=True)
class VF64ToF32:
    out:VValue
    dst:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VF32ToF64:
    out:VValue
    dst:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VF64Round:
    out:VValue
    dst:VValue
    src:VValue
    mode:int
FP_BIN_OPS=frozenset(('add','sub','mul','div','min','max'))
VECTOR_EFFECTS=(VReadReg,VWriteReg,VConst,VMovD,VExtractD,VMulUDQ,VUnpackLo32,VCmpGt32,VPandN,VXor,VAnd,VOr,VUnpackLo8,VUnpackLo16,VUnpackLo64,VPcmpeqB,VPaddD,VPminUB,VPminSW,VPsllDImm,VPsraDImm,VPsrlDImm,VAddPD,VMulPD,VSubPD,VPextrW,VPmovmskb,VF64CmpMask,VShuffleLo16,VShuffle32,VLoad,VLoadD,VLoadQ,VMovSD,VMovSS,VF64Bin,VF64Sqrt,VF64Cmp,VF64FromInt,VF64ToInt,VF32Bin,VF32Sqrt,VF32Cmp,VF32FromInt,VF32ToInt,VF64ToF32,VF32ToF64,VF64Round,VStoreD,VStoreQ,VStore)
VectorEffect=VReadReg|VWriteReg|VConst|VMovD|VExtractD|VMulUDQ|VUnpackLo32|VCmpGt32|VPandN|VLoadD|VLoadQ|VMovSD|VMovSS|VF64Bin|VF64Sqrt|VF64Cmp|VF64FromInt|VF64ToInt|VF32Bin|VF32Sqrt|VF32Cmp|VF32FromInt|VF32ToInt|VF64ToF32|VF32ToF64|VF64Round|VStoreQ|VStoreD|VXor|VAnd|VOr|VUnpackLo8|VUnpackLo16|VUnpackLo64|VPcmpeqB|VPaddD|VPminUB|VPminSW|VPsllDImm|VPsraDImm|VPsrlDImm|VAddPD|VMulPD|VSubPD|VPextrW|VPmovmskb|VF64CmpMask|VShuffleLo16|VShuffle32|VLoad|VStore
# 80-bit x87 extended operations over (se:16, m:64) pairs; outs then ins.
F80_SIGNATURES={
 'add':((16,64,8),(16,64,16,64,8)),'sub':((16,64,8),(16,64,16,64,8)),'mul':((16,64,8),(16,64,16,64,8)),'div':((16,64,8),(16,64,16,64,8)),
 'sqrt':((16,64,8),(16,64,8)),'round_to_int':((16,64,8),(16,64,8)),
 'rem':((16,64,8,8),(16,64,16,64)),'rem1':((16,64,8,8),(16,64,16,64)),'scale':((16,64,8),(16,64,16,64)),
 'cmp':((8,),(16,64,16,64)),
 'from_f32':((16,64),(32,)),'from_f64':((16,64),(64,)),'to_f32':((32,8),(16,64,8)),'to_f64':((64,8),(16,64,8)),
 'from_i16':((16,64),(16,)),'from_i32':((16,64),(32,)),'from_i64':((16,64),(64,)),
 'to_i16':((16,8),(16,64,8)),'to_i32':((32,8),(16,64,8)),'to_i64':((64,8),(16,64,8))}
@dataclass(frozen=True,slots=True)
class F80:
    """x87 operation on (se,m) pairs; rm is the x87 RC field (0..3)."""
    op:str
    outs:tuple[Value,...]
    ins:tuple[Atom,...]
@dataclass(frozen=True,slots=True)
class BitOp:
    out:Value
    bit_op:Literal['ctz','clz','popcnt','bswap']
    src:Atom
@dataclass(frozen=True,slots=True)
class BitDeposit:
    out:Value
    dep_op:Literal['pdep','pext']
    src:Atom
    mask:Atom
@dataclass(frozen=True,slots=True)
class AluCarry:
    out:Value
    op:Literal['adc','sbb']
    lhs:Atom
    rhs:Atom
    carry_in:Atom
    flags:tuple[tuple[str,Value],...]=()
@dataclass(frozen=True,slots=True)
class GSLoad:
    out:Value
    disp:int
@dataclass(frozen=True,slots=True)
class GSStore:
    disp:int
    src:Atom
@dataclass(frozen=True,slots=True)
class Fence:
    ordering:Literal['acquire','release','acq_rel','seq_cst']
@dataclass(frozen=True,slots=True)
class AtomicRmw:
    out:Value
    rmw_op:Literal['xchg','add','sub','and','or','xor']
    addr:Atom
    src:Atom
@dataclass(frozen=True,slots=True)
class CmpXchg:
    out:Value
    exchanged:Value
    addr:Atom
    expected:Atom
    desired:Atom
@dataclass(frozen=True,slots=True)
class CmpXchg128:
    out_lo:Value
    out_hi:Value
    exchanged:Value
    addr:Atom
    exp_lo:Atom
    exp_hi:Atom
    des_lo:Atom
    des_hi:Atom
@dataclass(frozen=True,slots=True)
class Cpuid:
    eax_out:Value
    ebx_out:Value
    ecx_out:Value
    edx_out:Value
    leaf:Atom
    subleaf:Atom
@dataclass(frozen=True,slots=True)
class Xgetbv:
    eax_out:Value
    edx_out:Value
    xcr:Atom
@dataclass(frozen=True,slots=True)
class ReadMxcsr:
    out:Value
@dataclass(frozen=True,slots=True)
class WriteMxcsr:
    src:Atom
@dataclass(frozen=True,slots=True)
class VZeroUpper:
    pass
@dataclass(frozen=True,slots=True)
class VZeroHigh:
    out:VValue
    src:VValue
@dataclass(frozen=True,slots=True)
class VLoad256:
    out:VValue
    addr:Atom
    alignment:Literal[1,32]=1
@dataclass(frozen=True,slots=True)
class VStore256:
    addr:Atom
    src:VValue
    alignment:Literal[1,32]=1
@dataclass(frozen=True,slots=True)
class VIntBin:
    out:VValue
    iop:str
    elem_bits:int
    width:int
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VIntShift:
    out:VValue
    sop:str
    elem_bits:int
    width:int
    src:VValue
    count:Atom
@dataclass(frozen=True,slots=True)
class VFpBin:
    out:VValue
    fop:str
    elem_bits:int
    width:int
    lhs:VValue
    rhs:VValue
@dataclass(frozen=True,slots=True)
class VFma:
    out:VValue
    fma_op:str
    elem_bits:int
    width:int
    a:VValue
    b:VValue
    c:VValue
@dataclass(frozen=True,slots=True)
class VShuffle:
    out:VValue
    kind:str
    width:int
    lhs:VValue
    rhs:VValue
    imm8:int
Effect=ReadReg|WriteReg|ReadFlag|WriteFlag|WriteFlagSelect|Alu|MulHigh|Div|Cast|BoolNot|Select|Load|FSLoad|FSStore|GSLoad|GSStore|CheckTarget|Store|Push64|Pop64|VectorEffect|F80|BitOp|BitDeposit|AluCarry|Fence|AtomicRmw|CmpXchg|CmpXchg128|Cpuid|Xgetbv|ReadMxcsr|WriteMxcsr|VZeroUpper|VZeroHigh|VLoad256|VStore256|VIntBin|VIntShift|VFpBin|VFma|VShuffle
@dataclass(frozen=True,slots=True)
class Goto:
    target:Key
@dataclass(frozen=True,slots=True)
class Branch:
    cond:Atom
    yes:Key
    no:Key
@dataclass(frozen=True,slots=True)
class Call:
    target:Key
    return_pc:int
    stack_reg:str
@dataclass(frozen=True,slots=True)
class Ret:
    target:Key
    expected:int
    stack_reg:str
@dataclass(frozen=True,slots=True)
class LinkCall:
    target:Key
    return_pc:int
    link_reg:str
@dataclass(frozen=True,slots=True)
class LinkRet:
    target:Key
    expected:int
    link_reg:str
@dataclass(frozen=True,slots=True)
class DynamicCall:
    target:Key
    continuation:Key
    stack_reg:str
@dataclass(frozen=True,slots=True)
class DynamicRet:
    allowed:tuple[Key,...]
    stack_reg:str
@dataclass(frozen=True,slots=True)
class IndirectCall:
    target:Atom
    continuation:Key
    stack_reg:str
    allowed:tuple[Key,...]=()
@dataclass(frozen=True,slots=True)
class IndirectJump:
    target:Atom
    allowed:tuple[Key,...]=()
@dataclass(frozen=True,slots=True)
class Syscall:
    service:Literal['write','read','arch_prctl','set_tid_address','mmap_anon','munmap','poll_stdio','open_denied','open','openat','ioctl_nontty','writev_stdio','sched_getaffinity','futex_wait_private','futex_wake_private','lseek','open_permitted','close','readv','fstat','fadvise_nop','brk','rt_sigaction','rt_sigprocmask','clock_gettime','getpid']
    args:tuple[Atom,...]
    result_reg:str
    next:Key
    set_regs:tuple[tuple[str,Const],...]=()
    undef_regs:tuple[str,...]=()
    undef_flags:tuple[str,...]=()
@dataclass(frozen=True,slots=True)
class Exit:
    status:Atom
@dataclass(frozen=True,slots=True)
class GuestTrap:
    """Modeled user-mode HLT fault; never a host instruction."""
    pass
@dataclass(frozen=True,slots=True)
class UnimplementedTrap:
    """Opt-in terminal for an instruction or service this model lacks; never a guest HLT."""
    kind:Literal['instruction','service']
    pc:int
    text:str
Term=Goto|Branch|Call|Ret|LinkCall|LinkRet|DynamicCall|DynamicRet|IndirectCall|IndirectJump|Syscall|Exit|GuestTrap|UnimplementedTrap
@dataclass(frozen=True,slots=True)
class Block:
    key:Key
    effects:tuple[Effect,...]
    terminator:Term
@dataclass(frozen=True,slots=True)
class Stack:
    base:int
    size:int
    # Tail bytes placed at top-len(initial); all lower stack bytes undefined.
    initial:bytes=b''
    @property
    def top(self):return self.base+self.size
@dataclass(frozen=True,slots=True)
class Program:
    registers:tuple[RegDecl,...]
    initial_regs:tuple[tuple[str,int,int],...]
    initial_flags:tuple[tuple[str,bool|None],...]
    segments:tuple[Segment,...]
    stack:Stack|None
    entry:Key
    blocks:tuple[Block,...]
    # Separate fully-defined v128 state. Missing/None vector register is undefined.
    vector_registers:tuple[VRegDecl,...]=()
    initial_vectors:tuple[tuple[str,bytes|None],...]=()
    # Explicit reference-only Linux synthetic service model.
    linux_runtime:bool=False
    # Read-only host directories a guest may open: absolute, normalized, fixed at translation time.
    permitted_dirs:tuple[str,...]=()

def has_vector_ir(p:Program)->bool:
    return bool(p.vector_registers) or any(type(op) in VECTOR_EFFECTS for b in p.blocks for op in b.effects)

def validate(p:Program)->None:
    """Structural and block-local SSA validation; not admission of arbitrary guest code."""
    def need(ok,msg):
        if not ok:raise InvalidIR(msg)
    def uint(x,bits=64):return type(x) is int and 0<=x<=mask(bits)
    def key_ok(k):return type(k) is Key and uint(k.pc) and type(k.context) is tuple and len(k.context)<=MAX_CONTEXT and all(uint(x) for x in k.context)
    need(type(p) is Program,'expected Program')
    need(type(p.linux_runtime) is bool,'invalid Linux runtime opt-in')
    need(type(p.permitted_dirs) is tuple and len(p.permitted_dirs)<=16 and len(set(p.permitted_dirs))==len(p.permitted_dirs) and (not p.permitted_dirs or p.linux_runtime),'invalid permitted directories')
    for d in p.permitted_dirs:
        need(type(d) is str and 1<len(d)<=4096 and d[0]=='/' and '\0' not in d and all(c not in ('','.','..') for c in d[1:].split('/')),'invalid permitted directory')
    need(type(p.registers) is tuple and 1<=len(p.registers)<=128,'register declaration bounds')
    regs={}
    for r in p.registers:
        need(type(r) is RegDecl and type(r.name) is str and NAME.fullmatch(r.name) is not None and is_bits(r.width),'bad register declaration')
        need(r.name not in regs,'duplicate register');regs[r.name]=r.width
    need(type(p.vector_registers) is tuple and len(p.vector_registers)<=32,'vector register declaration bounds')
    vregs=set()
    for r in p.vector_registers:
        need(type(r) is VRegDecl and type(r.name) is str and NAME.fullmatch(r.name) is not None,'bad vector register declaration')
        need(r.name not in regs and r.name not in vregs,'duplicate/overlapping vector register');vregs.add(r.name)
    need(type(p.initial_vectors) is tuple,'initial vector state tuple')
    vseen=set()
    for pair in p.initial_vectors:
        need(type(pair) is tuple and len(pair)==2,'invalid initial vector state entry')
        name,data=pair
        need(type(name) is str and name in vregs and name not in vseen and (data is None or (type(data) is bytes and len(data)==16)),'invalid initial vector state');vseen.add(name)
    need(type(p.initial_regs) is tuple and type(p.initial_flags) is tuple,'initial state tuples')
    seen=set()
    for name,val,defined in p.initial_regs:
        need(name in regs and name not in seen and uint(val,regs[name]) and uint(defined,regs[name]),'invalid initial register state');seen.add(name)
    seen=set()
    for name,val in p.initial_flags:
        need(name in FLAGS and name not in seen and (val is None or type(val) is bool),'invalid initial flag');seen.add(name)
    need(type(p.segments) is tuple,'segments tuple')
    extents=[];total=0
    for s in p.segments:
        need(type(s) is Segment and type(s.data) is bytes and uint(s.vaddr) and type(s.memsz) is int and len(s.data)<=s.memsz and 0<s.memsz<=(1<<64)-s.vaddr,'invalid segment')
        need(not(s.flags&PF_W and s.flags&PF_X),'writable executable mapping unsupported')
        extents.append((s.vaddr,s.vaddr+s.memsz));total+=s.memsz
    if p.stack is not None:
        s=p.stack;need(type(s) is Stack and uint(s.base) and type(s.size) is int and 0<s.size<=U64_MAX-s.base,'invalid stack')
        need(type(s.initial) is bytes and len(s.initial)<=min(s.size,65536),'invalid initialized stack payload')
        extents.append((s.base,s.top));total+=s.size
    extents.sort();need(total<=MAX_MEM and all(a[1]<=b[0] for a,b in zip(extents,extents[1:])),'memory overlap or budget')
    if p.linux_runtime:need(all(end<=VIRTUAL_ARENA_LO or start>=VIRTUAL_ARENA_LO+VIRTUAL_ARENA_SIZE for start,end in extents),'guest mapping overlaps Linux virtual arena')
    need(type(p.blocks) is tuple and 1<=len(p.blocks)<=MAX_BLOCKS,'block count bounds')
    keys=set()
    for b in p.blocks:
        need(type(b) is Block and key_ok(b.key) and b.key not in keys,'invalid/duplicate block key');keys.add(b.key)
    need(key_ok(p.entry) and p.entry in keys and p.entry.context==(),'invalid entry')
    dynamic=any(type(b.terminator) in (DynamicCall,DynamicRet,IndirectCall,IndirectJump) for b in p.blocks)
    if dynamic:need(all(b.key.context==() and type(b.terminator) not in (Call,Ret,LinkCall,LinkRet) for b in p.blocks),"mixed dynamic and static call policies")
    for b in p.blocks:
        vals={};vvals=set()
        def vatom(a):
            need(type(a) is VValue and type(a.id) is int and a.id in vvals,'undefined or mistyped vector SSA value')
        def vdefine(v):
            need(type(v) is VValue and type(v.id) is int and 0<=v.id<=65535 and v.id not in vvals,'invalid/duplicate vector SSA result');vvals.add(v.id)
        def vreg(name):need(type(name) is str and name in vregs,'undeclared vector register')
        def valign(alignment):need(type(alignment) is int and alignment in (1,16),'invalid vector alignment')
        def atom(a,ty=None):
            need(type(a) in (Value,Const) and is_type(a.ty),'invalid atom')
            if type(a) is Value:need(type(a.id) is int and vals.get(a.id)==a.ty,'undefined or mistyped SSA value')
            else:need((type(a.value) is bool if a.ty=='bool' else uint(a.value,a.ty)),'invalid constant')
            need(ty is None or a.ty==ty,'operand type mismatch');return a.ty
        def define(v,ty=None):
            need(type(v) is Value and type(v.id) is int and 0<=v.id<=65535 and v.id not in vals and is_type(v.ty),'invalid/duplicate SSA result')
            need(ty is None or v.ty==ty,'result type mismatch');vals[v.id]=v.ty
        def reg_slice(reg,lsb,bits):need(reg in regs and is_bits(bits) and type(lsb) is int and 0<=lsb<=regs[reg]-bits,'invalid register slice')
        def stack_reg(reg):need(p.stack is not None and regs.get(reg)==64,'missing stack or invalid stack register')
        def edge(k,context):need(key_ok(k) and k in keys and k.context==context,'invalid control edge/context')
        need(type(b.effects) is tuple and len(b.effects)<=MAX_EFFECTS,'effect count bounds')
        for effect_index,op in enumerate(b.effects):
            if type(op) is ReadReg:reg_slice(op.reg,op.lsb,op.out.ty);define(op.out)
            elif type(op) is WriteReg:
                bits=atom(op.src);reg_slice(op.reg,op.lsb,bits)
                need(op.policy in ('replace','merge','zero_extend'),'bad register write policy')
                if op.policy=='replace':need(op.lsb==0 and bits==regs[op.reg],'replace requires full register')
                if op.policy=='zero_extend':need(op.lsb==0,'zero-extension requires low bit')
            elif type(op) is ReadFlag:need(op.name in FLAGS,'unknown flag');define(op.out,'bool')
            elif type(op) is WriteFlag:
                need(op.name in FLAGS,'unknown flag')
                if op.src is not None:atom(op.src,'bool')
            elif type(op) is WriteFlagSelect:
                need(op.name in FLAGS,'unknown flag');atom(op.cond,'bool')
                if op.yes is not None:atom(op.yes,'bool')
                if op.no is not None:atom(op.no,'bool')
            elif type(op) is MulHigh:
                atom(op.lhs,op.out.ty);atom(op.rhs,op.out.ty);define(op.out)
                need(op.out.ty in (32,64),'invalid MUL high width')
            elif type(op) is Div:
                atom(op.lhs,op.out.ty);atom(op.high,op.out.ty);atom(op.rhs,op.out.ty);define(op.out)
                need(op.out.ty in (16,32,64) and type(op.signed) is bool and type(op.remainder) is bool,'invalid DIV operation')
            elif type(op) is Alu:
                need(op.op in ALU_FLAGS and is_bits(op.out.ty),'invalid ALU op');need(op.op not in ('shl','lshr','ashr') or op.out.ty in (32,64),'shift width unsupported');atom(op.lhs,op.out.ty);atom(op.rhs,op.out.ty)
                define(op.out);need(type(op.flags) is tuple,'flag tuple');seen=set()
                for name,v in op.flags:
                    need(name in ALU_FLAGS[op.op] and name not in seen,'invalid ALU flag');seen.add(name);define(v,'bool')
            elif type(op) is Cast:
                old=atom(op.src);new=op.out.ty;need(is_bits(old) and is_bits(new),'invalid cast type')
                need((op.kind=='trunc' and new<old) or (op.kind in ('zext','sext') and new>old),'invalid cast direction');define(op.out)
            elif type(op) is BoolNot:atom(op.src,'bool');define(op.out,'bool')
            elif type(op) is Select:atom(op.cond,'bool');atom(op.yes,op.out.ty);atom(op.no,op.out.ty);define(op.out)
            elif type(op) is Load:atom(op.addr,64);need(is_bits(op.out.ty),'invalid load width');define(op.out)
            elif type(op) is CheckTarget:
                t=b.terminator
                need(p.linux_runtime and effect_index==len(b.effects)-1 and type(t) in (Goto,Call) and type(t.target) is Key and uint(op.expected) and op.expected==t.target.pc,'invalid or disabled singleton target check')
                atom(op.src,64)
            elif type(op) is FSLoad:
                need(p.linux_runtime and type(op.disp) is int and -(1<<63)<=op.disp<(1<<63) and is_bits(op.out.ty),'invalid or disabled FS load');define(op.out)
            elif type(op) is FSStore:
                need(p.linux_runtime and type(op.disp) is int and -(1<<63)<=op.disp<(1<<63),'invalid or disabled FS store');atom(op.src)
            elif type(op) is Store:atom(op.addr,64);need(is_bits(atom(op.src)),'invalid store width')
            elif type(op) is Push64:stack_reg(op.stack_reg);atom(op.src,64)
            elif type(op) is Pop64:stack_reg(op.stack_reg);define(op.out,64)
            elif type(op) is VReadReg:vreg(op.reg);vdefine(op.out)
            elif type(op) is VWriteReg:
                vreg(op.reg)
                if op.src is not None:vatom(op.src)
            elif type(op) is VConst:
                need(type(op.data) is bytes and len(op.data)==16,'v128 constant requires exactly 16 bytes');vdefine(op.out)
            elif type(op) is VMovD:atom(op.src);need(op.src.ty==32 or (p.linux_runtime and op.src.ty==64),"invalid MOVD/Q source");vdefine(op.out)
            elif type(op) is VExtractD:vatom(op.src);define(op.out);need(op.out.ty==32 or (p.linux_runtime and op.out.ty==64),"invalid MOVD/Q destination")
            elif type(op) in (VMulUDQ,VUnpackLo32,VCmpGt32,VPandN,VUnpackLo8,VUnpackLo16,VUnpackLo64,VPcmpeqB,VPaddD,VPminUB,VPminSW,VAddPD,VMulPD,VSubPD,VXor,VAnd,VOr):vatom(op.lhs);vatom(op.rhs);vdefine(op.out)
            elif isinstance(op,(VPmovmskb,VPextrW)):vatom(op.src);define(op.out)
            elif isinstance(op,VF64CmpMask):vatom(op.dst);vatom(op.src);vdefine(op.out)
            elif type(op) in (VShuffleLo16,VShuffle32,VPsllDImm,VPsraDImm,VPsrlDImm):
                vatom(op.src);need(uint(op.imm8,8),'vector shuffle requires literal imm8');vdefine(op.out)
            elif type(op) is VLoad:atom(op.addr,64);valign(op.alignment);vdefine(op.out)
            elif type(op) in (VLoadQ,VLoadD):atom(op.addr,64);vdefine(op.out)
            elif type(op) in (VMovSD,VMovSS,VF64Sqrt,VF32Sqrt,VF64ToF32,VF32ToF64):vatom(op.dst);vatom(op.src);vdefine(op.out)
            elif type(op) in (VF64Bin,VF32Bin):need(op.fop in FP_BIN_OPS,'invalid scalar FP op');vatom(op.lhs);vatom(op.rhs);vdefine(op.out)
            elif type(op) in (VF64Cmp,VF32Cmp):vatom(op.lhs);vatom(op.rhs);define(op.zf,'bool');define(op.pf,'bool');define(op.cf,'bool')
            elif type(op) in (VF64FromInt,VF32FromInt):vatom(op.dst);need(atom(op.src) in (32,64),'invalid FP int source');vdefine(op.out)
            elif type(op) in (VF64ToInt,VF32ToInt):vatom(op.src);need(op.out.ty in (32,64) and type(op.trunc) is bool,'invalid FP int dest');define(op.out)
            elif type(op) is VF64Round:vatom(op.dst);vatom(op.src);need(type(op.mode) is int and 0<=op.mode<=3,'invalid round mode');vdefine(op.out)
            elif type(op) is VStoreQ:atom(op.addr,64);vatom(op.src)
            elif type(op) is VStoreD:atom(op.addr,64);vatom(op.src)
            elif type(op) is VStore:atom(op.addr,64);vatom(op.src);valign(op.alignment)
            elif type(op) is F80:
                signature=F80_SIGNATURES.get(op.op) if type(op.op) is str else None
                need(signature is not None and type(op.outs) is tuple and type(op.ins) is tuple,'unknown or malformed f80 operation')
                need(len(op.outs)==len(signature[0]) and len(op.ins)==len(signature[1]),'invalid f80 arity')
                for v,bits in zip(op.outs,signature[0]):define(v,bits)
                for a,bits in zip(op.ins,signature[1]):atom(a,bits)
            elif type(op) is BitOp:
                need(op.bit_op in ('ctz','clz','popcnt','bswap') and is_bits(op.out.ty),'invalid bit op');atom(op.src,op.out.ty);define(op.out)
            elif type(op) is BitDeposit:
                need(op.dep_op in ('pdep','pext') and op.out.ty in (32,64),'invalid bit deposit op');atom(op.src,op.out.ty);atom(op.mask,op.out.ty);define(op.out)
            elif type(op) is AluCarry:
                need(op.op in ('adc','sbb') and is_bits(op.out.ty),'invalid alu carry op');atom(op.lhs,op.out.ty);atom(op.rhs,op.out.ty);atom(op.carry_in,'bool');define(op.out)
                for name,v in op.flags:define(v,'bool')
            elif type(op) is GSLoad:
                need(type(op.disp) is int and -(1<<63)<=op.disp<(1<<63) and is_bits(op.out.ty),'invalid GS load');define(op.out)
            elif type(op) is GSStore:
                need(type(op.disp) is int and -(1<<63)<=op.disp<(1<<63),'invalid GS store');atom(op.src)
            elif type(op) is Fence:
                need(op.ordering in ('acquire','release','acq_rel','seq_cst'),'invalid fence ordering')
            elif type(op) is AtomicRmw:
                need(op.rmw_op in ('xchg','add','sub','and','or','xor') and is_bits(op.out.ty),'invalid atomic rmw');atom(op.addr,64);atom(op.src,op.out.ty);define(op.out)
            elif type(op) is CmpXchg:
                need(is_bits(op.out.ty),'invalid cmpxchg');atom(op.addr,64);atom(op.expected,op.out.ty);atom(op.desired,op.out.ty);define(op.out);define(op.exchanged,'bool')
            elif type(op) is CmpXchg128:
                atom(op.addr,64);atom(op.exp_lo,64);atom(op.exp_hi,64);atom(op.des_lo,64);atom(op.des_hi,64);define(op.out_lo,64);define(op.out_hi,64);define(op.exchanged,'bool')
            elif type(op) is Cpuid:
                atom(op.leaf,32);atom(op.subleaf,32);define(op.eax_out,32);define(op.ebx_out,32);define(op.ecx_out,32);define(op.edx_out,32)
            elif type(op) is Xgetbv:
                atom(op.xcr,32);define(op.eax_out,32);define(op.edx_out,32)
            elif type(op) is ReadMxcsr:define(op.out,32)
            elif type(op) is WriteMxcsr:atom(op.src,32)
            elif type(op) is VZeroUpper:pass
            elif type(op) is VZeroHigh:vatom(op.src);vdefine(op.out)
            elif type(op) is VLoad256:atom(op.addr,64);need(op.alignment in (1,32),'invalid v256 alignment');vdefine(op.out)
            elif type(op) is VStore256:atom(op.addr,64);vatom(op.src);need(op.alignment in (1,32),'invalid v256 alignment')
            elif type(op) is VIntBin:
                need(op.elem_bits in (8,16,32,64) and op.width in (128,256),'invalid v_int_bin');vatom(op.lhs);vatom(op.rhs);vdefine(op.out)
            elif type(op) is VIntShift:
                need(op.elem_bits in (16,32,64) and op.width in (128,256),'invalid v_int_shift');vatom(op.src);atom(op.count);vdefine(op.out)
            elif type(op) is VFpBin:
                need(op.fop in FP_BIN_OPS and op.elem_bits in (32,64) and op.width in (128,256),'invalid v_fp_bin');vatom(op.lhs);vatom(op.rhs);vdefine(op.out)
            elif type(op) is VFma:
                need(op.fma_op in ('fmadd','fmsub','fnmadd','fnmsub') and op.elem_bits in (32,64) and op.width in (32,64,128,256),'invalid v_fma');vatom(op.a);vatom(op.b);vatom(op.c);vdefine(op.out)
            elif type(op) is VShuffle:
                need(op.width in (128,256) and uint(op.imm8,8),'invalid v_shuffle');vatom(op.lhs);vatom(op.rhs);vdefine(op.out)
            else:raise InvalidIR('unknown effect')
        t=b.terminator;ctx=b.key.context
        if type(t) is Goto:edge(t.target,ctx)
        elif type(t) is Branch:atom(t.cond,'bool');edge(t.yes,ctx);edge(t.no,ctx)
        elif type(t) is Call:stack_reg(t.stack_reg);need(uint(t.return_pc) and len(ctx)<MAX_CONTEXT,'invalid call return/depth');edge(t.target,ctx+(t.return_pc,))
        elif type(t) is Ret:stack_reg(t.stack_reg);need(bool(ctx) and t.expected==ctx[-1] and t.target.pc==t.expected,'invalid return continuation');edge(t.target,ctx[:-1])
        elif type(t) is LinkCall:need(regs.get(t.link_reg)==64 and uint(t.return_pc) and len(ctx)<MAX_CONTEXT,'invalid link call');edge(t.target,ctx+(t.return_pc,))
        elif type(t) is LinkRet:need(regs.get(t.link_reg)==64 and bool(ctx) and t.expected==ctx[-1] and t.target.pc==t.expected,'invalid link return');edge(t.target,ctx[:-1])
        elif type(t) is DynamicCall:
            stack_reg(t.stack_reg);edge(t.target,());edge(t.continuation,())
        elif type(t) is DynamicRet:
            stack_reg(t.stack_reg);need(type(t.allowed) is tuple and 1<=len(t.allowed)<=MAX_BLOCKS and len(set(t.allowed))==len(t.allowed),'invalid dynamic return sites')
            for target in t.allowed:edge(target,())
        elif type(t) is IndirectCall:
            atom(t.target,64);stack_reg(t.stack_reg);edge(t.continuation,())
            for target in t.allowed:edge(target,())
        elif type(t) is IndirectJump:
            atom(t.target,64)
            for target in t.allowed:edge(target,())
        elif type(t) is Syscall:
            services={'write':3,'read':3}
            if p.linux_runtime:services.update(arch_prctl=2,set_tid_address=1,mmap_anon=6,munmap=2,poll_stdio=3,open_denied=3,open=3,openat=4,ioctl_nontty=3,writev_stdio=3,sched_getaffinity=3,futex_wait_private=3,futex_wake_private=3,lseek=3,open_permitted=3,close=1,readv=3,fstat=2,fadvise_nop=4,brk=1,rt_sigaction=4,rt_sigprocmask=4,clock_gettime=2,getpid=0)
            need(type(t.service) is str and t.service in services and type(t.args) is tuple and len(t.args)==services[t.service] and regs.get(t.result_reg)==64,'unsupported syscall')
            if t.service=='open_permitted':need(bool(p.permitted_dirs),'open_permitted requires permitted directories')
            for a in t.args:atom(a,64)
            edge(t.next,ctx);seen={t.result_reg}
            need(type(t.set_regs) is tuple and type(t.undef_regs) is tuple and type(t.undef_flags) is tuple,'bad syscall effects')
            for name,c in t.set_regs:
                need(name in regs and name not in seen and type(c) is Const,'conflicting syscall register write');atom(c,regs[name]);seen.add(name)
            for name in t.undef_regs:need(name in regs and name not in seen,'conflicting syscall clobber');seen.add(name)
            need(all(f in FLAGS for f in t.undef_flags) and len(set(t.undef_flags))==len(t.undef_flags),'invalid flag clobber')
        elif type(t) is Exit:atom(t.status,64)
        elif type(t) is GuestTrap:need(p.linux_runtime and not b.effects,'invalid or disabled guest HLT trap')
        elif type(t) is UnimplementedTrap:
            # Only the opt-in trap policy emits this; strict lifting never admits it.
            need(p.linux_runtime and not b.effects and type(t.kind) is str and t.kind in ('instruction','service') and uint(t.pc) and type(t.text) is str and 0<len(t.text)<=200,'invalid or disabled unimplemented trap')
        else:raise InvalidIR('unknown terminator')
