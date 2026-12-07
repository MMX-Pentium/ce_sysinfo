"""Small ELF32/A32 -> PE32 packer; no external Python dependencies.

Keep clang's ARMv4T ELF code and relocation records, and write a native
Windows CE PE32 image with ARM machine type and the CE GUI subsystem.
Only ABS32/TARGET1 relocations become PE HIGHLOW records; relative ARM
branches stay untouched. The Windows loader still resolves a normal ordinal
COREDLL IAT. Import veneers remain ARMv4T code throughout the image.
"""
from pathlib import Path
import struct

BASE = 0x10000
SA, FA = 0x1000, 0x200

def align(n, a):
    return (n + a - 1) & -a

class Elf:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        d = self.data
        assert d[:7] == b'\x7fELF\x01\x01\x01' and struct.unpack_from('<H',d,18)[0] == 40
        shoff = struct.unpack_from('<I',d,32)[0]
        entsize, count, strings = struct.unpack_from('<HHH',d,46)
        self.sections = [list(struct.unpack_from('<10I',d,shoff+i*entsize)) for i in range(count)]
        s = self.sections[strings]
        names = d[s[4]:s[4]+s[5]]
        self.names = [names[s[0]:].split(b'\0',1)[0].decode() for s in self.sections]
        self.byname = dict(zip(self.names,self.sections))
    def payload(self, section):
        s = self.byname[section] if isinstance(section,str) else section
        return self.data[s[4]:s[4]+s[5]] if s[1] != 8 else b''
    def symbols(self):
        result = []
        for s in self.sections:
            if s[1] != 2: continue
            strings = self.payload(self.sections[s[6]])
            for off in range(s[4],s[4]+s[5],s[9]):
                name,value,size,info,other,index = struct.unpack_from('<IIIBBH',self.data,off)
                result.append((strings[name:].split(b'\0',1)[0].decode(),value,size,info,other,index))
        return result
    def undefined(self):
        return {s[0] for s in self.symbols() if s[5] == 0 and s[3]>>4 and s[0]}

def import_payload(names, exports):
    """Return an RVA-independent import blob and IAT offsets.

    One COREDLL descriptor plus null descriptor, separate ILT and IAT,
    ordinal thunks for the native COREDLL import table.
    """
    n = len(names)
    ilt, iat = 40, 40+4*(n+1)
    dll = iat+4*(n+1)
    data = bytearray(dll+len(b'COREDLL.dll\0'))
    for i,name in enumerate(names):
        ordinal = exports[name].ordinal
        if ordinal is None: raise ValueError(f'core import has no fixed ordinal: {name}')
        struct.pack_into('<I',data,ilt+4*i,0x80000000|ordinal)
        struct.pack_into('<I',data,iat+4*i,0x80000000|ordinal)
    data[dll:] = b'COREDLL.dll\0'
    return data, {name:iat+4*i for i,name in enumerate(names)}, (ilt,iat,dll)

def relocations(elf):
    relocs = set()
    # LLVM emits these relative relocation kinds for the code used here.
    relative = {0,3,28,29,42}
    for section in elf.sections:
        if section[1] != 9: continue
        target = elf.sections[section[7]]
        if not target[2] & 2: continue  # only SHF_ALLOC sections loaded into PE
        for off in range(section[4],section[4]+section[5],section[9]):
            addr,info = struct.unpack_from('<II',elf.data,off)
            kind = info & 255
            if kind in (2,38):  # R_ARM_ABS32 / R_ARM_TARGET1
                assert addr >= BASE and addr % 4 == 0
                relocs.add(addr-BASE)
            elif kind not in relative:
                raise ValueError(f'unsupported ARM relocation {kind} at {addr:#x}')
    assert relocs, 'image must retain base relocations'
    out = bytearray()
    for page in sorted({r & ~0xfff for r in relocs}):
        entries = [0x3000|(r&0xfff) for r in sorted(relocs) if r&~0xfff==page]
        if len(entries)%2: entries.append(0)
        out += struct.pack('<II',page,8+2*len(entries))
        out += struct.pack('<'+'H'*len(entries),*entries)
    return out,relocs

def pe_parts(data):
    pe = struct.unpack_from('<I',data,0x3c)[0]
    assert data[pe:pe+4] == b'PE\0\0'
    opt = pe+24
    assert struct.unpack_from('<H',data,opt)[0] == 0x10b
    table = opt+struct.unpack_from('<H',data,pe+20)[0]
    sections=[]
    for i in range(struct.unpack_from('<H',data,pe+6)[0]):
        off=table+40*i
        name=data[off:off+8].split(b'\0')[0].decode()
        vs,va,rs,rp=struct.unpack_from('<4I',data,off+8)
        sections.append((off,name,vs,va,rs,rp))
    return pe,opt,table,sections

def rva_offset(data,rva):
    _,opt,_,sections=pe_parts(data)
    if rva < struct.unpack_from('<I',data,opt+60)[0]: return rva
    for _,_,vs,va,rs,rp in sections:
        if va<=rva<va+max(vs,rs):
            if rva-va>=rs: raise ValueError('RVA is not file-backed')
            return rp+rva-va
    raise ValueError(f'unmapped RVA {rva:#x}')

def write_pe(elf_path, out, names, exports):
    elf=Elf(elf_path)
    symbols={s[0]:s[1] for s in elf.symbols()}
    entry=symbols['WinMainA32Entry']-BASE
    assert entry and not entry&1
    sections=[]
    flags={'.text':0x60000020,'.rdata':0x40000040,'.data':0xc0000040,
           '.bss':0xc0000080,'.idata':0xc0000040}
    for name in flags:
        s=elf.byname.get(name)
        if s and s[5]: sections.append([name,s[3]-BASE,s[5],elf.payload(s),flags[name]])
    blob,_,(ilt,iat,dll)=import_payload(names,exports)
    idata=next(s for s in sections if s[0]=='.idata')
    assert len(blob)==idata[2]
    irva=idata[1]
    struct.pack_into('<5I',blob,0,irva+ilt,0,0,irva+dll,irva+iat)
    idata[3]=blob
    reloc,fixups=relocations(elf)
    rrva=align(max(s[1]+s[2] for s in sections),SA)
    sections.append(['.reloc',rrva,len(reloc),reloc,0x42000040])
    headers=align(0x80+24+224+40*len(sections),FA)
    data=bytearray(headers)
    data[:2]=b'MZ'; struct.pack_into('<I',data,0x3c,0x80)
    data[0x80:0x84]=b'PE\0\0'
    # Emit the Windows CE ARM identity directly.
    struct.pack_into('<HHIIIHH',data,0x84,0x1c0,len(sections),0,0,0,224,0x102)
    opt=0x98
    struct.pack_into('<HBB',data,opt,0x10b,14,0)
    raw_code=sum(align(len(s[3]),FA) for s in sections if s[4]&0x20)
    raw_data=sum(align(len(s[3]),FA) for s in sections if s[4]&0x40)
    bss=sum(s[2] for s in sections if s[0]=='.bss')
    struct.pack_into('<6I',data,opt+4,raw_code,raw_data,bss,entry,
                     next(s[1] for s in sections if s[0]=='.text'),
                     next(s[1] for s in sections if s[0]=='.rdata'))
    struct.pack_into('<3I',data,opt+28,BASE,SA,FA)
    struct.pack_into('<6H',data,opt+40,4,0,0,0,4,0)
    struct.pack_into('<4I',data,opt+52,0,align(rrva+len(reloc),SA),headers,0)
    struct.pack_into('<HH',data,opt+68,9,0)
    struct.pack_into('<6I',data,opt+72,0x100000,0x10000,0x100000,0x10000,0,16)
    struct.pack_into('<II',data,opt+96+8,irva,40)
    struct.pack_into('<II',data,opt+96+5*8,rrva,len(reloc))
    struct.pack_into('<II',data,opt+96+12*8,irva+iat,4*(len(names)+1))
    for i,(name,rva,size,payload,characteristics) in enumerate(sections):
        off=opt+224+40*i
        data[off:off+8]=name.encode().ljust(8,b'\0')
        rp=len(data) if payload else 0
        rs=align(len(payload),FA)
        struct.pack_into('<6IHHI',data,off+8,size,rva,rs,rp,0,0,0,0,characteristics)
        data.extend(payload); data.extend(b'\0'*(rs-len(payload)))
    Path(out).write_bytes(data)
    return len(fixups)

def verify_pe(path, expected_ordinals=None):
    data=Path(path).read_bytes(); pe,opt,_,_=pe_parts(data)
    assert struct.unpack_from('<H',data,pe+4)[0]==0x01c0
    assert struct.unpack_from('<H',data,opt+68)[0]==9
    assert struct.unpack_from('<H',data,opt+70)[0]==0
    assert struct.unpack_from('<H',data,pe+22)[0]&1==0
    imports,imports_size=struct.unpack_from('<II',data,opt+104)
    assert imports and imports_size>=40
    desc=rva_offset(data,imports)
    ilt,_,_,dll,iat=struct.unpack_from('<5I',data,desc)
    dll_offset=rva_offset(data,dll)
    assert data[dll_offset:].split(b'\0',1)[0].lower()==b'coredll.dll'
    assert data[desc+20:desc+40]==bytes(20),'unexpected second import descriptor'
    ilt_offset,iat_offset=rva_offset(data,ilt),rva_offset(data,iat)
    ordinals=[]
    while True:
        index=len(ordinals)*4
        lookup=struct.unpack_from('<I',data,ilt_offset+index)[0]
        thunk=struct.unpack_from('<I',data,iat_offset+index)[0]
        assert lookup==thunk,'IAT and lookup table differ'
        if not lookup: break
        assert lookup&0xffff0000==0x80000000 and lookup&0xffff
        ordinals.append(lookup&0xffff)
    if expected_ordinals is not None:
        assert ordinals==list(expected_ordinals),'COREDLL ordinal imports differ from the CE definitions'
    print(f'COREDLL import table verified: {len(ordinals)} ordinal imports')
    entry=struct.unpack_from('<I',data,opt+16)[0]
    assert entry and not entry&1
    off=rva_offset(data,entry)
    assert data[off:off+8]==struct.pack('<II',0xe59fc000,0xe12fff1c)
    body=struct.unpack_from('<I',data,off+8)[0]
    assert body>=BASE and not body&1
    reloc,size=struct.unpack_from('<II',data,opt+96+5*8)
    assert reloc and size
    raw=data[rva_offset(data,reloc):rva_offset(data,reloc)+size]
    pos=0; count=0; fixups=set()
    size_image=struct.unpack_from('<I',data,opt+56)[0]
    rebased=bytearray(data); delta=0x200000
    while pos<len(raw):
        page,block=struct.unpack_from('<II',raw,pos)
        assert block>=8 and block%4==0 and pos+block<=len(raw)
        for roff in range(pos+8,pos+block,2):
            r=struct.unpack_from('<H',raw,roff)[0]
            assert r>>12 in (0,3)
            if r>>12==3:
                target=page+(r&0xfff); fixups.add(target)
                fileoff=rva_offset(data,target)
                value=struct.unpack_from('<I',data,fileoff)[0]
                assert BASE<=value<BASE+size_image, f'bad absolute relocation {target:#x} -> {value:#x}'
                struct.pack_into('<I',rebased,fileoff,value+delta)
                count+=1
        pos+=block
    assert count>0 and entry+8 in fixups
    assert struct.unpack_from('<I',rebased,off+8)[0]==body+delta
    print(f'PE verified: Machine=0x01C0 Subsystem=9 EntryRVA={entry:#x} bit0=0; {count} HIGHLOW relocations')
