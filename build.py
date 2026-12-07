#!/usr/bin/env python3
"""Build a genuine ARMv4T/A32 Windows CE GUI executable with ordinal imports."""
import argparse
from dataclasses import dataclass
import json
import re
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BUILD = HERE / 'build'
DIST = HERE / 'dist'
from a32_pe import BASE, Elf, import_payload, verify_pe, write_pe


@dataclass(frozen=True)
class Export:
    name: str
    ordinal: int
    kind: str = 'FUNCTION'


def load_exports():
    exports = {}
    for line in (HERE / 'coredll.def').read_text().splitlines():
        line = line.split(';', 1)[0].strip()
        if not line or line == 'EXPORTS' or line.startswith('LIBRARY '):
            continue
        match = re.fullmatch(r'(\w+)\s+@(\d+)\s+NONAME', line)
        if not match:
            raise ValueError(f'Invalid COREDLL definition: {line}')
        name, ordinal = match.groups()
        if name in exports:
            raise ValueError(f'Duplicate COREDLL definition: {name}')
        exports[name] = Export(name, int(ordinal))
    return exports


def run(args, capture=None):
    args = [str(a) for a in args]
    print('+', ' '.join(args), flush=True)
    if capture:
        capture.write_text(subprocess.check_output(args, text=True))
    else:
        subprocess.run(args, check=True)


def compiler_flags(llvm):
    return ['--target=armv4t-none-eabi', '-marm', '-march=armv4t', '-mfloat-abi=soft',
            '-fshort-wchar', '-fms-extensions', '-D_WIN32', '-D__MINGW32__', '-D_ARM_',
            '-DUNICODE', '-D_UNICODE', '-D__USE_MINGW_ANSI_STDIO=0', '-isystem',
            str(llvm / 'armv7-w64-mingw32/include'), '-O2', '-fno-builtin',
            '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
            '-fno-common', '-Wall', '-Wextra', '-Werror', '-Wno-ignored-attributes',
            '-Wno-cast-function-type-mismatch', '-I', str(BUILD)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, help='Optionally verify imports against a built WCECL repository')
    parser.add_argument('--llvm', type=Path, default=Path('/opt/llvm-mingw'))
    parser.add_argument('--deploy', type=Path, help='Also copy the EXE to this existing directory')
    args = parser.parse_args()
    exports = load_exports()
    cc = args.llvm / 'bin/armv7-w64-mingw32-clang'
    flags = compiler_flags(args.llvm)
    BUILD.mkdir(exist_ok=True)
    DIST.mkdir(exist_ok=True)
    source_text = '\n'.join((HERE / name).read_text() for name in
                            ('main.c', 'core.c', 'extras.c', 'processes.c'))
    optional_ordinals = [(e.name, e.ordinal) for e in exports.values()
                         if e.ordinal and re.search(r'\b' + re.escape(e.name) + r'\b', source_text)]
    # Real CE ROMs may strip export names. Keep the SDK ordinal fallback for
    # optional COREDLL calls without introducing static startup dependencies.
    header = ['static const struct { LPCWSTR name; WORD ordinal; } CoreOrdinals[] = {']
    header += [f'    {{L"{name}", {ordinal}}},' for name, ordinal in sorted(optional_ordinals)]
    header += ['};', '']
    (BUILD / 'optional_ordinals.h').write_text('\n'.join(header))
    objects = []
    sources = [HERE / f for f in ('main.c', 'core.c', 'extras.c', 'processes.c')]
    sources += [HERE / 'a32_entry.S']
    for source in sources:
        obj = BUILD / (source.stem + '.o')
        run([cc, *flags, '-c', source, '-o', obj])
        objects.append(obj)
    defined = {s[0] for obj in objects for s in Elf(obj).symbols() if s[5]}
    required = set().union(*(Elf(obj).undefined() for obj in objects)) - defined
    bad = sorted(n for n in required if n not in exports or exports[n].kind != 'FUNCTION')
    if bad:
        raise ValueError(f'Undefined non-COREDLL symbols: {bad}')
    names = sorted(required)
    payload, iat, _ = import_payload(names, exports)
    assembly = ['.syntax unified', '.arm', '.text', '.p2align 2']
    for name in names:
        assembly += [f'.global {name}', f'.type {name},%function', f'{name}:',
                     'ldr ip, 1f', 'ldr ip, [ip]', 'bx ip', f'1: .word __imp_{name}',
                     f'.size {name}, .-{name}']
    (BUILD / 'imports.S').write_text('\n'.join(assembly) + '\n')
    impobj = BUILD / 'imports.o'
    run([cc, *flags, '-c', BUILD / 'imports.S', '-o', impobj])
    script = ['OUTPUT_FORMAT(elf32-littlearm)', 'OUTPUT_ARCH(arm)', 'ENTRY(WinMainA32Entry)',
              'SECTIONS {', f'. = {BASE+0x1000:#x};', '.text : { *(.text*) }',
              '. = ALIGN(0x1000);', '.rdata : { *(.rodata*) *(.rdata*) }',
              '. = ALIGN(0x1000);', '.data : { *(.data*) }', '. = ALIGN(0x1000);',
              '.bss (NOLOAD) : { *(.bss*) *(COMMON) }', '. = ALIGN(0x1000);',
              f'.idata : {{ BYTE(0); . += {len(payload)-1}; }}']
    script += [f'__imp_{name} = ADDR(.idata) + {offset};' for name, offset in iat.items()]
    script += ['/DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) }', '}']
    (BUILD / 'a32.ld').write_text('\n'.join(script) + '\n')
    elf_path = BUILD / 'ce_sysinfo.elf'
    run([args.llvm / 'bin/ld.lld', '-m', 'armelf', '-T', BUILD / 'a32.ld', '--emit-relocs',
         '-Map=' + str(BUILD / 'ce_sysinfo.map'), *objects, impobj, '-o', elf_path])
    elf = Elf(elf_path)
    assert not elf.undefined(), elf.undefined()
    assert not any(s[0].startswith('$t') for s in elf.symbols()), 'Thumb code found'
    assert all(not (s[1] & 1) for s in elf.symbols() if s[3] & 15 == 2), 'Thumb function'
    out = DIST / 'ce_sysinfo.exe'
    relocations = write_pe(elf_path, out, names, exports)
    verify_pe(out)
    run([args.llvm / 'bin/llvm-readobj', '--arch-specific', elf_path], BUILD / 'arm_attributes.txt')
    assert 'ARM v4T' in (BUILD / 'arm_attributes.txt').read_text()
    run([args.llvm / 'bin/llvm-readobj', '--file-headers', '--coff-imports', '--coff-basereloc', out],
        BUILD / 'pe_verification.txt')
    run([args.llvm / 'bin/llvm-objdump', '-d', elf_path], BUILD / 'a32_disassembly.txt')
    if args.repo:
        repo = args.repo.resolve()
        run([sys.executable, repo / 'scripts/check_wce_imports.py', '--shim-dir', repo / 'dist',
             '--status', repo / 'compatibility/api_status.json', out])
    manifest = {'file': str(out), 'bytes': out.stat().st_size, 'machine': '0x01C0',
                'subsystem': 9, 'architecture': 'ARMv4T/A32', 'static_imports': names,
                'relocations': relocations, 'runtime_verified': False,
                'wcecl_imports_verified': bool(args.repo)}
    (BUILD / 'verification.json').write_text(json.dumps(manifest, indent=2) + '\n')
    if args.deploy:
        if not args.deploy.is_dir():
            raise ValueError(f'Deployment directory does not exist: {args.deploy}')
        shutil.copy2(out, args.deploy / out.name)
    print(f'Built {out} ({out.stat().st_size} bytes); {len(names)} imports; {relocations} relocations')


if __name__ == '__main__':
    main()
