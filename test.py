#!/usr/bin/env python3
"""Run reporting/export smoke tests as actual A32 code on QEMU ARMv4T.

Run build.py first. WinCE API calls are mocked, so this does not replace
real Windows CE / WCECL validation of the GUI and information collectors.
"""
import argparse
from pathlib import Path
from build import BUILD, HERE, compiler_flags, run

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--llvm', type=Path, default=Path('/opt/llvm-mingw'))
args = parser.parse_args()
if not (BUILD / 'optional_ordinals.h').is_file():
    parser.error('Run build.py before test.py')
obj = BUILD / 'smoke_test.o'
elf = BUILD / 'smoke_test.elf'
run([args.llvm / 'bin/armv7-w64-mingw32-clang', *compiler_flags(args.llvm),
     '-ffunction-sections', '-fdata-sections', '-c', HERE / 'smoke_test.c', '-o', obj])
run([args.llvm / 'bin/ld.lld', '-m', 'armelf', '--gc-sections', '-e', '_start', '-static', obj, '-o', elf])
run(['qemu-arm', '-cpu', 'ti925t', elf])
