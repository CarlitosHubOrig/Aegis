#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 build_imports.py imports.obj
python3 build_icon.py ../../assets/aegis.ico icon.obj
gcc -c -mabi=ms -mcmodel=large -fshort-wchar -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-pic -fno-pie -ffreestanding -fno-builtin -Os -Wall -Wextra launcher.c -o launcher.elf.o
objcopy --remove-section .comment --remove-section .note.GNU-stack launcher.elf.o launcher.clean.elf.o
ld -mi386pep --subsystem windows --major-subsystem-version 6 --minor-subsystem-version 0 --dynamicbase --nxcompat --high-entropy-va --enable-reloc-section -e entry --strip-all --no-insert-timestamp launcher.clean.elf.o imports.obj icon.obj -o Aegis.exe
