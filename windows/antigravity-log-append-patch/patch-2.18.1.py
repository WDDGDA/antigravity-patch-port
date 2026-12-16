"""SHA-locked Hub 2.18.1 candidate: login file-token fix + snapshot append.

Offline builder. Does not install. A different source SHA is refused.
"""
import hashlib
from pathlib import Path

ROOT = Path(__file__).parent
SOURCE = ROOT / 'build-2.18.1' / 'language_server.original.exe'
OUTPUT = ROOT / 'build-2.18.1' / 'language_server.candidate.exe'
SOURCE_SHA = '1ed84e6a1d1e51064d80c9f382ab3a519eb2775cb91d552c63064a18cfdf3cf2'
SOURCE_SIZE = 163640320
IMAGEBASE = 0x140000000
TEXT_VA = 0x1000
TEXT_RAW = 0x600
LOGIN_VA = 0x14294b549
LOGIN_OLD = bytes.fromhex('440fb68c2429010000')
LOGIN_NEW = bytes.fromhex('41b901000000909090')
PATCH_LO = 0x1413af4c1
PATCH_HI = 0x1413af64b
MEMEQUAL = 0x140014c80
APPEND = 0x140ec7420
WRITE = 0x140ec72c0


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def va2off(va):
    return TEXT_RAW + (va - IMAGEBASE - TEXT_VA)


class Asm:
    def __init__(self, start):
        self.start = start
        self.buf = bytearray()
        self.labels = {}
        self.fixups = []

    @property
    def pc(self):
        return self.start + len(self.buf)

    def raw(self, code):
        self.buf.extend(bytes.fromhex(code))

    def mark(self, name):
        self.labels[name] = self.pc

    def fix(self, opcode, dest, width):
        op = bytes.fromhex(opcode)
        self.fixups.append((len(self.buf), len(op), width, dest))
        self.buf.extend(op + b'\x00' * width)

    def j(self, opcode, name):
        width = 4 if opcode.startswith('0f') or opcode == 'e9' else 1
        self.fix(opcode, name, width)

    def call(self, target):
        self.fix('e8', target, 4)

    def lea(self, opcode, target):
        self.fix(opcode, target, 4)

    def finish(self, end):
        if self.pc > end:
            raise ValueError('overflow %#x > %#x by %d' % (self.pc, end, self.pc - end))
        self.buf.extend(b'\x90' * (end - self.pc))
        for at, op_len, width, dest in self.fixups:
            if isinstance(dest, str):
                dest = self.labels[dest]
            disp = dest - (self.start + at + op_len + width)
            self.buf[at + op_len:at + op_len + width] = disp.to_bytes(width, 'little', signed=True)
        return bytes(self.buf)


def build_log():
    a = Asm(PATCH_LO)
    a.raw('4488842448000000')
    a.raw('4889bc24b0000000')
    a.raw('4889b424b8000000')
    a.raw('4c8b4008 488b7810 488b5238 4c89c0 4c89ce ffd2')
    a.raw('4885ff')
    a.j('0f85', 'write_full')
    a.raw('80bc244800000000')
    a.j('0f84', 'write_full')
    a.raw('483b9c24b8000000')
    a.j('0f87', 'write_full')
    a.raw('48895c2450 4889442458')
    a.raw('488b8424b0000000 488b5c2458 488b4c2450')
    a.call(MEMEQUAL)
    a.raw('84c0')
    a.j('0f84', 'write_full')
    a.raw('488b542450 488b8424b0000000 4803c2')
    a.raw('488b9c24b8000000 4829d3 4889d9')
    a.lea('4c8d25', APPEND)
    a.raw('4c89642440 4889442468 48895c2458 48894c2460')
    a.j('e9', 'shared')
    a.mark('write_full')
    a.raw('488b8424b0000000 488b9c24b8000000 4889d9')
    a.lea('4c8d25', WRITE)
    a.raw('4c89642440 4889442468 48895c2458 48894c2460')
    a.mark('shared')
    a.raw('488b942498000000 4c8b6208 4c8b2a 4c8b7a10 488b7a18')
    a.raw('c70424a4010000 488bb424a0000000 4c8b8424a8000000')
    a.raw('4c8b8c2468000000 4c8b942458000000 4c8b9c2460000000')
    a.raw('4c89e8 4c89e3 4c89f9 4c8b642440 41ffd4')
    return a.finish(PATCH_HI)


def main():
    source = SOURCE.read_bytes()
    if len(source) != SOURCE_SIZE or digest(source) != SOURCE_SHA:
        raise SystemExit('source is not the 2.18.1 original')
    if source[va2off(LOGIN_VA):va2off(LOGIN_VA) + 9] != LOGIN_OLD:
        raise SystemExit('login site bytes changed')
    log = build_log()
    out = bytearray(source)
    out[va2off(LOGIN_VA):va2off(LOGIN_VA) + 9] = LOGIN_NEW
    out[va2off(PATCH_LO):va2off(PATCH_HI)] = log
    OUTPUT.write_bytes(out)
    print('candidate', digest(out))
    print('log_bytes', len(log), 'end', hex(PATCH_LO + len(log)))


if __name__ == '__main__':
    main()
