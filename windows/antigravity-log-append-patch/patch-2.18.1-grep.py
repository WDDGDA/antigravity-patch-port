r"""SHA-locked Hub 2.18.1 grep drive-letter fix, layered on the installed candidate.

Offline builder. Does not install. A different source SHA is refused.

`handlers.(*GrepHandler).grepLineToResult` splits a ripgrep line on ':' into at
most 3 fields and reads field 1 as the line number. On Windows the drive-letter
colon shifts every field, so `strconv.Atoi` gets the path, the call fails and the
caller drops the whole match.

The fix advances the string by two bytes when it starts with `X:`, and rebuilds
field 0 from positions afterwards:

    path.ptr = line.ptr
    path.len = field1.ptr - line.ptr - 1

That formula reproduces the untouched length when no skip happened, so one
formula serves both paths and no flag has to be carried across the split.
`F:/x`, `F:\x`, `src/main.go` and `//host/share/x` all parse correctly. A first
path component of exactly one character (`a:12:text`) parses today and is dropped
after this patch: the region has no room for the extra separator test that would
keep it. The outcome is a skipped match, never a crash or a wrong path.

Two regions bounded by unmoved calls are rewritten. Every call keeps its exact
address, so return addresses keep their stack maps; no instruction touches rsp or
rbp, so pcsp stays exact. Fitting the extra work in the original byte budget
needs rbp-relative addressing: rsp stays at rbp-0xa8 for the whole body, so
`[rsp+N]` becomes `[rbp+N-0xa8]` with a one-byte displacement.

Rewriting field 0 writes a pointer into a heap slice without a write barrier.
That is safe here because the old and new values are interior pointers to the
same backing array, which stays reachable through field 1, field 2 and the live
stack slot; the object cannot be lost regardless of GC phase.
"""
import hashlib
from pathlib import Path

ROOT = Path(__file__).parent
SOURCE = ROOT / 'build-2.18.1' / 'language_server.candidate.exe'
OUTPUT = ROOT / 'build-2.18.1' / 'language_server.candidate-grep.exe'
SOURCE_SHA = 'a35738fd517bdf4786e5c54d6eca573b50f6bf88ce33394e5add97d5edcb2f34'
SOURCE_SIZE = 163640320
IMAGEBASE = 0x140000000
TEXT_VA = 0x1000
TEXT_RAW = 0x600
RDATA_VA = 0x142E73000
RDATA_RAW = 0x2E72200

FRAME = 0xa8
SKIP = 2
MIN_LEN = 3
DRIVE_COLON = 0x3a
SEP_VA = 0x14359e320
ATOI_ERR = 0x14210b0cf
JOIN_MERGE = 0x14210b03e

PRE_LO = 0x14210af77
PRE_HI = 0x14210afa0
POST_LO = 0x14210afc5
POST_HI = 0x14210b039


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def va2off(va):
    """Only valid for .text; both patch regions live there."""
    return TEXT_RAW + (va - IMAGEBASE - TEXT_VA)


def rdata2off(va):
    return RDATA_RAW + (va - RDATA_VA)


def rbp(rsp_disp):
    """Same address as [rsp+rsp_disp], as a signed one-byte rbp displacement."""
    d = rsp_disp - FRAME
    if not -128 <= d <= 127:
        raise ValueError('rsp+%#x is out of rbp disp8 range' % rsp_disp)
    return d & 0xff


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
        self.buf.extend(bytes.fromhex(code.replace(' ', '')))

    def mark(self, name):
        self.labels[name] = self.pc

    def jump(self, opcode, dest, width):
        op = bytes.fromhex(opcode)
        self.fixups.append((len(self.buf), len(op), width, dest))
        self.buf.extend(op + b'\x00' * width)

    def lea_rip(self, opcode, dest):
        op = bytes.fromhex(opcode)
        self.fixups.append((len(self.buf), len(op), 4, dest))
        self.buf.extend(op + b'\x00' * 4)

    def finish(self, end):
        if self.pc > end:
            raise ValueError('overflow %#x > %#x by %d' % (self.pc, end, self.pc - end))
        pad = end - self.pc
        self.buf.extend(b'\x90' * pad)
        for at, op_len, width, dest in self.fixups:
            if isinstance(dest, str):
                dest = self.labels[dest]
            disp = dest - (self.start + at + op_len + width)
            self.buf[at + op_len:at + op_len + width] = disp.to_bytes(width, 'little', signed=True)
        return bytes(self.buf), pad


def build_pre():
    """Skip a `X:` prefix, then set up the genSplit arguments.

    rax/rbx are reloaded from the spill slots rather than reused from TrimSpace:
    the original code splits the untrimmed line, and that is preserved.
    """
    a = Asm(PRE_LO)
    a.raw('488b45 %02x' % rbp(0xf0))     # mov rax, [rbp+..]     line.ptr
    a.raw('8b5d %02x' % rbp(0xf8))       # mov ebx, [rbp+..]     line.len, zero-extended
    a.raw('83fb %02x' % MIN_LEN)         # cmp ebx, 3            room for "X:" plus one byte
    a.jump('72', 'args', 1)              # jb args
    a.raw('8078 01 %02x' % DRIVE_COLON)  # cmp byte [rax+1], ':'
    a.jump('75', 'args', 1)              # jne args              not a drive prefix
    a.raw('4883c0 %02x' % SKIP)          # add rax, 2
    a.raw('83eb %02x' % SKIP)            # sub ebx, 2
    a.mark('args')
    a.lea_rip('488d0d', SEP_VA)          # lea rcx, [sep]        sep.ptr
    a.raw('31f6')                        # xor esi, esi          sepSave = 0
    a.raw('8d7e01')                      # lea edi, [rsi+1]      sep.len = 1
    a.raw('4c8d4603')                    # lea r8, [rsi+3]       n = 3
    return a.finish(PRE_HI)


def build_post():
    """Rebuild field 0 as the whole path, then the original body, rbp-relative."""
    a = Asm(POST_LO)
    a.raw('4885db')                      # test rbx, rbx         Atoi error?
    a.jump('0f85', ATOI_ERR, 4)          # jne atoi-error tail   (rcx still the error data)
    a.raw('488b4d %02x' % rbp(0x48))     # mov rcx, [rbp-..]     split slice
    a.raw('488b55 %02x' % rbp(0xf0))     # mov rdx, [rbp+..]     original line.ptr
    a.raw('488911')                      # mov [rcx], rdx        field0.ptr = line start
    a.raw('488b7110')                    # mov rsi, [rcx+0x10]   field1.ptr
    a.raw('4829d6')                      # sub rsi, rdx
    a.raw('48ffce')                      # dec rsi
    a.raw('48897108')                    # mov [rcx+8], rsi      field0.len
    a.raw('488945 %02x' % rbp(0x30))     # mov [rbp-..], rax     line number
    a.raw('0fb655 %02x' % rbp(0x118))    # movzx edx, byte [..]  hasBaseDir
    a.raw('84d2')                        # test dl, dl
    a.jump('75', 'join', 1)              # jne join
    a.raw('488b45 %02x' % rbp(0x108))    # mov rax, [..]         path.ptr
    a.raw('488b5d %02x' % rbp(0x110))    # mov rbx, [..]         path.len
    a.jump('eb', JOIN_MERGE, 1)          # jmp merge
    a.mark('join')
    a.raw('488d45 %02x' % rbp(0x68))     # lea rax, [..]         join argument array
    a.raw('440f1138')                    # movups [rax], xmm15
    a.raw('440f117810')                  # movups [rax+0x10], xmm15
    a.raw('488b55 %02x' % rbp(0x110))    # mov rdx, [..]
    a.raw('488955 %02x' % rbp(0x70))     # mov [..], rdx         basedir.len
    a.raw('488b55 %02x' % rbp(0x108))    # mov rdx, [..]
    a.raw('488955 %02x' % rbp(0x68))     # mov [..], rdx         basedir.ptr
    a.raw('488b55 %02x' % rbp(0x48))     # mov rdx, [..]         split slice
    a.raw('488b32')                      # mov rsi, [rdx]        field0.ptr
    a.raw('488b5208')                    # mov rdx, [rdx+8]      field0.len
    a.raw('488955 %02x' % rbp(0x80))     # mov [..], rdx
    a.raw('488975 %02x' % rbp(0x78))     # mov [..], rsi
    a.raw('bb02000000')                  # mov ebx, 2
    a.raw('89d9')                        # mov ecx, ebx
    return a.finish(POST_HI)


def main():
    source = SOURCE.read_bytes()
    if len(source) != SOURCE_SIZE or digest(source) != SOURCE_SHA:
        raise SystemExit('source is not the installed 2.18.1 candidate')
    if source[rdata2off(SEP_VA):rdata2off(SEP_VA) + 1] != b':':
        raise SystemExit('separator constant is not ":"')
    pre, pre_pad = build_pre()
    post, post_pad = build_post()
    out = bytearray(source)
    out[va2off(PRE_LO):va2off(PRE_HI)] = pre
    out[va2off(POST_LO):va2off(POST_HI)] = post
    OUTPUT.write_bytes(out)
    print('candidate', digest(out))
    print('pre %d bytes (%d spare), post %d bytes (%d spare)'
          % (len(pre) - pre_pad, pre_pad, len(post) - post_pad, post_pad))


if __name__ == '__main__':
    main()
