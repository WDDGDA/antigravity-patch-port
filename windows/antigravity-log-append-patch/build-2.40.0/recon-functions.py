import bisect
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.stdout.reconfigure(encoding='utf-8')

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('v', ROOT / 'verify-2.15.0.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def load(path):
    data = path.read_bytes()
    base, off, va = v.pe(data)
    pctab, gofunc, funcs = v.go_metadata(data, off, va)
    names = {row[0]: name for name, row in funcs.items()}
    return data, base, off, va, pctab, gofunc, funcs, names


old = load(ROOT / 'build-2.39.0/language_server.original.exe')
new = load(ROOT / 'build-2.40.0/language_server.original.exe')
print('funcs', len(old[6]), len(new[6]))
print('new_sha256', hashlib.sha256(new[0]).hexdigest(), 'new_size', len(new[0]))

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def rows(img, name):
    data, base, off, va, pctab, gofunc, funcs, names = img
    entry, end, _ = funcs[name]
    out = []
    for ins in md.disasm(data[off(entry):off(end)], entry):
        op = ins.op_str
        if (ins.mnemonic.startswith('j') or ins.mnemonic == 'call') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            t = ins.operands[0].imm
            if entry <= t < end:
                op = 'in+%x' % (t - entry)
            else:
                op = names.get(t, 'ext')
        op = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip+R', op)
        out.append((ins.address - entry, ins.size, ins.mnemonic, op))
    return entry, end, out


targets = [
    # L1-L13
    ('task.(*taskImpl).LogProgress', 'task.(*taskImpl).LogProgress'),
    ('handlers.(*GrepHandler).grepLineToResult', 'handlers.(*GrepHandler).grepLineToResult'),
    ('jetbox_summaries_store.(*Store).persist', 'jetbox_summaries_store.(*Store).persist'),
    ('jetbox_summaries_store.(*Store).flushBatch', 'jetbox_summaries_store.(*Store).flushBatch'),
    ('jetbox_summaries_store.(*Store).putSummary', 'jetbox_summaries_store.(*Store).putSummary'),
    ('jetbox_summaries_store.(*Store).DeleteSummary', 'jetbox_summaries_store.(*Store).DeleteSummary'),
    ('jetbox_summaries_store.detectDroppedMetadataFields', 'jetbox_summaries_store.detectDroppedMetadataFields'),
    ('jetbox_summaries_store.(*Store).Start.func1', 'jetbox_summaries_store.(*Store).Start.func1'),
    ('jetbox_summaries_store.(*Store).Stop', 'jetbox_summaries_store.(*Store).Stop'),
    ('exebox.startNewJob', 'exebox.startNewJob'),
    ('authclient.NewAuthClient', 'authclient.NewAuthClient'),
    ('summarystore.(*StoreClient).flushPending', 'summarystore.(*StoreClient).flushPending'),
    ('summarystore.(*StoreClient).Delete', 'summarystore.(*StoreClient).Delete'),
    ('summarystore.(*StoreClient).flush', 'summarystore.(*StoreClient).flush'),
    ('summarystore.(*StoreClient).ScheduleSync', 'summarystore.(*StoreClient).ScheduleSync'),
    ('net.(*OpError).Temporary', 'net.(*OpError).Temporary'),
    ('wireless/android/play/playlog/go/clearcut.(*Client).Log', 'wireless/android/play/playlog/go/clearcut.(*Client).Log'),
    ('telemetry/client/telemetryclient.(*AntigravityClient).logSanitized', 'telemetry/client/telemetryclient.(*AntigravityClient).logSanitized'),
    ('language_server/language_server.(*Server).handleUpstreamClearcutForwarding', 'language_server/language_server.(*Server).handleUpstreamClearcutForwarding'),
    ('backend/local/local.(*Backend).SearchConversations', 'backend/local/local.(*Backend).SearchConversations'),
    ('backend/local/local.searchConversations', 'backend/local/local.searchConversations'),
    ('language_server.(*Server).maybeInitConversationSearch', 'language_server.(*Server).maybeInitConversationSearch'),
    ('language_server.(*Server).postAuthInit.func5.1', 'language_server.(*Server).postAuthInit.func5.1'),
    ('dbtrajectory.configureSQLiteConn', 'dbtrajectory.configureSQLiteConn'),
    ('dbtrajectory.(*dbTrajectory).SetStep', 'dbtrajectory.(*dbTrajectory).SetStep'),
    ('dbtrajectory.(*sqliteStore).saveStepToDB', 'dbtrajectory.(*sqliteStore).saveStepToDB'),
    ('dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata', 'dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata'),
    ('internal.PruneGeneratorMetadata', 'internal.PruneGeneratorMetadata'),
    ('securejoin.IsNotExist', 'securejoin.IsNotExist'),
    # L14
    ('artifacts.WriteTranscriptChunks', 'artifacts.WriteTranscriptChunks'),
    ('artifacts.transcriptChunkDir', 'artifacts.transcriptChunkDir'),
    ('artifacts.(*TranscriptAppender).Append', 'artifacts.(*TranscriptAppender).Append'),
    ('artifacts.(*TranscriptAppender).Rewrite', 'artifacts.(*TranscriptAppender).Rewrite'),
    ('utils.GetAgentAPIShellInjection', 'utils.GetAgentAPIShellInjection'),
    ('dbtrajectory.openSQLiteStore', 'dbtrajectory.openSQLiteStore'),
    ('dbtrajectory.(*sqliteStore).Close', 'dbtrajectory.(*sqliteStore).Close'),
    ('interceptor.(*CsrfInterceptor).authorize', 'interceptor.(*CsrfInterceptor).authorize'),
    ('codeassistclient.printDebugInfoFields', 'codeassistclient.printDebugInfoFields'),
    # L15
    ('trajectorystore.(*SqliteStore).StepCacheTTL-fm', 'trajectorystore.(*SqliteStore).StepCacheTTL-fm'),
    ('trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm', 'trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm'),
    ('trajectorystore.(*SqliteStore).Create', 'trajectorystore.(*SqliteStore).Create'),
    ('trajectorystore.(*SqliteStore).Load', 'trajectorystore.(*SqliteStore).Load'),
]

new_bounds = {}
identical_count = 0
for old_t, new_t in targets:
    on = [n for n in old[6] if n.endswith(old_t)]
    nn = [n for n in new[6] if n.endswith(new_t)]
    label = new_t if old_t == new_t else f'{old_t} -> {new_t}'
    print('==', label, len(on), len(nn))
    if len(on) != 1 or len(nn) != 1:
        print('  names old=', on, 'new=', nn)
        if len(nn) == 1:
            ne, nend, nrec = new[6][nn[0]]
            new_bounds[new_t] = (ne, nend, nrec)
        continue
    oe, oend, orows = rows(old, on[0])
    ne, nend, nrows = rows(new, nn[0])
    new_bounds[new_t] = (ne, nend, new[6][nn[0]][2])
    print('  old %x-%x size %d | new %x-%x size %d | ninstr %d/%d | shift %+x' % (
        oe, oend, oend - oe, ne, nend, nend - ne, len(orows), len(nrows), ne - oe))
    if orows == nrows:
        identical_count += 1
        print('  IDENTICAL normalized')
    else:
        diffs = 0
        for i, (a, b) in enumerate(zip(orows, nrows)):
            if a != b:
                print('  diff idx', i, a, '->', b)
                diffs += 1
                if diffs >= 8:
                    break
        if diffs == 0:
            print('  prefix equal, length differs')

print(f'\nSUMMARY: identical_normalized={identical_count}/{len(targets)}')

data, imagebase, off, va, pctab, gofunc, funcs, names = new

if 'jetbox_summaries_store.(*Store).flushBatch' in new_bounds:
    flush_entry = new_bounds['jetbox_summaries_store.(*Store).flushBatch'][0]
    print(f'REBASE = {flush_entry - 0x142610020:#x}')
if 'summarystore.(*StoreClient).flushPending' in new_bounds:
    fp_entry = new_bounds['summarystore.(*StoreClient).flushPending'][0]
    print(f'CLIENT_REBASE = {fp_entry - 0x1426014a0:#x}')
if 'summarystore.(*StoreClient).Delete' in new_bounds:
    del_entry = new_bounds['summarystore.(*StoreClient).Delete'][0]
    print(f'DELETE_REBASE = {del_entry - 0x1426005e0:#x}')

pe_off = struct.unpack_from('<I', data, 0x3C)[0]
opt_sz = struct.unpack_from('<H', data, pe_off + 20)[0]
nsec = struct.unpack_from('<H', data, pe_off + 6)[0]
sec_off = pe_off + 24 + opt_sz
print('\n=== PE SECTIONS SLACK ===')
tv = trva = trs = traw = 0
for idx in range(nsec):
    o = sec_off + idx * 40
    sname = data[o:o + 8].rstrip(b'\x00').decode('ascii', 'replace')
    vsize, rva, rawsize, raw = struct.unpack_from('<4I', data, o + 8)
    chars = struct.unpack_from('<I', data, o + 36)[0]
    if sname == '.text':
        tv, trva, trs, traw = vsize, rva, rawsize, raw
    if sname in ('.rdata', 'flags_he', 'protodes', '.text'):
        sec_end_off = raw + rawsize
        zero_start = sec_end_off
        while zero_start > raw and data[zero_start - 1] == 0:
            zero_start -= 1
        print(f'  {sname:10s} va={hex(imagebase+rva)} vsize={hex(vsize)} rawsize={hex(rawsize)} chars={hex(chars)} tail_zeros={sec_end_off - zero_start} (from {hex(va(zero_start))} to {hex(imagebase+rva+rawsize)})')

print('\n=== RTYPE CHECK ===')
odata, obase, ooff, ova, *_ = old
for lbl, rva_old in [('old Store (2.39)', 0x14b12ca18), ('old StoreClient (2.39)', 0x14b152330), ('old dbTrajectory (2.39)', 0x14b047fd0)]:
    sz, ptrd = struct.unpack_from('<QQ', odata, ooff(rva_old))
    print(f'  {lbl} ({hex(rva_old)}): size={sz} ptrdata={ptrd}')

for suffix in ['jetbox_summaries_store.NewStore', 'summarystore.NewStoreClient', 'dbtrajectory.New', 'dbtrajectory.Load']:
    matches = [n for n in funcs if n.endswith(suffix)]
    for m in matches:
        fe, fnd, _ = funcs[m]
        insns = list(md.disasm(data[off(fe):off(fnd)], fe))
        for i, ins in enumerate(insns):
            if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM:
                cname = names.get(ins.operands[0].imm, '')
                if cname == 'runtime.newobject' and i > 0:
                    for j in range(max(0, i - 4), i):
                        p = insns[j]
                        if p.mnemonic == 'lea' and len(p.operands) == 2 and p.operands[1].type == X86_OP_MEM and p.operands[1].mem.base == X86_REG_RIP:
                            t_va = p.address + p.size + p.operands[1].mem.disp
                            sz, ptrd = struct.unpack_from('<QQ', data, off(t_va))
                            print(f'  newobject in {m.rsplit("/",1)[-1]}+{hex(ins.address-fe)}: rtype={hex(t_va)} size={sz} ptrdata={ptrd}')

print('\n=== CALLERS SCAN ===')
watch_call_targets = {}
for suf in [
    'codeassistclient.NewCompositeTokenStorage',
    'artifacts.transcriptChunkDir',
    'artifacts.WriteTranscriptChunks',
    'artifacts.NewTranscriptAppender',
    'artifacts.(*TranscriptAppender).Append',
    'artifacts.(*TranscriptAppender).Rewrite',
    'artifacts.backfillChunksFromOSFile',
    'artifacts.rebuildChunksFromOSFile',
    'artifacts.streamOSFileToChunks',
    'artifacts.appendChunksFrom',
    'conversationsearch.New',
    'conversationsearch.(*Index).Search',
    'jetbox_summaries_store.(*Store).flushBatch',
    'summarystore.(*StoreClient).ScheduleSync',
    'trajectorystore.(*SqliteStore).StepCacheTTL',
    'trajectorystore.(*SqliteStore).GenMetadataCacheTTL',
]:
    for n, (fe, _, _) in funcs.items():
        if n.endswith(suf):
            watch_call_targets[fe] = n.rsplit('/', 1)[-1]

sorted_funcs = sorted((fe, fnd, n) for n, (fe, fnd, _) in funcs.items())
starts = [x[0] for x in sorted_funcs]
text_blob = data[traw:traw + tv]
text_va_base = imagebase + trva
caller_hits = {lbl: [] for lbl in watch_call_targets.values()}
pos = 0
while True:
    i = text_blob.find(b'\xe8', pos)
    if i < 0 or i + 5 > len(text_blob):
        break
    disp = struct.unpack_from('<i', text_blob, i + 1)[0]
    c_va = text_va_base + i
    t_va = c_va + 5 + disp
    if t_va in watch_call_targets:
        fi = bisect.bisect_right(starts, c_va) - 1
        if fi >= 0 and sorted_funcs[fi][0] <= c_va < sorted_funcs[fi][1]:
            fe, fnd, fn = sorted_funcs[fi]
            caller_hits[watch_call_targets[t_va]].append(f'{fn.rsplit("/",1)[-1]}+{hex(c_va-fe)}')
    pos = i + 1

for lbl, hits in sorted(caller_hits.items()):
    print(f'  callers of {lbl} ({len(hits)}): {hits[:20]}')

print('\n=== L15 LEA REFS ===')
for suf in ['trajectorystore.(*SqliteStore).StepCacheTTL-fm', 'trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm']:
    if suf in new_bounds:
        tgt_va = new_bounds[suf][0]
        hits = []
        for fn, (fe, fnd, _) in funcs.items():
            if '/jetski/' not in fn and '/oneharness/' not in fn:
                continue
            o = off(fe)
            buf = data[o:o + (fnd - fe)]
            for i in range(len(buf) - 7):
                if buf[i] == 0x48 and buf[i + 1] == 0x8D and (buf[i + 2] & 0xC7) == 0x05:
                    t = fe + i + 7 + struct.unpack_from('<i', buf, i + 3)[0]
                    if t == tgt_va:
                        hits.append(f'{fn.rsplit("/",1)[-1]}+{hex(i)}')
        print(f'  LEA refs to {suf} ({len(hits)}): {hits}')

print('\n=== NEW GO PACKAGES IN 2.40.0 ===')
def pkg_of(fn):
    i = fn.rfind('/')
    if i < 0:
        return fn.split('.', 1)[0]
    rest = fn[i + 1:]
    return fn[:i + 1] + rest.split('.', 1)[0]

old_pkgs = {pkg_of(n) for n in old[6]}
new_pkgs = {pkg_of(n) for n in new[6]}
added_pkgs = sorted(new_pkgs - old_pkgs)
removed_pkgs = sorted(old_pkgs - new_pkgs)
print(f'  added packages ({len(added_pkgs)}):')
for p in added_pkgs:
    if any(k in p.lower() for k in ('jetski', 'oneharness', 'antigravity', 'otel', 'telemet', 'sqlite', 'store', 'cache', 'chunk', 'transcript', 'search', 'log', 'persist', 'flush', 'disk', 'write')):
        cnt = sum(1 for n in new[6] if pkg_of(n) == p)
        print(f'    + {p} ({cnt} funcs)')
print(f'  removed packages ({len(removed_pkgs)}):')
for p in removed_pkgs:
    if any(k in p.lower() for k in ('jetski', 'oneharness', 'antigravity', 'otel', 'telemet', 'sqlite', 'store', 'cache', 'chunk', 'transcript', 'search')):
        print(f'    - {p}')

print('\n=== NEW STRING LITERALS CHECK (enable-conversation-search-v2 / page_size / wal_autocheckpoint) ===')
for s in [b'enable-conversation-search-v2', b'PRAGMA page_size = 32768', b'PRAGMA journal_size_limit = 67108864']:
    hits = []
    idx = 0
    while True:
        p = data.find(s, idx)
        if p < 0:
            break
        hits.append(hex(va(p)))
        idx = p + 1
    print(f'  literal {s!r}: {len(hits)} hits -> {hits[:10]}')
