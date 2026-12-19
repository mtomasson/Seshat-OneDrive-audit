"""Bounded, read-only ZIP and FCS readers. No member paths are materialized."""
import base64
import collections
import hashlib
import io
import json
import re
import stat
import struct
import tempfile
import zipfile
import zlib
from pathlib import PurePosixPath
from contextlib import contextmanager
from .structures import describe, compound
MiB = 1 << 20
LIMITS = dict(depth=5, entries_per_zip=25000, total_entries=150000, central_bytes=16 * MiB, stream_bytes=2 * 1024 * MiB, expanded_bytes=32 * 1024 * MiB, ratio=500, xml_json_pdf_bytes=32 * MiB, fcs_prefix_bytes=MiB, chunk_bytes=MiB)

def digest(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def save(p, data):
    with p.open('x', encoding='utf8') as f:
        json.dump(data, f, ensure_ascii=True, indent=1, allow_nan=False)

def base(n):
    return re.split('[\\\\/]', n.rstrip('/\\'))[-1]

def suffix(n):
    return PurePosixPath(base(n)).suffix.lower()

def stamp(m):
    return '%04d-%02d-%02d %02d:%02d:%02d' % m.date_time

def extra_times(m):
    result = {}
    x = m.extra
    while len(x) >= 4:
        tag, n = struct.unpack_from('<HH', x)
        block, x = (x[4:4 + n], x[4 + n:])
        if tag == 21589 and len(block) >= 5 and block[0] & 1:
            result['UT_mtime_epoch_s'] = struct.unpack_from('<i', block, 1)[0]
        if tag == 10 and len(block) >= 32 and (block[4:8] == b'\x01\x00\x18\x00'):
            result.update(zip(['NTFS_mtime', 'NTFS_atime', 'NTFS_birth'], struct.unpack_from('<3Q', block, 8)))
    return result

def warning(m):
    n = m.orig_filename.replace('\\', '/')
    out = []
    if n.startswith('/') or '..' in n.split('/') or re.match('^[a-zA-Z]:', n) or ('\x00' in n):
        out.append('unsafe_path')
    if m.create_system == 3 and stat.S_IFMT(m.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR):
        out.append('link_or_special')
    if not m.file_size and (not m.is_dir()):
        out.append('empty_file')
    if '\\' in m.orig_filename:
        out.append('backslash')
    return out

def check(m, budget):
    if m.flag_bits & (1 | 64):
        raise ValueError('encrypted')
    if m.compress_type not in (0, 8):
        raise ValueError('unsupported_codec')
    if m.compress_size > LIMITS['stream_bytes'] or m.file_size > LIMITS['stream_bytes']:
        raise ValueError('size_limit')
    if m.file_size > LIMITS['ratio'] * max(m.compress_size, 1):
        raise ValueError('ratio_limit')
    if m.compress_type == 0 and m.file_size != m.compress_size:
        raise ValueError('stored_size_mismatch')
    if m.file_size > budget['bytes']:
        raise ValueError('expansion_budget')
    budget['bytes'] -= m.file_size

def archive(f, budget):
    """Check ZIP64 and ordinary directory limits before creating ZipInfo objects."""
    end = zipfile._EndRecData(f)
    if not end:
        raise ValueError('missing_EOCD')
    count, size = (end[4], end[5])
    if end[1] or end[2] or end[3] != count:
        raise ValueError('split_zip')
    if count > min(budget['entries'], LIMITS['entries_per_zip']) or size > LIMITS['central_bytes']:
        raise ValueError('directory_limit')
    z = zipfile.ZipFile(f)
    if len(z.filelist) != count:
        raise ValueError('entry_count_mismatch')
    budget['entries'] -= count
    return z

class Slice(io.RawIOBase):
    """Seek in an uncompressed ZIP member without copying it to disk."""

    def __init__(self, f, start, n):
        self.f, self.start, self.n, self.pos = (f, start, n, 0)

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, n, whence=0):
        p = (0, self.pos, self.n)[whence] + n
        if p < 0:
            raise ValueError('seek_before_member')
        self.pos = p
        return p

    def read(self, n=-1):
        n = max(0, self.n - self.pos) if n < 0 else max(0, min(n, self.n - self.pos))
        self.f.seek(self.start + self.pos)
        b = self.f.read(n)
        self.pos += len(b)
        return b

@contextmanager
def view(z, m, tmp):
    if m.compress_type == 0:
        z.fp.seek(m.header_offset + 26)
        a, b = struct.unpack('<HH', z.fp.read(4))
        yield Slice(z.fp, m.header_offset + 30 + a + b, m.file_size)
    else:
        with tempfile.SpooledTemporaryFile(max_size=8 * MiB, dir=tmp) as t, z.open(m) as f:
            while (chunk := f.read(MiB)):
                t.write(chunk)
            if t.tell() != m.file_size:
                raise ValueError('spool_size')
            t.seek(0)
            yield t

def identify(b):
    for prefix, name in ((b'FCS', 'FCS'), (b'PK\x03\x04', 'ZIP'), (b'PK\x05\x06', 'ZIP'), (b'%PDF-', 'PDF'), (b'\x00\x05\x16\x07', 'AppleDouble'), (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'CFB'), (b'7z\xbc\xaf', '7z'), (b'Rar!', 'RAR'), (b'\x1f\x8b', 'gzip')):
        if b.startswith(prefix):
            return name
    if b.removeprefix(b'\xef\xbb\xbf').lstrip().startswith(b'<'):
        return 'XML'
    return 'other'

def tokens(t):
    """Interpret doubled delimiters in values. Keep raw TEXT separately."""
    if not t:
        raise ValueError('empty_TEXT')
    d = t[:1]
    parts = t[1:].split(d)
    if parts[-1] == b'':
        parts.pop()
    i = 0
    pairs = []
    while i < len(parts):
        if i + 1 >= len(parts) or not parts[i]:
            raise ValueError('TEXT_key_value')
        k, v = parts[i:i + 2]
        i += 2
        values = [v]
        while i + 1 < len(parts) and parts[i] == b'':
            values.append(parts[i + 1])
            i += 2
        v = d.join(values)
        pairs.append([a.decode('utf-8', 'replace') for a in (k, v)])
    return pairs

def number(x):
    return int(x.strip() or '0')

def fcs_header(b, size):
    out = {'version': b[:6].decode('ascii', 'replace'), 'issues': [], 'method': 'unavailable'}
    try:
        if len(b) < 58 or not re.fullmatch('FCS[23]\\.[012]', out['version']):
            raise ValueError('unsupported_header')
        t, u, first, last = [number(b[k:k + 8]) for k in range(10, 42, 8)]
        out['text'] = [t, u]
        out['header_data'] = [first, last]
        if not 58 <= t <= u < len(b):
            raise ValueError('TEXT_boundary')
        raw = b[t:u + 1]
        out['raw_text_b64'] = base64.b64encode(raw).decode()
        pairs = out['pairs'] = tokens(raw)
        kw = out['kw'] = {k.upper(): v.strip() for k, v in pairs}
        if len(kw) != len(pairs):
            out['issues'].append('repeated_key')
            for field in ('$BEGINDATA', '$ENDDATA'):
                if len({v.strip() for k, v in pairs if k.upper() == field}) > 1:
                    raise ValueError('conflicting_DATA')
        if number(kw.get('$NEXTDATA', '0')):
            out['issues'].append('additional_dataset_unparsed')
        if number(kw.get('$BEGINSTEXT', '0')):
            out['issues'].append('supplemental_text_unparsed')
        if not (0 < number(kw['$PAR']) <= 4096 and number(kw['$TOT']) >= 0):
            raise ValueError('PAR_TOT')
        alt = tuple((number(kw.get(k, '0')) for k in ('$BEGINDATA', '$ENDDATA')))
        out['text_data'] = alt
        if first and last and any(alt) and ((first, last) != alt):
            raise ValueError('conflicting_DATA')
        method = 'HEADER+TEXT' if (first, last) == alt else 'HEADER'
        if not first and (not last):
            first, last = alt
            method = 'TEXT'
        if not u < first <= last < size:
            raise ValueError('DATA_boundary')
        if kw.get('$MODE') == 'L' and kw.get('$DATATYPE') in ('F', 'D'):
            width = {'F': 4, 'D': 8}[kw['$DATATYPE']]
            if number(kw['$TOT']) * number(kw['$PAR']) * width != last - first + 1:
                out['issues'].append('DATA_length_model')
        out.update(start=first, end=last, method=method)
    except Exception as e:
        out['issues'].append('FCS_' + (str(e) if re.fullmatch('[A-Za-z_]+', str(e)) else type(e).__name__))
    return out

def stream(z, m, body=False):
    """Stream the member with a separate inclusive byte-range digest for FCS DATA."""
    sha, data = (hashlib.sha256(), hashlib.sha256())
    n = crc = 0
    fc = None
    content = []
    kind = 'empty'
    with z.open(m) as f:
        while (chunk := f.read(LIMITS['chunk_bytes'] if n else LIMITS['fcs_prefix_bytes'])):
            if not n:
                kind = identify(chunk)
                if kind == 'FCS' or (kind == 'other' and suffix(m.filename) == '.fcs'):
                    fc = fcs_header(chunk, m.file_size)
                if body and kind not in ('FCS', 'ZIP') and (m.file_size <= LIMITS['xml_json_pdf_bytes']):
                    content = []
                else:
                    body = False
            if body:
                content.append(chunk)
            if fc and 'start' in fc:
                a = max(0, fc['start'] - n)
                b = min(len(chunk), fc['end'] + 1 - n)
                if b > a:
                    data.update(memoryview(chunk)[a:b])
            sha.update(chunk)
            crc = zlib.crc32(chunk, crc)
            n += len(chunk)
            if n > m.file_size:
                raise ValueError('oversize_stream')
    if n != m.file_size or crc != m.CRC:
        raise ValueError('CRC_or_size')
    if fc and 'start' in fc:
        fc['data_sha256'] = data.hexdigest()
    return (dict(sha256=sha.hexdigest(), size_read=n, crc_read=f'{crc:08x}', signature=kind), fc, b''.join(content))

def scan(src, tmp):
    """Parse containers by content, then expand the original occurrence tree."""
    budget = {'entries': LIMITS['total_entries'], 'bytes': LIMITS['expanded_bytes']}
    cache = {}
    details = {}
    flows = {}
    errors = []
    rows = []
    sha = digest(src)

    def children(f, parent, depth):
        if depth > LIMITS['depth']:
            raise ValueError('depth_limit')
        if parent in cache:
            return
        with archive(f, budget) as z:
            group = cache[parent] = []
            names = collections.Counter((m.orig_filename for m in z.filelist))
            for i, m in enumerate(z.filelist, 1):
                n = m.orig_filename
                item = dict(index=i, path=n, filename=base(n), ext=suffix(n), directory=m.is_dir(), size=m.file_size, packed=m.compress_size, method=m.compress_type, crc=f'{m.CRC:08x}', zip_time=stamp(m), extra_times=extra_times(m), warnings=warning(m), encrypted=bool(m.flag_bits & 65), sha256='', status='directory' if m.is_dir() else 'unread')
                if names[n] > 1:
                    item['warnings'].append('duplicate_path')
                group.append(item)
                if m.is_dir() and (not m.file_size):
                    if item['encrypted']:
                        item['warnings'].append('encrypted')
                    continue
                if m.is_dir():
                    item['directory'] = False
                    item['status'] = 'unread'
                    item['warnings'].append('directory_with_payload')
                phase = 'integrity'
                try:
                    check(m, budget)
                    s, fc, body = stream(z, m, True)
                    item.update(s, status='verified', format=s['signature'])
                    h = s['sha256']
                    if fc:
                        flows[h] = fc
                        item['warnings'].extend(fc['issues'])
                    elif s['signature'] == 'ZIP':
                        phase = 'container'
                        if h not in details and h not in cache:
                            with view(z, m, tmp) as part:
                                with archive(part, dict(budget)) as sub:
                                    families = {x.filename.lstrip('/') for x in sub.filelist}
                                if '[Content_Types].xml' in families or ('document.json' in families and any((k.startswith(('data/', 'analyses/', 'graphs/')) for k in families))) or any((re.fullmatch('project_metadata_\\d+\\.json', k) for k in families)):
                                    with archive(part, budget) as sub:
                                        details[h] = compound(sub, check, stream, budget, stamp, warning)
                                else:
                                    children(part, h, depth + 1)
                    else:
                        phase = 'metadata'
                        if h not in details:
                            details[h] = describe(body, s['signature'])
                    if h in details:
                        d = details[h]
                        item['format'] = d.get('format', item['format'])
                        item['warnings'].extend(d.get('issues', []))
                    if item['ext'] == '.zip' and item['format'] != 'ZIP':
                        item['warnings'].append('ZIP_extension_mismatch')
                except Exception as e:
                    code = str(e) if isinstance(e, ValueError) and re.fullmatch('[A-Za-z_]+', str(e)) else type(e).__name__
                    item['warnings'].append(phase + '_' + code)
                    errors.append([parent, i, phase, repr(e)])
    with src.open('rb') as f:
        children(f, sha, 0)

    def emit(parent, oid, chain, anc):
        for item in cache[parent]:
            if len(rows) >= LIMITS['total_entries']:
                raise ValueError('occurrence_limit')
            k = str(item['index']) if not oid else oid + '.' + str(item['index'])
            row = dict(item, oid=k, parent=oid or 'ROOT', parent_sha256=parent, chain=chain + [item['path']], depth=len(chain))
            rows.append(row)
            h = item['sha256']
            if h in cache and h not in anc:
                if len(chain) < LIMITS['depth']:
                    emit(h, k, row['chain'], anc | {h})
                else:
                    row['warnings'] = row['warnings'] + ['depth_limit']
    emit(sha, '', [], {sha})
    return dict(archive_sha256=sha, rows=rows, flows=flows, details=details, errors=errors, remaining=budget)
