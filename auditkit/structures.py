"""Static structure only. No rendering, macros, formula evaluation or dereferencing."""
import collections, hashlib, json, re, struct, xml.etree.ElementTree as ET
from urllib.parse import unquote

def xml(b):
    if b'\x00' in b or re.search(b'<!\\s*(?:DOCTYPE|ENTITY)', b, re.I):
        raise ValueError('XML_policy')
    return ET.fromstring(b)

def tag(x):
    return x.tag.rsplit('}', 1)[-1]

def text(x):
    return (x.text or '').strip()

def sha(b):
    return hashlib.sha256(b).hexdigest()

def terms(s):
    vocab = ['GLM', 'ANOVA', 'OneWay', 'REML', 'Tukey', 'Dunnett', 'Sidak', 'General Linear Model', 'mixed effects', 'Compare', 'Bonferroni', 'regression', 'two-way', 'one-way', 't test', 'Kruskal-Wallis', 'Fisher', 'multiple comparisons']
    return [w for w in vocab if re.search('\\b' + re.escape(w) + '\\b', s, re.I)]

def owner(b):
    return len(b) == 165 and 0 < b[0] <= 52 and (b[0] == int.from_bytes(b[55:57], 'little')) and (b[1:1 + b[0]].decode('latin1') == b[57:57 + b[0] * 2].decode('utf-16-le', 'replace'))

def describe(b, kind):
    """Inspect bounded XML and literal PDF fields without following references."""
    d = dict(format=kind, issues=[])
    if not b:
        d['issues'].append('body_unavailable')
    elif kind == 'AppleDouble':
        n = struct.unpack_from('>H', b, 24)[0]
        if not 0 < n <= 64 or len(b) < 26 + n * 12:
            raise ValueError('descriptor_count')
        items = [struct.unpack_from('>III', b, 26 + 12 * i) for i in range(n)]
        ok = all((o >= 26 + n * 12 and o + s <= len(b) for k, o, s in items))
        d.update(version=b[4:8].hex(), entries=items, bounds_valid=ok)
        if not ok:
            d['issues'].append('AppleDouble_bounds')
    elif owner(b):
        d.update(format='Office owner candidate', dual_name_match=True)
    elif kind == 'CFB':
        d.update(version=str(int.from_bytes(b[26:28], 'little')), sector_shift=int.from_bytes(b[30:32], 'little'), workbook='Workbook\x00'.encode('utf-16-le') in b)
        d['issues'].append('legacy_CFB_partial')
    elif kind == 'XML':
        x = xml(b)
        d['format'] = 'XML ' + tag(x)
        if tag(x) == 'Workspace':
            d.update(version=x.get('flowJoVersion', ''), modified=x.get('modDate', ''), software='FlowJo', samples=[], populations=[], references=[], layouts=[])

            def walk(t, parents=(), sample=''):
                name = tag(t)
                if name == 'SampleNode':
                    sample = t.get('sampleID', '')
                if name == 'DataSet':
                    uri = unquote(t.get('uri', ''))
                    d['samples'].append([t.get('sampleID', ''), uri])
                    d['references'].append(uri)
                if name == 'Population':
                    parents = parents + (t.get('name', ''),)
                    d['populations'].append([sample, parents])
                if name == 'Layout':
                    d['layouts'].append(t.get('name', ''))
                for y in t:
                    walk(y, parents, sample)
            walk(x)
            d['sample_meta'] = []
            for node in x.iter():
                if tag(node) != 'Sample':
                    continue
                ds = next((z for z in node.iter() if tag(z) == 'DataSet'), None)
                if ds is None:
                    continue
                vals = {z.get('name', '').upper(): z.get('value', '').strip() for z in node.iter() if tag(z) == 'Keyword'}
                gates = [sha(ET.tostring(z, encoding='utf-8')) for z in node.iter() if tag(z) == 'Gate']
                d['sample_meta'].append(dict(id=ds.get('sampleID', ''), uri=unquote(ds.get('uri', '')), kw=vals, gates=gates))
            d['keywords'] = [t.attrib for t in x.iter() if tag(t) == 'Keyword' and t.get('name', '').upper() in ('$FIL', '$DATE', '$BTIM', '$ETIM', '$TOT', '$PROJ', 'TUBENAME', '$SMNO', 'GUID', '$GUID')]
        else:
            d['version'] = next((text(t) for t in x.iter() if tag(t) == 'Version'), '')
            d['dates'] = collections.Counter()
            d['fields'] = collections.defaultdict(list)
            for y in x.iter():
                v = text(y)
                k = tag(y)
                if not v:
                    continue
                if re.match('^(19|20)\\d\\d-\\d\\d-\\d\\dT', v):
                    d['dates'][v[:10]] += 1
                if k in ('Name', 'CreationTime', 'ModifiedTime', 'AcquisitionTime', 'Id', 'SampleId', 'ExperimentId', 'SpecimenId', 'NumberOfStorageEvents', 'TubeType', 'FileName', 'FilePath') or '.fcs' in v.lower():
                    d['fields'][k].append(v[:2048])
            d['tube_count'] = sum((1 for t in x.iter() if tag(t) == 'TubeInfo'))
            d['created'] = next(iter(d['fields']['CreationTime']), '')
            d['modified'] = next(iter(d['fields']['ModifiedTime']), '')
    elif kind == 'PDF':
        for key, out in [('CreationDate', 'created'), ('ModDate', 'modified'), ('Creator', 'creator'), ('Producer', 'software')]:
            m = re.search(b'/' + key.encode() + b'\\s*\\(([^()]{1,256})\\)', b)
            if m:
                d[out] = m[1].decode('latin1')
        d['version'] = b[5:8].decode('ascii', 'replace')
        d['images'] = []
        d['image_labels'] = 0
        last_stop = 0
        for m in re.finditer(b'/Subtype\\s*/Image\\b', b):
            if m.start() < last_stop:
                continue
            d['image_labels'] += 1
            start = b.find(b'stream', m.end(), m.end() + 4096)
            if start < 0:
                continue
            start += 6
            if b[start:start + 2] == b'\r\n':
                start += 2
            elif b[start:start + 1] in (b'\r', b'\n'):
                start += 1
            else:
                continue
            stop = b.find(b'endstream', start)
            if stop < 0:
                break
            last_stop = stop
            if stop > start:
                data = b[start:stop].removesuffix(b'\n').removesuffix(b'\r')
                d['images'].append(sha(data))
        if d.get('software', '').startswith('þÿ'):
            d['software'] = d['software'].encode('latin1').decode('utf-16', 'replace')
        d['issues'].append('PDF_static_partial')
    else:
        d['issues'].append('unsupported_structure')
    return d

def compound(z, check, stream, budget, stamp, warning):
    """Index Office and project package parts separately from the ZIP census."""
    names = set((k.filename.lstrip('/') for k in z.filelist))
    kind = 'ZIP package'
    for key, value in [('word/document.xml', 'OOXML Word'), ('ppt/presentation.xml', 'OOXML PowerPoint'), ('xl/workbook.xml', 'OOXML Excel'), ('document.json', 'Prism JSON ZIP')]:
        if key in names:
            kind = value
    if any((re.fullmatch('project_metadata_\\d+\\.json', k) for k in names)):
        kind = 'MPX JSON ZIP'
    d = dict(format=kind, parts=[], images=[], issues=[], references=[], sheets=[], graphs=[], analyses=[], titles=[], models=[], ids=[], data_hashes=[])
    texts = []
    times = []
    for m in z.filelist:
        if m.is_dir():
            continue
        n = m.orig_filename.lstrip('/')
        part = dict(name=m.orig_filename, bytes=m.file_size, packed=m.compress_size, crc='%08x' % m.CRC, zip_time=stamp(m), flags=warning(m))
        d['parts'].append(part)
        times.append(stamp(m))
        try:
            check(m, budget)
            need = n.lower().endswith(('.xml', '.rels', '.json'))
            result, _, b = stream(z, m, need)
            part.update(result)
            if '/media/' in n or n.lower().endswith(('.emf', '.png', '.jpg', '.jpeg', '.svg', '.tif', '.wmf')):
                d['images'].append(part['sha256'])
            if n.startswith('data/') and n.endswith(('.csv', '.dt')):
                d['data_hashes'].append(part['sha256'])
            if not need:
                continue
            if not b:
                raise ValueError('part_read_limit')
            if n.endswith('.json'):
                a = json.loads(b, parse_constant=lambda value: None)
                if not isinstance(a, dict):
                    continue
                if n.startswith('project_metadata_'):
                    d.update(project=a.get('Id', ''), history=a.get('History', []), software='Minitab', version=','.join(a.get('ExtraInformation', {}).get('version_history', [])), schema=a.get('Version'), sheets=[v.get('Name', '') for v in a['Worksheets']['Items']], ids=[v['Id'] for v in a['Worksheets']['Items']], command_ids=[v['Id'] for v in a['Commands']['Items']], created=a.get('Date', ''))
                    d['references'] += re.findall('(?i)(?:save|open)\\s+"([^"]+)"', '\n'.join(d['history']))
                    texts.extend(d['history'])
                elif n == 'document.json':
                    d.update(created=a.get('creationDate', ''), modified=a.get('modificationDate', ''), software='Prism', version=a.get('modifiedBy', {}).get('version', ''), schema=a.get('formatVersion', ''), initial_version=a.get('createdBy', {}).get('version', ''))
                elif n.endswith('/sheet.json') and 'uid' in a:
                    group = {'analyses': 'analyses', 'graphs': 'graphs'}.get(n.split('/')[0], 'sheets')
                    d[group].append(str(a.get('title', '')))
                    d['ids'].append(a['uid'])
                    texts.append(str(a.get('title', '')))
                elif n.endswith('graph.json'):
                    d['graphs'].append(str(a.get('Name', a.get('Title', ''))))
                if a.get('uid') and n.startswith('data/'):
                    d.setdefault('dataset_ids', []).append(a['uid'])
                if 'inputDataSets' in a:
                    d.setdefault('graph_inputs', []).append(a['inputDataSets'])
            elif n in ('docProps/core.xml', 'docProps/app.xml', 'xl/workbook.xml', 'word/document.xml', 'xl/sharedStrings.xml') or n.endswith('.rels') or re.fullmatch('ppt/slides/slide\\d+\\.xml', n):
                root = xml(b)
                for y in root.iter():
                    k = tag(y)
                    if k in ('created', 'modified', 'Application', 'AppVersion', 'title', 'revision'):
                        d[{'Application': 'software', 'AppVersion': 'version'}.get(k, k)] = text(y)
                    if k == 'sheet':
                        d['sheets'].append(y.get('name', ''))
                    if k == 'Relationship' and y.get('TargetMode') == 'External':
                        d['references'].append(y.get('Target', ''))
                if n.startswith(('ppt/', 'word/', 'xl/')):
                    words = ' '.join((text(y) for y in root.iter() if tag(y) == 't'))
                    texts.append(words)
                    if n.startswith('ppt/'):
                        d['titles'].append(words[:160])
        except Exception as e:
            part['error'] = repr(e)
            d['issues'].append('component_' + type(e).__name__)
    d['issues'] = sorted(set(d['issues']))
    d['models'] = terms('\n'.join(texts))
    if times:
        d['part_min'], d['part_max'] = (min(times), max(times))
    return d
