"""Passive local PDF extraction. Candidate strings are evidence, not verdicts."""
import argparse
from collections import Counter
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re

URL = re.compile(r'(?i)\b(?:https?|hxxps?)://[^\s<>"\u201c\u201d]+')
HASH = re.compile(r'(?<![\w])(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})(?![\w])')
# A terminal period is punctuation. A dot followed by more token characters still belongs to the token.
DOMAIN = re.compile(r'(?i)(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w-]|\.[\w.-])')
IP = re.compile(r'(?<![\w.:])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w:]|\.[\w.:])|(?<![\w:])(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9:.]{0,39}(?![\w:])')
FILE_SUFFIXES = {'exe', 'dll', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'zip', 'rar', '7z', 'txt', 'json', 'xml', 'csv', 'png', 'jpg', 'py', 'ps1', 'bat', 'sh', 'bin', 'dat', 'log', 'js', 'vbs', 'sys', 'so', 'lnk'}
LIMITS = [
    'Passive text extraction only; no URLs opened, DNS requests, enrichment, or publication.',
    'No OCR: scanned/image-only pages are not searched. Text-bearing pages may still contain unread images.',
    'Candidates are not proof of maliciousness. Domains in prose and technical examples need review.',
    'Line bounding boxes are PDF points, not exact token boxes. Section labels are heuristic.',
    'Words grouped within 3 vertical points and split at horizontal gaps over 18 points; unusual layouts can still be missed.',
    'Wrapped strings are review proposals, never automatically approved. Layout may reorder columns.',
    'Conservative ASCII-domain parser; Unicode domains, bare paths and unsupported schemes may be missed.',
    'MD5 and SHA-1 retained as unsupported for staging; only SHA-256 file hashes are candidates.',
    'File-like suffixes are suppressed as domain candidates; a real domain using one may be missed.',
]


def normalize(value):
    return re.sub(r'(?i)^hxxp', 'http', value.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':'))


def _exclusion(value):
    value = normalize(value).lower().rstrip('.')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def _key(item):
    return item['observable_type'], item.get('hash_algorithm'), item['value']


def _merge(records):
    merged = {}
    rank = {'candidate': 0, 'unsupported': 1, 'review': 2, 'excluded': 3}
    for item in records:
        key = _key(item)
        if key not in merged:
            merged[key] = item
        else:
            existing = merged[key]
            existing['occurrences'].extend(item['occurrences'])
            existing['reasons'] = sorted(set(existing['reasons'] + item['reasons']))
            if rank[item['status']] > rank[existing['status']]:
                existing['status'] = item['status']
    return list(merged.values())


def coordinate_lines(words):
    """Keep table columns apart rather than concatenating an entire page row."""
    rows = []
    for word in sorted(words, key=lambda w: (w['top'], w['x0'])):
        if not rows or abs(rows[-1][0]['top'] - word['top']) > 3:
            rows.append([])
        rows[-1].append(word)
    lines = []
    for row in rows:
        group = []
        for word in sorted(row, key=lambda w: w['x0']):
            if group and word['x0'] - group[-1]['x1'] > 18:
                lines.append(_word_line(group))
                group = []
            group.append(word)
        if group:
            lines.append(_word_line(group))
    return lines


def _word_line(words):
    return {'text': ' '.join(w['text'] for w in words),
            'x0': min(w['x0'] for w in words), 'x1': max(w['x1'] for w in words),
            'top': min(w['top'] for w in words), 'bottom': max(w['bottom'] for w in words)}


def _continuation(lines, index):
    current = lines[index]
    aligned = [(i, line) for i, line in enumerate(lines[index + 1:], index + 1)
               if 0 <= line['top'] - current['bottom'] <= 8
               and abs(line['x0'] - current['x0']) < 20]
    return min(aligned, key=lambda pair: (pair[1]['top'], abs(pair[1]['x0'] - current['x0']))) if aligned else None


def extract_lines(lines, file, page, exclusions):
    records = []
    section = None
    for number, line in enumerate(lines, 1):
        raw = line['text']
        text = normalize(raw)
        if len(raw) < 140 and re.search(r'(?i)индикатор|компрометац|indicators|командн|управлен|х[еэ]ш', raw) and not URL.search(text):
            section = raw
        occurrence = {'file': file, 'page': page, 'section': section, 'line': number,
                      'bbox': [round(line[k], 2) for k in ('x0', 'top', 'x1', 'bottom')], 'raw': raw}
        masked = list(text)
        following = _continuation(lines, number - 1)
        def add(kind, value, status='candidate', reason=None, algorithm=None, occurrences=None):
            if kind in {'Domain-Name', 'IPv4-Addr', 'IPv6-Addr'} and value.lower() in exclusions:
                status, reason = 'excluded', 'exact_exclusion'
            item = {'observable_type': kind, 'value': value, 'status': status,
                    'reasons': [reason] if reason else [], 'occurrences': occurrences or [dict(occurrence)]}
            if algorithm:
                item['hash_algorithm'] = algorithm
            records.append(item)
        for match in URL.finditer(text):
            value = match.group().rstrip('.,;)]}')
            add('Url', value)
            masked[match.start():match.end()] = ' ' * (match.end() - match.start())
            if following:
                next_index, nxt = following
                continuation = normalize(nxt['text']).rstrip('.,;)]}')
                if (0 <= nxt['top'] - line['bottom'] <= 8 and abs(nxt['x0'] - line['x0']) < 20
                        and re.fullmatch(r'[A-Za-z0-9_/%?=&.+~#-]+', continuation)):
                    records[-1]['status'] = 'review'
                    records[-1]['reasons'].append('possible_wrapped_url')
                    next_occ = {**occurrence, 'line': next_index + 1, 'raw': nxt['text'],
                                'bbox': [round(nxt[k], 2) for k in ('x0', 'top', 'x1', 'bottom')]}
                    add('Url', value + continuation, 'review', 'ambiguous_wrapped_url', occurrences=[dict(occurrence), next_occ])
        standalone = ''.join(masked)
        for match in HASH.finditer(standalone):
            value = match.group().lower()
            algorithm = {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}[len(value)]
            add('StixFile', value, 'candidate' if len(value) == 64 else 'unsupported',
                None if len(value) == 64 else 'unsupported_hash_algorithm', algorithm)
        for match in IP.finditer(standalone):
            try:
                address = ipaddress.ip_address(match.group())
            except ValueError:
                continue
            add('IPv4-Addr' if address.version == 4 else 'IPv6-Addr', str(address))
        for match in DOMAIN.finditer(''.join(masked)):
            value = match.group().lower()
            if value.rsplit('.', 1)[-1] not in FILE_SUFFIXES:
                add('Domain-Name', value)
        if following:
            next_index, nxt = following
            a, b = raw.strip(), nxt['text'].strip()
            if (re.fullmatch(r'[a-fA-F0-9]{16,63}', a) and re.fullmatch(r'[a-fA-F0-9]{1,63}', b)
                    and len(a + b) in {32, 40, 64} and 0 <= nxt['top'] - line['bottom'] <= 8
                    and abs(nxt['x0'] - line['x0']) < 20):
                next_occ = {**occurrence, 'line': next_index + 1, 'raw': nxt['text'],
                            'bbox': [round(nxt[k], 2) for k in ('x0', 'top', 'x1', 'bottom')]}
                add('StixFile', (a + b).lower(), 'review', 'ambiguous_wrapped_hash',
                    {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}[len(a + b)], [dict(occurrence), next_occ])
    return _merge(records)


def build_ledger(paths, exclusions=()):
    exclusions = {_exclusion(v) for v in exclusions}
    files, records = [], []
    for path in paths:
        path = Path(path).resolve()
        info = {'path': str(path), 'sha256': None, 'pages': 0, 'text_pages': 0, 'warnings': [], 'error': None}
        files.append(info)
        try:
            info['sha256'] = sha256(path.read_bytes()).hexdigest()
            import pdfplumber
            with pdfplumber.open(path) as pdf:
                info['pages'] = len(pdf.pages)
                for number, page in enumerate(pdf.pages, 1):
                    lines = coordinate_lines(page.extract_words(x_tolerance=3, y_tolerance=3))
                    if lines:
                        info['text_pages'] += 1
                    else:
                        info['warnings'].append({'page': number, 'reason': 'no_extractable_text_no_ocr'})
                    records.extend(extract_lines(lines, str(path), number, exclusions))
                    page.close()
        except ImportError:
            info['error'] = 'PDF dependency unavailable; install opencti-mcp[pdf]'
        except Exception as exc:
            info['error'] = f'{type(exc).__name__}: {exc}'
    records = _merge(records)
    return {'schema_version': 1, 'files': files, 'indicators': records, 'exclusions': sorted(exclusions),
            'summary': {'files': len(files), 'files_failed': sum(bool(f['error']) for f in files),
                        'unique_indicators': len(records), 'by_status': dict(Counter(r['status'] for r in records)),
                        'occurrences': sum(len(r['occurrences']) for r in records)}, 'limits': LIMITS}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='+', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--exclude', action='append', default=[])
    parser.add_argument('--exclusion-file', type=Path, help='UTF-8 exact domain/IP values, one per line; # comments and blank lines ignored')
    args = parser.parse_args(argv)
    exclusions = list(args.exclude)
    if args.exclusion_file:
        exclusions.extend(line.strip() for line in args.exclusion_file.read_text(encoding='utf-8-sig').splitlines()
                          if line.strip() and not line.lstrip().startswith('#'))
    if args.output.resolve() in [path.resolve() for path in args.files]:
        parser.error('Output must not overwrite an input PDF')
    result = build_ledger(args.files, exclusions)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(result['summary'], ensure_ascii=False))
    return 1 if result['summary']['files_failed'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
