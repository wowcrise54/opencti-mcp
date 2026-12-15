from opencti_mcp.extract_ioc_ledger import extract_lines, build_ledger, main


def line(text, top=10):
    return {'text': text, 'x0': 10, 'top': top, 'x1': 500, 'bottom': top + 10}


def test_normalization_dedup_provenance_and_exact_exclusion():
    records = extract_lines([
        line('Индикаторы компрометации'),
        line('Evil[.]example evil.example 192.0.2.1 192.0.2.10', 30),
        line('hxxps://evil[.]example/path', 50),
    ], 'report.pdf', 2, {'evil.example', '192.0.2.1'})
    indexed = {(r['observable_type'], r['value']): r for r in records}
    assert indexed['Domain-Name', 'evil.example']['status'] == 'excluded'
    assert len(indexed['Domain-Name', 'evil.example']['occurrences']) == 2
    assert indexed['IPv4-Addr', '192.0.2.1']['status'] == 'excluded'
    assert indexed['IPv4-Addr', '192.0.2.10']['status'] == 'candidate'
    url = indexed['Url', 'https://evil.example/path']
    assert url['status'] == 'candidate'
    assert url['occurrences'][0]['page'] == 2
    assert url['occurrences'][0]['section'] == 'Индикаторы компрометации'
    assert url['occurrences'][0]['bbox'] == [10, 50, 500, 60]


def test_hashes_unsupported_algorithms_and_wrapped_review():
    records = extract_lines([
        line('a' * 64), line('b' * 40, 30), line('c' * 32, 50),
        line('d' * 40, 70), line('e' * 24, 82),
        line('hxxps://bad[.]example/long', 110), line('continuation', 122),
    ], 'report.pdf', 1, set())
    indexed = {r['value']: r for r in records}
    assert indexed['a' * 64]['hash_algorithm'] == 'SHA-256'
    assert indexed['b' * 40]['status'] == 'unsupported'
    assert indexed['c' * 32]['status'] == 'unsupported'
    assert indexed['d' * 40 + 'e' * 24]['status'] == 'review'
    assert indexed['https://bad.example/longcontinuation']['status'] == 'review'
    assert indexed['https://bad.example/long']['status'] == 'review'


def test_no_partial_matches_for_email_filenames_or_invalid_ipv4():
    records = extract_lines([line('user@example.org payload.exe 1.lnk 999.1.1.1 2001:db8::1')], 'x', 1, set())
    assert [(r['observable_type'], r['value']) for r in records] == [('IPv6-Addr', '2001:db8::1')]


def test_terminal_periods_are_punctuation_but_internal_dots_are_not():
    records = extract_lines([
        line('192[.]0[.]2[.]1.'),
        line('198[.]51[.]100[.]2. Следующая строка', 30),
        line('Example[.]test.', 50),
        line('host[.]example[.]test. Конец', 70),
        line('192.0.2.3.4 192.0.2.5.local 198.51.100.3:8080', 90),
        line('user@example.test. file.example.test-1 tail.example..invalid', 110),
    ], 'report.pdf', 1, {'example.test'})
    assert {(r['observable_type'], r['value'], r['status']) for r in records} == {
        ('IPv4-Addr', '192.0.2.1', 'candidate'),
        ('IPv4-Addr', '198.51.100.2', 'candidate'),
        ('Domain-Name', 'example.test', 'excluded'),
        ('Domain-Name', 'host.example.test', 'candidate'),
        ('Domain-Name', '192.0.2.5.local', 'candidate'),
    }


def test_cli_missing_input_records_failure(tmp_path):
    output = tmp_path / 'ledger.json'
    assert main([str(tmp_path / 'missing.pdf'), '--output', str(output)]) == 1
    import json
    data = json.loads(output.read_text(encoding='utf-8'))
    assert data['files'][0]['error']
    assert data['summary']['files_failed'] == 1

def test_wrapped_url_with_closing_punctuation_is_not_trusted_as_partial():
    records = extract_lines([line('See https://example.org/vse-'),
                             line('dokumenty/report).', 22)], 'x', 1, set())
    values = {r['value']: r['status'] for r in records}
    assert values['https://example.org/vse-'] == 'review'
    assert values['https://example.org/vse-dokumenty/report'] == 'review'

def test_real_pdf_text_and_blank_page_coverage(tmp_path):
    import pytest
    pytest.importorskip('pdfplumber')
    # Minimal two-page PDF: text page and blank page, no PDF writer dependency.
    objects = [
        b'<< /Type /Catalog /Pages 2 0 R >>',
        b'<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        b'<< /Length 53 >>\nstream\nBT /F1 12 Tf 50 700 Td (evil.example 192.0.2.1) Tj ET\nendstream',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>',
    ]
    data = b'%PDF-1.4\n'
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data += str(i).encode() + b' 0 obj\n' + obj + b'\nendobj\n'
    xref = len(data)
    data += b'xref\n0 7\n0000000000 65535 f \n'
    data += b''.join(f'{o:010d} 00000 n \n'.encode() for o in offsets)
    data += f'trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF'.encode()
    pdf = tmp_path / 'fixture.pdf'
    pdf.write_bytes(data)
    ledger = build_ledger([pdf])
    assert ledger['files'][0]['error'] is None
    assert ledger['files'][0]['pages'] == 2
    assert ledger['files'][0]['text_pages'] == 1
    assert ledger['files'][0]['warnings'] == [{'page': 2, 'reason': 'no_extractable_text_no_ocr'}]
    assert {r['value'] for r in ledger['indicators']} == {'evil.example', '192.0.2.1'}
    assert ledger['indicators'][0]['occurrences'][0]['bbox'][0] == 50

def test_invalid_hash_lengths_do_not_crash_or_emit_partial_hash():
    records = extract_lines([line('a' * 56)], 'x', 1, set())
    assert records == []


def test_expanded_ipv6_exclusion_matches_canonical_address(tmp_path):
    # Exclusion normalization is part of the public ledger boundary.
    data = build_ledger([], {'2001:0db8:0:0:0:0:0:1', 'EVIL[.]EXAMPLE'})
    assert data['exclusions'] == ['2001:db8::1', 'evil.example']

def test_url_embedded_hash_and_ip_are_not_separate_observables():
    value = 'a' * 64
    records = extract_lines([line(f'https://192.0.2.1/{value}'),
                             line('192.0.2.1', 40)], 'x', 1, set())
    assert {(r['observable_type'], r['value']) for r in records} == {
        ('Url', f'https://192.0.2.1/{value}'), ('IPv4-Addr', '192.0.2.1')}
    ip = next(r for r in records if r['observable_type'] == 'IPv4-Addr')
    assert len(ip['occurrences']) == 1


def test_coordinate_lines_preserve_table_column_separation():
    from opencti_mcp.extract_ioc_ledger import coordinate_lines
    words = [dict(text='a' * 32, x0=10, x1=160, top=10, bottom=20),
             dict(text='b' * 32, x0=300, x1=450, top=10, bottom=20),
             dict(text='next', x0=10, x1=40, top=30, bottom=40)]
    lines = coordinate_lines(words)
    assert [r['text'] for r in lines] == ['a' * 32, 'b' * 32, 'next']
    records = extract_lines(lines, 'x', 1, set())
    assert {r['value'] for r in records} == {'a' * 32, 'b' * 32}

def test_wrapped_hash_looks_past_other_table_column():
    lines = [dict(text='a' * 40, x0=10, x1=160, top=10, bottom=20),
             dict(text='b' * 32, x0=300, x1=450, top=10, bottom=20),
             dict(text='c' * 24, x0=10, x1=130, top=22, bottom=32)]
    records = extract_lines(lines, 'x', 1, set())
    wrapped = next(r for r in records if r['value'] == 'a' * 40 + 'c' * 24)
    assert wrapped['status'] == 'review'
    assert [o['line'] for o in wrapped['occurrences']] == [1, 3]


def test_trailing_dot_in_exclusions_normalizes():
    assert build_ledger([], ['evil.example.'])['exclusions'] == ['evil.example']


def test_schemeless_urls_preserve_scope_without_emitting_host_or_hash():
    digest = 'a' * 64
    records = extract_lines([
        line(f'youtu[.]be/AbC?x=Y example[.]test:8080/{digest} 192[.]0[.]2[.]1/path'),
        line('example[.]test', 40),
        line('see hxxps://example[.]test/Case?Q=X', 60),
    ], 'report.pdf', 18, {'example.test'})
    indexed = {(r['observable_type'], r['value']): r for r in records}
    expected = {'youtu.be/AbC?x=Y', f'example.test:8080/{digest}', '192.0.2.1/path'}
    for value in expected:
        assert indexed['Url', value]['status'] == 'review'
        assert 'missing_url_scheme' in indexed['Url', value]['reasons']
    assert indexed['Url', 'https://example.test/Case?Q=X']['status'] == 'candidate'
    assert indexed['Domain-Name', 'example.test']['status'] == 'excluded'
    assert len(indexed['Domain-Name', 'example.test']['occurrences']) == 1
    assert len(records) == 5


def test_hash_inside_cloud_hostname_is_not_file_ioc():
    host = 'pub-' + 'a' * 32 + '.r2.dev'
    records = extract_lines([line(host)], 'report.pdf', 5, set())
    assert [(r['observable_type'], r['value']) for r in records] == [('Domain-Name', host)]


def test_partition_detects_omitted_appendix_and_counts_mixed_occurrences():
    from opencti_mcp.extract_ioc_ledger import candidate_id, validate_partition
    first = extract_lines([line('main.example')], 'report.pdf', 1, set())[0]
    appendix = extract_lines([line('appendix.example')], 'report.pdf', 2, set())[0]
    mixed = extract_lines([line('main.example')], 'report.pdf', 2, set())[0]
    first['occurrences'].extend(mixed['occurrences'])
    ledger = {'files': [{'path': 'report.pdf', 'pages': 3, 'error': None}], 'indicators': [first, appendix]}
    entries = [{'candidate_id': candidate_id(first), 'decision': 'stage', 'reason': 'source-listed'}]
    result = validate_partition(ledger, entries)
    assert not result['ready'] and result['staging_candidates'] == []
    assert result['page_coverage'][1]['unaccounted'] == 1
    entries.append({'candidate_id': candidate_id(appendix), 'decision': 'review', 'reason': 'unverified appendix'})
    result = validate_partition(ledger, entries)
    assert result['ready'] and len(result['staging_candidates']) == 1
    assert result['page_coverage'][1]['by_decision'] == {'stage': 1, 'review': 1}
    assert result['page_coverage'][2]['unique_candidates'] == 0


def test_partition_cannot_stage_unresolved_or_duplicate_candidates():
    from opencti_mcp.extract_ioc_ledger import candidate_id, validate_partition
    record = extract_lines([line('example.test/path')], 'report.pdf', 1, set())[0]
    ledger = {'files': [], 'indicators': [record]}
    entry = {'candidate_id': candidate_id(record), 'decision': 'stage', 'reason': 'wrong'}
    assert not validate_partition(ledger, [entry])['ready']
    entry['decision'] = 'review'
    assert not validate_partition(ledger, [entry, entry])['ready']
