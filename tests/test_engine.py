"""Ported v3 fixtures; mocks now target the owning module."""
import core.image_reader as mod_core_image_reader
import core.mft as mod_core_mft
import core.usn as mod_core_usn
import core.utils as mod_core_utils
import main as mod_main
import reporting as mod_reporting
import usb.correlation as mod_usb_correlation
import usb.registry as mod_usb_registry
import usb.reporting as mod_usb_reporting
import usb.shortcuts as mod_usb_shortcuts
import importlib.util
from pathlib import Path
import struct
import unittest
from types import SimpleNamespace as N
T = 134000000000000000

def usn(name, ref=281474976710673, parent=281474976710661, number=80, reason=4096, timestamp=T, version=2):
    encoded = name.encode('utf-16-le')
    minimum = 60 if version == 2 else 76
    size = (minimum + len(encoded) + 7) // 8 * 8
    data = bytearray(size)
    struct.pack_into('<IHH', data, 0, size, version, 0)
    if version == 2:
        struct.pack_into('<QQ', data, 8, ref, parent)
    else:
        data[8:24] = ref.to_bytes(16, 'little')
        data[24:40] = parent.to_bytes(16, 'little')
    struct.pack_into('<qQIIIIHH', data, minimum - 36, number, timestamp, reason, 0, 0, 0, len(encoded), minimum)
    data[minimum:minimum + len(encoded)] = encoded
    return bytes(data)

def attr(kind, value):
    size = (24 + len(value) + 7) // 8 * 8
    data = bytearray(size)
    struct.pack_into('<II', data, 0, kind, size)
    struct.pack_into('<IH', data, 16, len(value), 24)
    data[24:24 + len(value)] = value
    return data

def mft(name='TEST.txt', parent=1 << 48 | 5, sequence=3):
    si = attr(16, struct.pack('<QQQQ', T, T, T, T))
    fname = bytearray(66 + len(name.encode('utf-16-le')))
    struct.pack_into('<Q', fname, 0, parent)
    struct.pack_into('<QQQQ', fname, 8, T, T, T, T)
    fname[64:66] = bytes([len(name), 1])
    fname[66:] = name.encode('utf-16-le')
    attributes = si + attr(48, fname) + attr(128, b'hello') + b'\xff' * 4
    data = bytearray(1024)
    data[:4] = b'FILE'
    struct.pack_into('<HH', data, 4, 48, 3)
    struct.pack_into('<HHHH', data, 16, sequence, 1, 56, 1)
    struct.pack_into('<I', data, 24, 56 + len(attributes))
    data[56:56 + len(attributes)] = attributes
    data[48:50] = b'ZZ'
    data[50:52], data[52:54] = (data[510:512], data[1022:1024])
    data[510:512] = data[1022:1024] = b'ZZ'
    return bytes(data)

class Tests(unittest.TestCase):

    def test_mft_names_sizes_times(self):
        rec = mod_core_mft.parse_mft_record(mft(), 17)
        self.assertEqual(rec['size'], 5)
        self.assertEqual(rec['names'][0]['name'], 'TEST.txt')
        self.assertEqual(rec['sequence'], 3)
        self.assertEqual(rec['si_times']['created'], mod_core_utils.filetime(T))

    def test_mft_corrupt_fixup_rejected(self):
        raw = bytearray(mft())
        raw[510] = 0
        self.assertIsNone(mod_core_mft.parse_mft_record(raw, 17))

    def test_mft_corrupt_attribute_rejected(self):
        raw = bytearray(mft())
        struct.pack_into('<I', raw, 60, 65535)
        self.assertIsNone(mod_core_mft.parse_mft_record(raw, 17))

    def test_path_normalization_and_candidates(self):
        rec = mod_core_mft.parse_mft_record(mft(), 17)
        v = {'records': {17: rec}, 'path_index': {'/users/sam/downloads/test.txt': [17]}}
        hits, mode = mod_core_mft.find_records(v, 'C:\\Users\\Sam\\Downloads\\TEST.txt')
        self.assertEqual(mode, 'exact path')
        self.assertEqual(len(hits), 1)
        self.assertIn('candidates', mod_core_mft.find_records(v, '/elsewhere/TEST.txt')[1])

    def test_parent_sequence_checked(self):
        rec = mod_core_mft.parse_mft_record(mft(), 17)
        self.assertEqual(mod_core_mft.mft_path({5: {'inode': 5, 'sequence': 1}}, rec, rec['names'][0]), '/TEST.txt')
        self.assertIn('unresolved', mod_core_mft.mft_path({5: {'inode': 5, 'sequence': 2}}, rec, rec['names'][0]))

    def test_v2_and_v3(self):
        for v in (2, 3):
            ref = (1 << 90) + 7 if v == 3 else (5 << 48) + 7
            record = mod_core_usn.parse_usn_record(usn('文書.txt', ref=ref, version=v))
            self.assertEqual(record['reference'], str(ref))
            self.assertEqual(record['filename'], '文書.txt')

    def test_rename_and_reuse(self):
        old = mod_core_usn.parse_usn_record(usn('old.txt', number=80))
        new = mod_core_usn.parse_usn_record(usn('new.txt', number=160, reason=8192))
        self.assertEqual(mod_core_usn.pair_renames([new, old])[0]['new_name'], 'new.txt')
        new['reference'] = str(int(new['reference']) + (1 << 48))
        self.assertFalse(mod_core_usn.pair_renames([old, new]))

    def test_missing_and_ambiguous_pairs(self):
        old = mod_core_usn.parse_usn_record(usn('a', number=80))
        old2 = mod_core_usn.parse_usn_record(usn('b', number=160))
        new = mod_core_usn.parse_usn_record(usn('c', number=240, reason=8192))
        self.assertFalse(mod_core_usn.pair_renames([new]))
        self.assertFalse(mod_core_usn.pair_renames([old, old2, new]))
        new['timestamp_utc'] = mod_core_utils.filetime(T + 110000000)
        self.assertFalse(mod_core_usn.pair_renames([old, new]))

    def test_chunk_boundary_and_zeros(self):
        saved = mod_core_usn.CHUNK
        mod_core_usn.CHUNK = 64
        try:
            data = bytes(56) + usn('old.txt') + usn('new.txt', number=160, reason=8192) + bytes(80)
            stats = mod_core_usn.Counter()
            results = list(mod_core_usn.iter_usn_records(lambda p, n: data[p:p + n], len(data), stats))
            self.assertEqual([r['filename'] for r in results], ['old.txt', 'new.txt'])
            self.assertEqual(results[0]['stream_offset'], 56)
        finally:
            mod_core_usn.CHUNK = saved

    def test_two_pass_historical_search(self):
        data = usn('first.txt', number=80) + usn('TEST.txt', number=160, reason=8192)
        saved = mod_core_usn.usn_stream
        mod_core_usn.usn_stream = lambda v: (lambda p, n: data[p:p + n], len(data), [(0, len(data))])
        try:
            result = mod_core_usn.collect_history({'warnings': []}, 'TEST.txt', [])
            self.assertEqual(len(result['events']), 2)
            self.assertEqual(result['renames'][0]['old_name'], 'first.txt')
        finally:
            mod_core_usn.usn_stream = saved

    def test_short_journal_read_reports_failure(self):
        saved = mod_core_usn.usn_stream
        mod_core_usn.usn_stream = lambda v: (lambda p, n: b'', 80, [(0, 80)])
        v = {'warnings': []}
        try:
            self.assertEqual(mod_core_usn.collect_history(v, 'TEST.txt', [])['status'], 'unavailable')
            self.assertTrue(v['warnings'])
        finally:
            mod_core_usn.usn_stream = saved

    def test_limited_journal_is_flagged(self):
        data = usn('other.txt') + usn('TEST.txt', number=160, reason=8192)
        saved = mod_core_usn.usn_stream
        mod_core_usn.usn_stream = lambda v: (lambda p, n: data[p:p + n], len(data), [(0, len(data))])
        v = {'warnings': []}
        try:
            history = mod_core_usn.collect_history(v, 'TEST.txt', [], max_bytes=88)
            self.assertTrue(any(('limited' in w for w in v['warnings'])))
            self.assertEqual(history['status'], 'parsed')
        finally:
            mod_core_usn.usn_stream = saved

    def test_named_stream_attribute_and_sparse_ranges(self):
        saved = mod_core_usn.pytsk3
        calls = []

        class A:
            info = N(type=128, id=7, name=b'$J', size=8192)

            def __iter__(self):
                return iter([N(flags=1, offset=0, len=1), N(flags=0, offset=1, len=1)])

        class F:

            def __iter__(self):
                return iter([A()])

            def read_random(self, p, n, **kw):
                calls.append(kw)
                return bytes(n)
        mod_core_usn.pytsk3 = N(TSK_FS_ATTR_RUN_FLAG_SPARSE=1)
        v = {'path_index': {'/$extend/$usnjrnl': [20]}, 'records': {20: {'allocated': True}}, 'fs': N(open_meta=lambda **kw: F(), info=N(block_size=4096))}
        try:
            read, size, ranges = mod_core_usn.usn_stream(v)
            self.assertEqual(ranges, [(4096, 8192)])
            read(4096, 8)
            self.assertEqual(calls, [{'type': 128, 'id': 7}])
        finally:
            mod_core_usn.pytsk3 = saved

    def test_unknown_version_counted(self):
        data = struct.pack('<IHH', 8, 4, 0)
        stats = mod_core_usn.Counter()
        self.assertEqual(list(mod_core_usn.iter_usn_records(lambda p, n: data[p:p + n], len(data), stats)), [])
        self.assertEqual(stats['unsupported_version_records'], 1)

    def test_cli_evidence_overwrite_rejected(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            mod_main.main(['same.dd', 'TEST.txt', '--json', 'same.dd'])
        self.assertEqual(caught.exception.code, 2)

    def test_usb_filetime_and_active_controlset(self):
        instance = N(name='SERIAL', header=N(last_modified=T), get_value=lambda n: 'USB' if n == 'FriendlyName' else None)
        root = N(iter_subkeys=lambda: [N(name='Disk&Ven_Test', iter_subkeys=lambda: [instance])])
        keys = {'\\Select': N(get_value=lambda n: 3), '\\ControlSet003\\Enum\\USBSTOR': root, '\\MountedDevices': N(iter_values=lambda **kw: iter([N(name='drive', value=b'abc'), N(name='volume', value=b'abc')]))}
        hive = N(root=N(iter_subkeys=lambda: [N(name='ControlSet003')]), get_key=lambda path: keys[path])
        parsed = mod_usb_registry.parse_usb_registry(hive, [])
        self.assertTrue(parsed['devices'][0]['active'])
        self.assertEqual(parsed['devices'][0]['key_last_write_utc'], mod_core_utils.filetime(T))
        self.assertEqual(parsed['mounted_devices'][0]['same_identifier_names'], ['volume'])

    def test_partition_discovery_skips_unallocated(self):
        saved = mod_core_image_reader.pytsk3
        calls = []

        def fs(img, offset):
            calls.append(offset)
            if offset == 0:
                raise OSError('not a volume')
            return N(info=N(ftype=1 if offset == 200 * 512 else 2))

        class Table:
            info = N(block_size=512)

            def __iter__(self):
                return iter([N(flags=1, start=100, desc=b'FAT'), N(flags=1, start=200, desc=b'NTFS'), N(flags=2, start=300, desc=b'free')])
        mod_core_image_reader.pytsk3 = N(Img_Info=lambda p: object(), Volume_Info=lambda img: Table(), FS_Info=fs, TSK_VS_PART_FLAG_ALLOC=1, TSK_FS_TYPE_NTFS=1)
        try:
            volumes = mod_core_image_reader.discover_volumes('image.dd')
            self.assertEqual([v['ntfs'] for v in volumes], [False, True])
            self.assertNotIn(300 * 512, calls)
        finally:
            mod_core_image_reader.pytsk3 = saved

class ShortcutTests(unittest.TestCase):

    def test_usb_identity_exact_and_no_serial_guess(self):
        self.assertEqual(mod_usb_correlation.device_identity('\\??\\USBSTOR#Disk&Ven_SanDisk#123&0#{guid}'), ('disk&ven_sandisk', '123&0'))
        self.assertIsNone(mod_usb_correlation.device_identity('123'))

    def test_mapping_bytes_and_mountpoint_guid(self):
        guid = '{01234567-89ab-cdef-0123-456789abcdef}'
        usb = {'mounted_devices': [{'name': '\\DosDevices\\E:', 'binary_hex': 'aa', 'decoded_text': '\\??\\USBSTOR#Disk#123&0#{guid}'}, {'name': '\\??\\Volume' + guid, 'binary_hex': 'aa', 'decoded_text': None}], 'devices': [{'device_class': 'Disk', 'instance_id': '123&0'}, {'device_class': 'Disk', 'instance_id': '123'}]}
        linked = mod_usb_correlation.link_device_registry(usb, {'entries': [{'mount_name': guid, 'profile': 'Sam'}]})[0]
        self.assertEqual(linked['drive_letters'], ['E:'])
        self.assertEqual(len(linked['device_matches']), 1)
        self.assertEqual(linked['user_mountpoints'][0]['profile'], 'Sam')

    def test_unresolved_binary_never_becomes_device_serial(self):
        usb = {'mounted_devices': [{'name': '\\DosDevices\\E:', 'binary_hex': '1234', 'decoded_text': None}], 'devices': [{'device_class': 'Disk', 'instance_id': '1234'}]}
        self.assertEqual(mod_usb_correlation.link_device_registry(usb, {})[0]['device_matches'], [])

    def test_unicode_and_no_duplicate_suffix(self):
        parsed = {'link_info': {'local_base_path': 'bad', 'local_base_path_unicode': 'E:\\文書.txt', 'common_path_suffix': '文書.txt'}}
        self.assertEqual(mod_usb_shortcuts.shortcut_paths(parsed)[0]['path'], 'E:\\文書.txt')
        self.assertEqual(mod_usb_shortcuts.shortcut_paths({'link_info': {'local_base_path': 'E:\\', 'common_path_suffix': 'file.txt'}})[0]['path'], 'E:\\file.txt')

    def test_no_arguments_used_as_target(self):
        self.assertEqual(mod_usb_shortcuts.shortcut_paths({'data': {'command_line_arguments': 'E:\\TEST.txt'}}), [])

    def test_unrelated_history_not_used(self):
        rec = mod_core_mft.parse_mft_record(mft(), 17)
        history = {'events': [{'reference': 'unrelated', 'filename': 'unrelated.txt'}, {'reference': rec['reference'], 'filename': 'old.txt'}]}
        names = mod_usb_shortcuts.file_name_groups([rec], history, 'TEST.txt')[0]['names']
        self.assertIn('old.txt', names)
        self.assertNotIn('unrelated.txt', names)

    def test_metadata_mismatch_preserved(self):
        rec = mod_core_mft.parse_mft_record(mft(), 17)
        self.assertFalse(mod_usb_shortcuts.compare_shortcut_metadata({'file_size': 9}, rec)['size_matches_low_32_bits'])
        self.assertIsNone(mod_usb_shortcuts.compare_shortcut_metadata({}, rec)['modified_within_2_seconds'])

    def test_real_lnkparse_library_scan(self):
        self.assertIsNotNone(mod_usb_shortcuts.LnkFile, 'Install LnkParse3 for this integration fixture')
        name = b'E:\\[Setup].txt\x00'
        volume = struct.pack('<IIII', 20, 2, 305419896, 16) + b'USB\x00'
        linkinfo = struct.pack('<IIIIIII', 28 + len(volume) + len(name) + 1, 28, 1, 28, 28 + len(volume), 0, 28 + len(volume) + len(name)) + volume + name + b'\x00'
        header = bytearray(76)
        struct.pack_into('<I', header, 0, 76)
        header[4:20] = bytes.fromhex('0114020000000000c000000000000046')
        struct.pack_into('<I', header, 20, 2)
        struct.pack_into('<QQQ', header, 28, T, T, T)
        struct.pack_into('<I', header, 52, 5)
        data = bytes(header) + linkinfo + bytes(4)
        rec = mod_core_mft.parse_mft_record(mft(), 17)
        volume = {'paths': {10: ['/Users/Sam/recent/anything.lnk']}, 'records': {10: {'allocated': True}}, 'warnings': [], 'fs': N(open_meta=lambda **kw: N(info=N(meta=N(size=len(data))), read_random=lambda p, n: data[p:p + n]))}
        history = {'events': [{'reference': rec['reference'], 'filename': '[Setup].txt'}]}
        result = mod_usb_shortcuts.scan_shortcuts(volume, [rec], history, 'TEST.txt', [])
        self.assertEqual(result['status'], 'parsed', result)
        self.assertEqual(result['hits'][0]['target_path'], 'E:\\[Setup].txt')
        self.assertTrue(result['hits'][0]['removable_in_shortcut'])
        self.assertEqual(result['hits'][0]['target_size'], 5)

    def test_missing_lnk_dependency_is_explicit(self):
        saved = mod_usb_shortcuts.LnkFile
        mod_usb_shortcuts.LnkFile = None
        try:
            state = {'warnings': []}
            self.assertEqual(mod_usb_shortcuts.scan_shortcuts(state, [], {}, 'x', [])['status'], 'unavailable')
            self.assertTrue(state['warnings'])
        finally:
            mod_usb_shortcuts.LnkFile = saved

    def test_all_functions_have_explanatory_comments(self):
        import ast
        root = Path(__file__).resolve().parents[1]
        for path in root.rglob('*.py'):
            if 'tests' in path.relative_to(root).parts:
                continue
            source = path.read_text(encoding='utf-8')
            lines = source.splitlines()
            for node in ast.walk(ast.parse(source)):
                self.assertNotIsInstance(node, ast.ClassDef)
                if isinstance(node, ast.FunctionDef):
                    count = sum(line.lstrip().startswith('#') for line in lines[node.lineno:node.end_lineno])
                    self.assertGreaterEqual(count, 2, f'{path.name}: {node.name}')
