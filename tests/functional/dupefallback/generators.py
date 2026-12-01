"""Deterministic container generators for the DupeArticleFallback harness.

Every generator writes STORE/COPY-mode framing around opaque payload bytes -
byte-exactly what the C++ mappers parse (see daemon/postprocess/ContentMap.cpp).

The zip_deflated/seven_zip_lzma*/HAVE_7Z group below is the exception: those
build REAL compressed (and, for the encrypted variant, header-encrypted)
archives by shelling out to a local 7z binary - genuine compression that
ContentMap's BuildZipMap/BuildSevenZipMap refuse to map (Method != 0 / a
non-Copy coder), which is exactly what forces the M4 decompression-donor
path (option DupeStreamDecompress) instead of the M2 byte-copy path.
"""
import hashlib
import io
import os
import shutil
import stat
import struct
import zlib
import subprocess
import zipfile

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def _find_7z():
    """Locate a real 7z/7za/7zr binary on PATH. Its path is also fed to the
    daemon's SevenZipCmd option (see harness.py's SCENARIO_OPTIONS) so
    Unpack::MakeExtractor can shell out to the SAME binary that built these
    fixtures to extract them back out."""
    for name in ('7z', '7za', '7zr', '7zz'):
        path = shutil.which(name)
        if path:
            return path
    return None


SEVENZIP_PATH = _find_7z()
HAVE_7Z = SEVENZIP_PATH is not None

# unrar the same way: the daemon's UnrarCmd gets this path (harness.py's
# UNRAR_CMD), and a scenario that needs it is skipped where there is none
UNRAR_PATH = shutil.which('unrar')
HAVE_UNRAR = UNRAR_PATH is not None

# the rar binary (RARLAB) builds real RAR5 archives with encrypted headers;
# a scenario that needs one is skipped where there is none
RAR_PATH = shutil.which('rar')
HAVE_RAR = RAR_PATH is not None


def _rar3_block(head):
    """Fill in a RAR3 header CRC: low 16 bits of CRC32 over the header from HEAD_TYPE on."""
    import zlib
    return struct.pack('<H', zlib.crc32(head[2:]) & 0xffff) + head[2:]


_RAR3_DOS_TIME = 0x5a6b2c21


def rar3_store_volumes(inner_name, data, volume_size, method=0x30):
    """Split ``data`` into RAR3 store-mode volumes (MAIN + FILE + ENDARC) with real header
    and file CRCs: non-final parts carry the CRC of their own bytes, the final part the CRC of
    the whole file, as WinRAR writes them.

    ``method`` lets a scenario forge a "compressed" archive (framing says
    0x33) around opaque bytes without any real compressor."""
    import zlib
    full_crc = zlib.crc32(data) & 0xffffffff

    def file_block(chunk, split_before, split_after):
        flags = 0x8000 | (0x01 if split_before else 0) | (0x02 if split_after else 0)
        name = inner_name.encode()
        crc = full_crc if not split_after else (zlib.crc32(chunk) & 0xffffffff)
        head = struct.pack('<HBHH', 0, 0x74, flags, 32 + len(name))
        head += struct.pack('<II', len(chunk), len(data))    # pack, unp
        head += b'\x00'                                      # host os
        head += struct.pack('<I', crc)                       # file crc
        head += struct.pack('<I', _RAR3_DOS_TIME)            # ftime
        head += bytes([29, method])                          # unp ver, method
        head += struct.pack('<H', len(name))
        head += struct.pack('<I', 0x20)                      # attributes
        head += name
        return _rar3_block(head) + chunk

    volumes = []
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + volume_size]
        more = pos + volume_size < len(data)
        vol = bytes([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00])
        vol += _rar3_block(struct.pack('<HBHH', 0, 0x73, 0x0011, 13) + b'\x00' * 6)
        vol += file_block(chunk, pos > 0, more)
        vol += _rar3_block(struct.pack('<HBHH', 0, 0x7b, 0x0001 if more else 0, 7))
        volumes.append(vol)
        pos += volume_size
    return volumes


def rar3_lz_payload():
    """A real RAR 2.9 LZ (method 0x33) payload and the bytes it decodes to: the
    RARLAB-made level-3 fixture copied from zipfast (fixtures/rar4-lz-m3.packed)."""
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, 'fixtures', 'rar4-lz-m3.packed'), 'rb') as f:
        packed = f.read()
    gold = b'RAR4 bounded LZ control.\n' * 8000 + bytes(range(256)) * 400
    return packed, gold


def rar3_lz_volumes(names):
    """One RAR3 volume per name, each holding an independent LZ-compressed member
    (the same payload) under that name, with real header and file CRCs."""
    import zlib
    packed, gold = rar3_lz_payload()
    vols = []
    for k, inner in enumerate(names):
        last = k == len(names) - 1
        name = inner.encode()
        main = struct.pack('<HBHH', 0, 0x73, 0x0001 | 0x0010 | (0x0100 if k == 0 else 0), 13) + b'\x00' * 6
        fh = struct.pack('<HBHH', 0, 0x74, 0x8000, 32 + len(name))
        fh += struct.pack('<II', len(packed), len(gold)) + b'\x03'
        fh += struct.pack('<I', zlib.crc32(gold) & 0xffffffff) + struct.pack('<I', _RAR3_DOS_TIME)
        fh += bytes([29, 0x33]) + struct.pack('<H', len(name)) + struct.pack('<I', 0o100644) + name
        end = struct.pack('<HBHH', 0, 0x7b, 0x4000 | (0 if last else 0x0001), 7)
        vols.append(b'Rar!\x1a\x07\x00' + _rar3_block(main) + _rar3_block(fh) + packed + _rar3_block(end))
    return vols, gold


def _derive_rar3_key_iv(password, salt):
    """Pure-Python reproduction of StreamCrypto::DeriveRar3 (rar3 AES-128-CBC
    key schedule): SHA-1 over UTF-16LE password + 8-byte salt, re-fed each of
    0x40000 rounds together with a 3-byte little-endian round counter; the 16
    IV bytes are sampled every rounds/16 rounds from the running digest's last
    byte (via a copy-and-finalize snapshot that does not disturb the running
    hash); the key is the final digest's first 16 bytes, byte-swizzled per
    4-byte group (key[i*4+j] = digest[i*4+3-j]). See rar3_kdf_self_test()
    below for the byte-exact cross-check against the C++ vector."""
    seed = password.encode('utf-16-le') + salt
    h = hashlib.sha1()
    rounds = 0x40000
    step = rounds // 16
    iv = bytearray(16)
    for i in range(rounds):
        h.update(seed)
        h.update(bytes([i & 0xff, (i >> 8) & 0xff, (i >> 16) & 0xff]))
        if i % step == 0:
            iv[i // step] = h.copy().digest()[19]
    digest = h.digest()
    key = bytearray(16)
    for i in range(4):
        for j in range(4):
            key[i * 4 + j] = digest[i * 4 + 3 - j]
    return bytes(key), bytes(iv)


def rar3_kdf_self_test():
    """Cross-check _derive_rar3_key_iv against the pinned real-WinRAR-derived
    vector in tests/postprocess/StreamCrypto.cpp
    (StreamCryptoDeriveRar3VectorTest, password "123"). Raises AssertionError
    if this pure-Python KDF ever drifts from the C++ StreamCrypto::DeriveRar3
    it must match bit-for-bit before any encrypted fixture can be trusted."""
    salt = bytes([0x92, 0x80, 0x37, 0x09, 0x6e, 0x88, 0x92, 0xdb])
    key, iv = _derive_rar3_key_iv("123", salt)
    expect_key = bytes([0x56, 0xb3, 0x08, 0x9b, 0xf3, 0x26, 0x3f, 0xfa,
                        0x21, 0xae, 0x16, 0x43, 0x5e, 0x80, 0x72, 0xf6])
    expect_iv = bytes([0x8c, 0x84, 0x7e, 0xfd, 0x84, 0x80, 0xe0, 0x41,
                       0x95, 0x50, 0xee, 0x18, 0xb6, 0x88, 0x61, 0xff])
    assert key == expect_key, 'rar3 KDF key mismatch: %s != %s' % (key.hex(), expect_key.hex())
    assert iv == expect_iv, 'rar3 KDF iv mismatch: %s != %s' % (iv.hex(), expect_iv.hex())


if HAVE_CRYPTO:
    # fail fast at import time: an encrypted fixture built on a drifted KDF
    # would silently produce volumes that decrypt to garbage everywhere.
    rar3_kdf_self_test()


def rar3_store_volumes_encrypted(inner_name, data, volume_size, password):
    """Split ``data`` into PASSWORD-ENCRYPTED RAR3 store-mode volumes (MAIN +
    FILE + ENDARC), matching what ContentMap.cpp's contiguous cipher-composite
    mapper expects (see BuildRarMap's "anyEncrypted" branch):

    * one AES-128-CBC stream for the WHOLE inner file (key/salt/IV identical
      across every volume - a differing salt would break the cross-volume
      "same key" invariant the mapper enforces);
    * the salt is deterministic from (password, inner_name, volume_size), not
      random, so fixtures are reproducible;
    * every volume's FILE header carries the SALT (0x0400) and PASSWORD
      (0x0004) flags, with the 8-byte salt appended right after the name -
      byte-exactly the layout RarReader.cpp's ReadRar3File expects;
    * PACK_SIZE per volume is the number of ciphertext bytes physically
      stored there. Real WinRAR cuts this contiguous cipher stream at
      ARBITRARY plaintext-byte offsets (proven in M3 Task 3: observed chunk
      sizes 9960/9959/1393 - none a multiple of 16), so non-last volumes here
      carry an UNROUNDED ``volume_size``-byte slice on purpose (pass a
      volume_size that is not itself a multiple of 16 to exercise the
      cross-member block-straddle assembly path the M3 gate lift added).
      Only the LAST volume's slice is padded up to a whole AES block
      (ceil16), since the overall cipher stream can only be truncated at its
      very end - this keeps sum(PACK_SIZE) == ceil16(len(data)) exactly, the
      geometry gate BuildRarMap checks."""
    if not HAVE_CRYPTO:
        raise RuntimeError('cryptography is not installed')

    salt = hashlib.sha1(('rar3-store-salt|%s|%s|%d' %
                         (password, inner_name, volume_size)).encode()).digest()[:8]
    key, iv = _derive_rar3_key_iv(password, salt)

    pad = (-len(data)) % 16
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(data + b'\x00' * pad) + encryptor.finalize()

    import zlib
    full_crc = zlib.crc32(data) & 0xffffffff

    def file_block(cipher_chunk, split_before, split_after):
        flags = (0x8000 | 0x0004 | 0x0400 |
                 (0x01 if split_before else 0) | (0x02 if split_after else 0))
        name = inner_name.encode()
        # Non-final parts carry the CRC of their cipher bytes, the final one the plaintext CRC.
        crc = (zlib.crc32(cipher_chunk) & 0xffffffff) if split_after else full_crc
        head = struct.pack('<HBHH', 0, 0x74, flags, 32 + len(name) + 8)
        head += struct.pack('<II', len(cipher_chunk), len(data))    # pack, unp
        head += b'\x00'                                      # host os
        head += struct.pack('<I', crc)                       # file crc
        head += struct.pack('<I', _RAR3_DOS_TIME)            # ftime
        head += bytes([29, 0x30])                            # unp ver, method (store)
        head += struct.pack('<H', len(name))
        head += struct.pack('<I', 0x20)                      # attributes
        head += name
        head += salt
        return _rar3_block(head) + cipher_chunk

    starts = list(range(0, len(data), volume_size)) or [0]
    volumes = []
    for i, start in enumerate(starts):
        is_last = i == len(starts) - 1
        end = len(ciphertext) if is_last else start + volume_size
        cipher_chunk = ciphertext[start:end]
        vol = bytes([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00])
        vol += _rar3_block(struct.pack('<HBHH', 0, 0x73, 0x0011, 13) + b'\x00' * 6)
        vol += file_block(cipher_chunk, start > 0, not is_last)
        vol += _rar3_block(struct.pack('<HBHH', 0, 0x7b, 0 if is_last else 0x0001, 7))
        volumes.append(vol)
    return volumes


def zip_store(files):
    """A stored (method 0) zip holding ``files`` = [(name, bytes), ...]."""
    import zlib
    out = bytearray()
    local_offsets = []
    for name, data in files:
        local_offsets.append(len(out))
        encoded = name.encode()
        out += struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, 0, 0, 0, 0,
                           zlib.crc32(data) & 0xffffffff, len(data), len(data),
                           len(encoded), 0)
        out += encoded + data
    cd_start = len(out)
    for (name, data), local in zip(files, local_offsets):
        encoded = name.encode()
        out += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, 0, 0, 0, 0,
                           zlib.crc32(data) & 0xffffffff, len(data), len(data),
                           len(encoded), 0, 0, 0, 0, 0, local)
        out += encoded
    cd_size = len(out) - cd_start
    out += struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, len(files), len(files),
                       cd_size, cd_start, 0)
    return bytes(out)


def zip_store_infozip_split(files, volume_size):
    """An Info-ZIP split set of a stored zip holding ``files`` = [(name, bytes), ...],
    as ``zip -s`` writes one: disk 0 starts with the spanning signature, the
    member data is cut every ``volume_size`` bytes (mid-member), and the
    central directory, with each entry's disk and offset in that disk, sits in
    the last volume (the ``.zip``). Returns the volumes' bytes in disk order
    (``.z01``, ``.z02``, ..., then the ``.zip``)."""
    import zlib
    stream = bytearray(b'PK\x07\x08')
    entries = []
    for name, data in files:
        encoded = name.encode()
        crc = zlib.crc32(data) & 0xffffffff
        entries.append((encoded, crc, len(data), len(stream)))
        stream += struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, 0, 0, 0, 0,
                              crc, len(data), len(data), len(encoded), 0)
        stream += encoded + data
    disks = [bytes(stream[i:i + volume_size]) for i in range(0, len(stream), volume_size)]
    last = len(disks) - 1
    central = bytearray()
    for encoded, crc, size, at in entries:
        central += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, 0, 0, 0, 0,
                               crc, size, size, len(encoded), 0, 0, at // volume_size, 0, 0,
                               at % volume_size)
        central += encoded
    cd_at = len(disks[last])
    tail = bytes(central) + struct.pack('<IHHHHIIH', 0x06054b50, last, last, len(files),
                                        len(files), len(central), cd_at, 0)
    disks[last] = disks[last] + tail
    return disks


def _7z_number(value):
    out = bytearray()
    first = 0
    mask = 0x80
    extra = 0
    while extra < 8 and value >= 1 << (7 * (extra + 1)):
        first |= mask
        mask >>= 1
        extra += 1
    if extra < 8:
        first |= value >> (8 * extra)
    out.append(first & 0xff)
    for i in range(extra):
        out.append((value >> (8 * i)) & 0xff)
    return bytes(out)


def seven_zip_copy(files):
    """A 7z archive, Copy coder, one folder per file, plain header."""
    header = bytearray()
    header += b'\x01\x04\x06' + _7z_number(0) + _7z_number(len(files))
    header += b'\x09'
    for _, data in files:
        header += _7z_number(len(data))
    header += b'\x00\x07\x0b' + _7z_number(len(files)) + b'\x00'
    for _ in files:
        header += _7z_number(1) + b'\x01\x00'      # one coder, id size 1, Copy
    header += b'\x0c'
    for _, data in files:
        header += _7z_number(len(data))
    header += b'\x00\x00\x05' + _7z_number(len(files))
    names = bytearray(b'\x00')
    for name, _ in files:
        names += name.encode('utf-16-le') + b'\x00\x00'
    header += b'\x11' + _7z_number(len(names)) + names
    header += b'\x00\x00'
    data_size = sum(len(data) for _, data in files)
    # the start header's and the header's CRCs, as 7-Zip writes them (the files' are left out)
    import zlib
    start = struct.pack('<QQI', data_size, len(header), zlib.crc32(bytes(header)) & 0xffffffff)
    out = bytearray(b'7z\xbc\xaf\x27\x1c\x00\x04')
    out += struct.pack('<I', zlib.crc32(start) & 0xffffffff) + start
    for _, data in files:
        out += data
    out += header
    return bytes(out)


def seven_zip_copy_checked(files):
    """``seven_zip_copy`` with every checksum 7-Zip writes: the start header's,
    the header's and each file's CRC, so a reader that checks them (zipfast)
    extracts it."""
    import zlib
    header = bytearray()
    header += b'\x01\x04\x06' + _7z_number(0) + _7z_number(len(files))
    header += b'\x09'
    for _, data in files:
        header += _7z_number(len(data))
    header += b'\x00\x07\x0b' + _7z_number(len(files)) + b'\x00'
    for _ in files:
        header += _7z_number(1) + b'\x01\x00'      # one coder, id size 1, Copy
    header += b'\x0c'
    for _, data in files:
        header += _7z_number(len(data))
    header += b'\x0a\x01'                          # every folder's CRC
    for _, data in files:
        header += struct.pack('<I', zlib.crc32(data) & 0xffffffff)
    header += b'\x00\x00\x05' + _7z_number(len(files))
    names = bytearray(b'\x00')
    for name, _ in files:
        names += name.encode('utf-16-le') + b'\x00\x00'
    header += b'\x11' + _7z_number(len(names)) + names
    header += b'\x00\x00'
    data_size = sum(len(data) for _, data in files)
    start = struct.pack('<QQI', data_size, len(header), zlib.crc32(bytes(header)) & 0xffffffff)
    out = bytearray(b'7z\xbc\xaf\x27\x1c\x00\x04')
    out += struct.pack('<I', zlib.crc32(start) & 0xffffffff) + start
    for _, data in files:
        out += data
    out += header
    return bytes(out)


def zip_deflated(files):
    """A real DEFLATE-compressed zip holding ``files`` = [(name, bytes), ...]
    (stdlib zipfile.ZIP_DEFLATED - genuine compression, unlike zip_store's
    forged STORE framing above). BuildZipMap rejects any entry whose Method
    != 0 ("compressed zip entry (only stored maps)"), so a donor built with
    this generator can never map through M2 - it exercises the M4
    decompression-donor path exclusively. Deterministic (fixed date_time and
    external attributes; the payload bytes themselves come from the caller's
    own deterministic _payload(size, seed))."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in files:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)
    return buf.getvalue()


def zip_deflated_with_symlink(files, link_name, link_target):
    """A DEFLATE ZIP containing normal files plus one POSIX symlink.

    ``link_target`` is stored as the symlink payload, matching Info-ZIP's
    representation and what 7-Zip restores on POSIX. This fixture is used to
    prove decompression rejects archive links before selecting or repairing an
    inner file.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in files:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            zf.writestr(info, data)

        link = zipfile.ZipInfo(link_name, date_time=(1980, 1, 1, 0, 0, 0))
        link.create_system = 3
        link.compress_type = zipfile.ZIP_STORED
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(link, link_target.encode())
    return buf.getvalue()


def _seven_zip_pack(files, workdir, out_name, extra_args, method='LZMA2'):
    if not HAVE_7Z:
        raise RuntimeError('7z is not installed')
    names = []
    for name, data in files:
        path = os.path.join(workdir, name)
        os.makedirs(os.path.dirname(path) or workdir, exist_ok=True)
        with open(path, 'wb') as f:
            f.write(data)
        names.append(name)
    out = os.path.join(workdir, out_name)
    subprocess.run([SEVENZIP_PATH, 'a', '-bd', '-m0=' + method] + extra_args + [out] + names,
                   cwd=workdir, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(out, 'rb') as f:
        return f.read()


def seven_zip_lzma(files, workdir):
    """A real LZMA2-compressed 7z archive holding ``files`` =
    [(name, bytes), ...], built by shelling out to the local 7z binary (see
    HAVE_7Z/SEVENZIP_PATH). BuildSevenZipMap only maps a Copy-only coder
    ("non-Copy 7z coder (only copy mode maps)"), so this donor can never map
    through M2 - only through the M4 decompression path. ``workdir`` is a
    scratch directory the CALLER creates and removes; raises if 7z is not
    installed (callers must check HAVE_7Z first and SKIP gracefully)."""
    return _seven_zip_pack(files, workdir, 'out.7z', [])


def seven_zip_lzma_encrypted(files, workdir, password):
    """A HEADER-ENCRYPTED LZMA2 7z archive (-mhe=on -p<password>: both file
    names and data are encrypted - real 7z header encryption), holding
    ``files`` = [(name, bytes), ...]. Locks in the POSIX password-quoting fix
    (M4 Task 2, commit 3c3e9130): Unpack::MakePassword's non-Windows branch
    passes -p<password> as ONE raw argv element via fork+execvp (no shell,
    no quote-stripping) - exactly how this generator invokes 7z here, so the
    donor password travels identically on both sides of the fixture."""
    return _seven_zip_pack(files, workdir, 'out_enc.7z',
                            ['-mhe=on', '-p' + password])


def seven_zip_copy_encrypted(files, workdir, password):
    """A stored (Copy) 7z archive with encrypted headers and data
    (-m0=Copy -mhe=on -p<password>), holding ``files`` = [(name, bytes), ...].
    Its packed stream is one AES-256-CBC stream over the file, so with the
    password its content maps without extracting anything."""
    return _seven_zip_pack(files, workdir, 'out_copy_enc.7z',
                            ['-mhe=on', '-p' + password], method='Copy')


def rar5_method_volumes(inner_name, data, volume_size, method, workdir):
    """Plain RAR5 volumes of ``volume_size`` bytes holding ``inner_name`` =
    ``data``, packed with rar's ``-m<method>`` (0 store ... 5 best); returns
    their bytes in order. Callers check HAVE_RAR first; ``workdir`` is a
    scratch directory the caller creates and removes."""
    if not HAVE_RAR:
        raise RuntimeError('rar is not installed')
    with open(os.path.join(workdir, inner_name), 'wb') as f:
        f.write(data)
    subprocess.run([RAR_PATH, 'a', '-idq', '-m%d' % method, '-ma5', '-v%db' % volume_size, 'out.rar',
                    inner_name], cwd=workdir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    vols = [n for n in os.listdir(workdir) if n.startswith('out.part') and n.endswith('.rar')]
    vols.sort(key=lambda n: int(''.join(c for c in n if c.isdigit()) or 0))
    out = []
    for n in vols:
        with open(os.path.join(workdir, n), 'rb') as f:
            out.append(f.read())
    return out


def rar5_store_volumes_hp(inner_name, data, volume_size, password, workdir, extra=()):
    """RAR5 volumes, store mode (-m0), headers and data encrypted
    (-hp<password>), holding ``inner_name`` = ``data`` split into volumes of
    ``volume_size`` bytes; returns their bytes in order. Built by the local
    rar binary (callers check HAVE_RAR first); ``workdir`` is a scratch
    directory the caller creates and removes. With ``password`` None the
    volumes are plain (no encryption). ``extra``: more rar switches."""
    if not HAVE_RAR:
        raise RuntimeError('rar is not installed')
    with open(os.path.join(workdir, inner_name), 'wb') as f:
        f.write(data)
    crypt = [] if password is None else ['-hp' + password]
    subprocess.run([RAR_PATH, 'a', '-idq', '-m0', '-ma5'] + crypt + list(extra) +
                   ['-v%db' % volume_size, 'out.rar', inner_name],
                   cwd=workdir, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    vols = sorted(n for n in os.listdir(workdir) if n.startswith('out.part') and n.endswith('.rar'))
    if not vols and os.path.exists(os.path.join(workdir, 'out.rar')):
        vols = ['out.rar']
    vols.sort(key=lambda n: int(''.join(c for c in n if c.isdigit()) or 0))
    out = []
    for n in vols:
        with open(os.path.join(workdir, n), 'rb') as f:
            out.append(f.read())
    return out


def split_bytes(data, sizes):
    """Split ``data`` at the given prefix sizes; the last piece takes the rest."""
    pieces = []
    pos = 0
    for size in sizes:
        pieces.append(data[pos:pos + size])
        pos += size
    pieces.append(data[pos:])
    return [piece for piece in pieces if piece]


def par2_index(files, slice_size=65536, creator=b'dupefallback harness', pad=200_000, no_desc=()):
    """A par2 index (main, file descriptions, slice checksums, creator; no
    recovery slices) for [(name, data)]: enough for a par-check to verify
    every file byte for byte, and to report a damaged file as unrepairable.
    The creator packet is padded to `pad` bytes: nzbget's direct-rename
    content check misses the par2 signature of a file whose first article
    arrives in one decoded buffer, which a few-KB index would. Files named in
    `no_desc` get no description packet (a damaged index)."""
    creator = creator + b' ' * max(0, pad - len(creator))
    import hashlib as _hashlib
    import struct as _struct
    import zlib as _zlib

    def fid(name, data):
        return _hashlib.md5(_hashlib.md5(data[:16384]).digest() + _struct.pack('<Q', len(data)) +
                            name.encode()).digest()

    ids = sorted(fid(n, d) for n, d in files)
    main = _struct.pack('<QI', slice_size, len(ids)) + b''.join(ids)
    rsid = _hashlib.md5(main).digest()

    def packet(ptype, body):
        body += b'\0' * (-len(body) % 4)
        md5 = _hashlib.md5(rsid + ptype + body).digest()
        return b'PAR2\0PKT' + _struct.pack('<Q', 64 + len(body)) + md5 + rsid + ptype + body

    out = packet(b'PAR 2.0\0Main\0\0\0\0', main)
    for name, data in files:
        f = fid(name, data)
        if name not in no_desc:
            out += packet(b'PAR 2.0\0FileDesc', f + _hashlib.md5(data).digest() +
                          _hashlib.md5(data[:16384]).digest() + _struct.pack('<Q', len(data)) + name.encode())
        checks = b''
        for off in range(0, len(data), slice_size):
            chunk = data[off:off + slice_size].ljust(slice_size, b'\0')
            checks += _hashlib.md5(chunk).digest() + _struct.pack('<I', _zlib.crc32(chunk) & 0xffffffff)
        out += packet(b'PAR 2.0\0IFSC\0\0\0\0', f + checks)
    out += packet(b'PAR 2.0\0Creator\0', creator)
    return out


def strip_rar5_file_crc32(vol):
    """Strips FHFL_CRC32 (0x04) and its 4-byte CRC32 from every RAR5 HEAD_FILE block
    in a ``-qo-`` RAR5 volume and recomputes each modified block's header CRC32."""
    sig = b'Rar!\x1a\x07\x01\x00'
    if not vol.startswith(sig):
        raise ValueError('not a RAR5 volume')

    def get_vint(buf, pos):
        val, shift = 0, 0
        while True:
            b = buf[pos]
            pos += 1
            val |= (b & 0x7f) << shift
            if not (b & 0x80):
                return val, pos
            shift += 7

    def put_vint(val):
        out = bytearray()
        while True:
            b = val & 0x7f
            val >>= 7
            if val:
                b |= 0x80
            out.append(b)
            if not val:
                return bytes(out)

    out = bytearray(sig)
    at = len(sig)
    while at < len(vol):
        crc_start = at
        at += 4
        head_size, at = get_vint(vol, at)
        body_start = at
        body_end = body_start + head_size
        body = vol[body_start:body_end]
        bc = 0
        kind, bc = get_vint(body, bc)
        hflags, bc = get_vint(body, bc)
        if hflags & 0x01:
            _, bc = get_vint(body, bc)
        data_size, bc = get_vint(body, bc) if (hflags & 0x02) else (0, bc)
        if kind == 2:
            prefix_len = bc
            fflags, bc = get_vint(body, bc)
            if fflags & 0x04:
                unp, bc = get_vint(body, bc)
                attr, bc = get_vint(body, bc)
                mtime = b''
                if fflags & 0x02:
                    mtime = body[bc:bc + 4]
                    bc += 4
                bc += 4  # skip CRC32
                new_body = (body[:prefix_len] + put_vint(fflags & ~0x04)
                            + put_vint(unp) + put_vint(attr) + mtime + body[bc:])
                size_and_body = put_vint(len(new_body)) + new_body
                hcrc = zlib.crc32(size_and_body) & 0xffffffff
                out.extend(struct.pack('<I', hcrc))
                out.extend(size_and_body)
            else:
                out.extend(vol[crc_start:body_end])
        else:
            out.extend(vol[crc_start:body_end])
        out.extend(vol[body_end:body_end + data_size])
        at = body_end + data_size
    return bytes(out)


def rar3_store_volumes_valid(inner_name, data, volume_size):
    """RAR3 store-mode volumes with real header and file CRCs (unrar-verifiable).
    Non-final parts carry the CRC of their own data, the final part the CRC of the whole file."""
    def hcrc(head):  # header CRC: low 16 bits of CRC32 over the header from HEAD_TYPE on
        return zlib.crc32(head[2:]) & 0xffff
    def block(head):
        return struct.pack('<H', hcrc(head)) + head[2:]
    name = inner_name.encode()
    full_crc = zlib.crc32(data) & 0xffffffff
    vols, pos, n = [], 0, (len(data) + volume_size - 1) // volume_size
    for k in range(n):
        chunk = data[pos:pos + volume_size]
        last = k == n - 1
        main_flags = 0x0001 | (0x0100 if k == 0 else 0) | 0x0010  # volume, first volume, new numbering
        main = struct.pack('<HBHH', 0, 0x73, main_flags, 13) + b'\x00' * 6
        flags = 0x8000 | (0x01 if k > 0 else 0) | (0x02 if not last else 0)
        fcrc = full_crc if last else (zlib.crc32(chunk) & 0xffffffff)
        fh = struct.pack('<HBHH', 0, 0x74, flags, 32 + len(name))
        fh += struct.pack('<II', len(chunk), len(data)) + b'\x02'          # pack, unp, host os (win)
        fh += struct.pack('<I', fcrc) + struct.pack('<I', 0x5a6b2c21)      # crc, dos time
        fh += bytes([29, 0x30]) + struct.pack('<H', len(name)) + struct.pack('<I', 0x20) + name
        end_flags = 0x0001 if not last else 0                              # next volume follows
        end = struct.pack('<HBHH', 0, 0x7b, end_flags, 7)
        vol = b'Rar!\x1a\x07\x00' + block(main) + block(fh) + chunk + block(end)
        vols.append(vol)
        pos += volume_size
    return vols
