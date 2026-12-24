"""Read the pinned public Flint 2 image locally. No execution or extraction of links."""
import hashlib
import lzma
import re
import struct
import tarfile
from functools import lru_cache
from pathlib import Path

WORK = Path(__file__).resolve().parents[1] / 'work'
SHA = 'fceaeae36c707a8dc71b5c807ac6130f8b3a1f2da214079aed0d1e4785514514'


class Stock:
    def __init__(self):
        image = WORK / 'mt6000.bin'
        if hashlib.sha256(image.read_bytes()).hexdigest() != SHA:
            raise ValueError('Expected GL-MT6000 4.11.5 release 1')
        with tarfile.open(image) as archive:
            self.data = archive.extractfile('sysupgrade-glinet_gl-mt6000/root').read()
        assert self.data[:4] == b'hsqs'
        self.chunk = self.uint(12)
        root, _, _, _, self.inodes, self.dirs, self.frags = struct.unpack_from('<7Q', self.data, 32)
        self.files = {}
        self.scan('', root)

    def uint(self, pos, size=4):
        return int.from_bytes(self.data[pos:pos + size], 'little')

    @lru_cache(maxsize=256)
    def meta(self, start):
        n = self.uint(start, 2)
        end = start + 2 + (n & 32767)
        block = self.data[start + 2:end]
        return (block if n & 32768 else lzma.decompress(block)), end

    def read(self, start, skip, count):
        data, pos = self.meta(start)
        while len(data) < skip + count:
            more, pos = self.meta(pos)
            data += more
        return data[skip:skip + count]

    def inode(self, ref, count):
        return self.read(self.inodes + (ref >> 16), ref & 65535, count)

    def scan(self, parent, ref):
        header = self.inode(ref, 40)
        if header[0] == 1:
            block, _, size, off = struct.unpack_from('<IIHH', header, 16)
        else:
            assert header[0] == 8
            size, block, _, _, off = struct.unpack_from('<IIIHH', header, 20)
        listing = self.read(self.dirs + block, off, size - 3)
        pos = 0
        while pos < len(listing):
            total, group, _ = struct.unpack_from('<III', listing, pos)
            pos += 12
            for _ in range(total + 1):
                slot, _, kind, length = struct.unpack_from('<HHHH', listing, pos)
                pos += 8
                name = listing[pos:pos + length + 1].decode()
                pos += length + 1
                if name in ('.', '..') or re.search(r'[/\\:]', name):
                    continue
                path = parent + '/' + name
                child = (group << 16) + slot
                if kind in (1, 8):
                    self.scan(path, child)
                elif kind in (2, 9, 3, 10):
                    self.files[path] = child

    def block(self, pos, length):
        data = self.data[pos:pos + (length & 0xffffff)]
        return data if length & 0x1000000 else lzma.decompress(data)

    def get(self, name):
        ref = self.files[name]
        h = self.inode(ref, 56)
        if h[0] in (3, 10):
            return 0o120777, self.inode(ref, 24 + struct.unpack_from('<I', h, 20)[0])[24:]
        if h[0] == 2:
            start, frag, offset, size = struct.unpack_from('<IIII', h, 16)
            base = 32
        else:
            start, size, _, _, frag, offset = struct.unpack_from('<QQQIII', h, 16)
            base = 56
        mode = 0o100000 | (struct.unpack_from('<H', h, 2)[0] & 0o777)
        n = size // self.chunk if frag != 0xffffffff else (size + self.chunk - 1) // self.chunk
        result = bytearray()
        for length, in struct.iter_unpack('<I', self.inode(ref, base + 4*n)[base:]):
            result.extend(self.block(start, length) if length else bytes(min(size-len(result), self.chunk)))
            start += length & 0xffffff
        if frag != 0xffffffff:
            page = self.uint(self.frags + (frag//512)*8, 8)
            start, length = struct.unpack('<QI', self.read(page, (frag % 512)*16, 12))
            result.extend(self.block(start, length)[offset:offset+size-len(result)])
        assert len(result) == size
        return mode, bytes(result)


if __name__ == '__main__':
    stock = Stock()
    for path in stock.files:
        if path.startswith('/www/'):
            mode, data = stock.get(path)
            if mode & 0o170000 == 0o100000:
                output = WORK / 'stock' / path[1:]
                output.parent.mkdir(exist_ok=True, parents=True)
                output.write_bytes(data)
    print('Verified firmware, extracted www to work/stock')
