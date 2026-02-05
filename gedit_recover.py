#!/usr/bin/env python3
"""
gedit_recover.py - Recover text from gedit core dump files.

Traces GtkTextBTree structures in ELF core dumps to recover text content
organized by gedit tab (GtkTextBuffer). Works with GTK3-based gedit on
Linux x86_64.

Usage:
    python3 gedit_recover.py <core_dump_path> [-o output_dir] [-v]

Recovery pipeline:
  Phase 1: Parse ELF64 headers → build virtual address mapping
  Phase 2: Auto-detect GtkTextLineSegment char type pointer
  Phase 3: Scan core dump for all char segments
  Phase 4: Find BTreeNode root candidates (parent=NULL, next=NULL)
  Phase 5: Validate roots via top-down traversal, extract text
  Phase 6: Save recovered tabs to output files
"""

import mmap
import struct
import os
import sys
import argparse
from collections import defaultdict


class GeditCoreRecovery:
    """Recovers text from a gedit ELF core dump by tracing GtkTextBTree."""

    # GtkTextBTreeNode offsets (GTK3, x86_64)
    _NODE_NEXT = 8
    _NODE_LEVEL = 24
    _NODE_NUM_CHILDREN = 28
    _NODE_NUM_CHARS = 32
    _NODE_NUM_LINES = 36
    _NODE_FIRST_CHILD = 40

    # GtkTextLine offsets (layout B_16: parent|next|segments)
    _LINE_NEXT = 8
    _LINE_SEGMENTS = 16

    # GtkTextLineSegment offsets
    _SEG_TYPE = 0
    _SEG_NEXT = 8
    _SEG_BYTE_COUNT = 20
    _SEG_BODY = 24

    def __init__(self, core_path, verbose=False, char_type_ptr=None):
        self.core_path = core_path
        self.verbose = verbose
        self._fd = None
        self._mm = None
        self._file_size = 0
        self._segments = []   # [(vaddr, offset, filesz, flags), ...] sorted by vaddr
        self._off_index = []  # [(offset, offset_end, vaddr), ...] sorted by offset
        self._char_type_ptr = char_type_ptr  # Manual override or None for auto-detect
        self._char_type_candidates = []  # Fallback candidates from Phase 2
        self._visited = set()

    # ── I/O helpers ──────────────────────────────────────────────────────

    def _open(self):
        self._file_size = os.path.getsize(self.core_path)
        self._fd = os.open(self.core_path, os.O_RDONLY)
        self._mm = mmap.mmap(self._fd, 0, prot=mmap.PROT_READ)

    def _close(self):
        if self._mm:
            self._mm.close()
        if self._fd is not None:
            os.close(self._fd)

    def _vaddr_to_offset(self, vaddr):
        """Binary search: virtual address → file offset."""
        segs = self._segments
        lo, hi = 0, len(segs) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            sv, so, sf, _ = segs[mid]
            if sv <= vaddr < sv + sf:
                return so + (vaddr - sv)
            elif vaddr < sv:
                hi = mid - 1
            else:
                lo = mid + 1
        return None

    def _offset_to_vaddr(self, foff):
        """Binary search: file offset → virtual address."""
        idx = self._off_index
        lo, hi = 0, len(idx) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            o_start, o_end, sv = idx[mid]
            if o_start <= foff < o_end:
                return sv + (foff - o_start)
            elif foff < o_start:
                hi = mid - 1
            else:
                lo = mid + 1
        return None

    def _read_u32(self, vaddr):
        off = self._vaddr_to_offset(vaddr)
        if off is None or off + 4 > self._file_size:
            return None
        return struct.unpack_from('<I', self._mm, off)[0]

    def _read_u64(self, vaddr):
        off = self._vaddr_to_offset(vaddr)
        if off is None or off + 8 > self._file_size:
            return None
        return struct.unpack_from('<Q', self._mm, off)[0]

    def _read_bytes(self, vaddr, n):
        off = self._vaddr_to_offset(vaddr)
        if off is None or off + n > self._file_size:
            return None
        return bytes(self._mm[off:off + n])

    @staticmethod
    def _is_ptr(val):
        return val is not None and 0x1000 < val < 0x7fffffffffff

    def _log(self, msg):
        if self.verbose:
            print(f"  {msg}", file=sys.stderr)

    # ── Phase 1: Parse ELF ───────────────────────────────────────────────

    def _parse_elf(self):
        mm = self._mm
        if mm[0:4] != b'\x7fELF':
            raise RuntimeError("Not an ELF file")
        if mm[4] != 2:
            raise RuntimeError("Not a 64-bit ELF (only x86_64 supported)")

        e_phoff = struct.unpack_from('<Q', mm, 32)[0]
        e_phentsize = struct.unpack_from('<H', mm, 54)[0]
        e_phnum = struct.unpack_from('<H', mm, 56)[0]

        for i in range(e_phnum):
            base = e_phoff + i * e_phentsize
            p_type = struct.unpack_from('<I', mm, base)[0]
            if p_type != 1:  # PT_LOAD
                continue
            p_flags = struct.unpack_from('<I', mm, base + 4)[0]
            p_offset = struct.unpack_from('<Q', mm, base + 8)[0]
            p_vaddr = struct.unpack_from('<Q', mm, base + 16)[0]
            p_filesz = struct.unpack_from('<Q', mm, base + 32)[0]
            if p_filesz > 0:
                self._segments.append((p_vaddr, p_offset, p_filesz, p_flags))

        self._segments.sort()
        self._off_index = sorted(
            [(o, o + s, v) for v, o, s, _ in self._segments],
            key=lambda x: x[0]
        )
        print(f"[Phase 1] ELF parsed: {len(self._segments)} LOAD segments, "
              f"{self._file_size / (1024**3):.2f} GB")

    # ── Phase 2: Detect char type pointer ────────────────────────────────

    def _detect_char_type_ptr(self):
        """
        Auto-detect GtkTextCharType pointer by sampling the main heap.

        Key insight: gedit char segments contain one text line each, and every
        line ends with '\\n'. This distinguishes char segments from other GTK
        segment types (marks, toggles) whose body is binary data.

        Scans at 8-byte alignment for:
          [type_ptr(8)][next_ptr(8)][char_count(4)][byte_count(4)][UTF-8 text ending with \\n][0x00]
        where char_count matches the actual UTF-8 character count.
        """
        if self._char_type_ptr is not None:
            print(f"[Phase 2] Using provided char_type_ptr: "
                  f"0x{self._char_type_ptr:016x}")
            return

        writable = sorted(
            [(v, o, s, f) for v, o, s, f in self._segments if f & 2],
            key=lambda x: x[2], reverse=True
        )
        if not writable:
            raise RuntimeError("No writable segments found")

        heap_v, heap_o, heap_s, _ = writable[0]
        scan_size = min(heap_s, 120 * 1024 * 1024)
        data = bytes(self._mm[heap_o:heap_o + scan_size])

        self._log(f"Main heap: 0x{heap_v:x}, {heap_s/(1024**2):.0f} MB")
        self._log(f"Scanning first {scan_size/(1024**2):.0f} MB ...")

        candidates = defaultdict(int)

        for i in range(0, scan_size - 32, 8):
            # Quick filter: top 2 bytes of a userspace pointer are 0x00
            if data[i + 7] != 0 or data[i + 6] != 0:
                continue

            type_ptr = struct.unpack_from('<Q', data, i)[0]
            if type_ptr < 0x10000:
                continue
            # Skip heap-range pointers (type_ptr should be in library .data)
            if heap_v <= type_ptr < heap_v + heap_s:
                continue

            cc = struct.unpack_from('<I', data, i + 16)[0]
            bc = struct.unpack_from('<I', data, i + 20)[0]

            if not (0 < cc <= 5000 and cc <= bc <= 5000):
                continue

            end = i + 24 + bc
            if end + 1 > scan_size:
                continue
            # Null terminated
            if data[end] != 0:
                continue
            # Key check: gedit text lines end with \n
            if data[end - 1] != 0x0A:
                continue

            try:
                text = data[i + 24:end].decode('utf-8')
            except UnicodeDecodeError:
                continue

            # char_count must match actual UTF-8 character count
            if len(text) != cc:
                continue

            candidates[type_ptr] += 1

        if not candidates:
            raise RuntimeError(
                "Could not detect GtkTextCharType pointer. "
                "Is this a gedit core dump?"
            )

        sorted_cands = sorted(candidates.items(), key=lambda x: x[1],
                              reverse=True)
        best, count = sorted_cands[0]
        self._char_type_ptr = best
        self._char_type_candidates = [p for p, _ in sorted_cands[:5]]

        self._log("Top candidates: " +
                  ", ".join(f"0x{p:x}({c})" for p, c in sorted_cands[:5]))
        print(f"[Phase 2] Detected char_type_ptr: 0x{best:016x} "
              f"({count} matches in {scan_size//(1024**2)} MB sample)")

    # ── Phase 3: Find all char segments ──────────────────────────────────

    def _find_char_segments(self):
        """Scan entire core dump for char segment type pointer occurrences."""
        ptr_bytes = struct.pack('<Q', self._char_type_ptr)
        count = 0
        pos = 0

        while True:
            pos = self._mm.find(ptr_bytes, pos)
            if pos == -1:
                break
            if pos + 25 > self._file_size:
                pos += 8
                continue

            cc = struct.unpack_from('<I', self._mm, pos + 16)[0]
            bc = struct.unpack_from('<I', self._mm, pos + 20)[0]

            if (0 < cc <= 10000 and cc <= bc <= 10000
                    and pos + 24 + bc + 1 <= self._file_size
                    and self._mm[pos + 24 + bc] == 0):
                try:
                    self._mm[pos + 24:pos + 24 + bc].decode('utf-8')
                    count += 1
                except UnicodeDecodeError:
                    pass

            pos += 8

        print(f"[Phase 3] Found {count} char segments in core dump")

    # ── Phase 4: Find BTreeNode roots ────────────────────────────────────

    def _find_btree_roots(self):
        """
        Find BTreeNode root candidates by scanning writable segments for:
          [parent=0x0 (8 bytes)][next=0x0 (8 bytes)] followed by valid fields.
        """
        zero_16 = b'\x00' * 16
        candidates = []

        writable = [(v, o, s, f) for v, o, s, f in self._segments if f & 2]

        for seg_v, seg_o, seg_s, _ in writable:
            pos = seg_o
            end = seg_o + seg_s

            while True:
                pos = self._mm.find(zero_16, pos, end)
                if pos == -1:
                    break
                if pos % 8 != 0:
                    pos = (pos // 8 + 1) * 8
                    continue
                if pos + 56 > self._file_size:
                    pos += 8
                    continue

                level = struct.unpack_from('<I', self._mm, pos + 24)[0]
                n_ch = struct.unpack_from('<I', self._mm, pos + 28)[0]
                n_chars = struct.unpack_from('<I', self._mm, pos + 32)[0]
                n_lines = struct.unpack_from('<I', self._mm, pos + 36)[0]
                first = struct.unpack_from('<Q', self._mm, pos + 40)[0]
                last = struct.unpack_from('<Q', self._mm, pos + 48)[0]

                if (0 <= level <= 10
                        and 1 <= n_ch <= 500
                        and n_chars > 20
                        and n_lines > 0
                        and self._is_ptr(first)
                        and self._is_ptr(last)):
                    vaddr = self._offset_to_vaddr(pos)
                    if vaddr:
                        candidates.append({
                            'vaddr': vaddr,
                            'level': level,
                            'n_children': n_ch,
                            'n_chars': n_chars,
                            'n_lines': n_lines,
                        })

                pos += 8

        self._log(f"Found {len(candidates)} root candidates before validation")
        return candidates

    # ── Phase 5: Top-down traversal ──────────────────────────────────────

    def _get_line_text(self, line_vaddr):
        """Extract text from a GtkTextLine by following its segment chain."""
        seg_ptr = self._read_u64(line_vaddr + self._LINE_SEGMENTS)
        if not self._is_ptr(seg_ptr):
            return None

        parts = []
        seen = set()
        cur = seg_ptr

        while cur and self._is_ptr(cur) and cur not in seen:
            seen.add(cur)
            seg_type = self._read_u64(cur + self._SEG_TYPE)

            if seg_type == self._char_type_ptr:
                bc = self._read_u32(cur + self._SEG_BYTE_COUNT)
                if bc and 0 < bc <= 10000:
                    raw = self._read_bytes(cur + self._SEG_BODY, bc)
                    if raw:
                        try:
                            parts.append(raw.decode('utf-8'))
                        except UnicodeDecodeError:
                            pass

            nxt = self._read_u64(cur + self._SEG_NEXT)
            cur = nxt

        return ''.join(parts) if parts else None

    def _traverse_node(self, node_vaddr, expected_level=None, depth=0):
        """Recursively traverse a BTreeNode, collecting line texts."""
        if depth > 15 or node_vaddr in self._visited:
            return []
        self._visited.add(node_vaddr)

        level = self._read_u32(node_vaddr + self._NODE_LEVEL)
        if level is None:
            return []
        if expected_level is not None and level != expected_level:
            return []

        first = self._read_u64(node_vaddr + self._NODE_FIRST_CHILD)
        if not self._is_ptr(first):
            return []

        lines = []
        seen = set()
        cur = first

        if level == 0:
            # Leaf: children are GtkTextLines
            while cur and self._is_ptr(cur) and cur not in seen:
                seen.add(cur)
                text = self._get_line_text(cur)
                if text is not None:
                    lines.append(text)
                cur = self._read_u64(cur + self._LINE_NEXT)
        else:
            # Internal: children are BTreeNodes
            while cur and self._is_ptr(cur) and cur not in seen:
                seen.add(cur)
                lines.extend(self._traverse_node(cur, level - 1, depth + 1))
                cur = self._read_u64(cur + self._NODE_NEXT)

        return lines

    def _validate_root(self, candidate):
        """Validate a root candidate by attempting full traversal."""
        self._visited.clear()
        lines = self._traverse_node(candidate['vaddr'], candidate['level'])

        if not lines:
            return None
        text = ''.join(lines)
        if len(text.strip()) < 10:
            return None
        return lines

    # ── Phase 6: Scan text buffers (GIO copies) ─────────────────────────

    def _scan_text_buffers(self, min_size=1024):
        """
        Scan for large contiguous null-terminated UTF-8 text blocks.
        These are GIO file loading buffers, not part of any BTree.
        """
        writable = sorted(
            [(v, o, s, f) for v, o, s, f in self._segments if f & 2],
            key=lambda x: x[2], reverse=True
        )
        results = []

        for seg_v, seg_o, seg_s, _ in writable[:5]:
            chunk_size = 4 * 1024 * 1024
            carry = b''

            for cs in range(0, seg_s, chunk_size):
                ce = min(cs + chunk_size, seg_s)
                chunk = self._mm[seg_o + cs:seg_o + ce]
                parts = chunk.split(b'\x00')

                # First part continues from previous chunk
                parts[0] = carry + parts[0]

                # Process all complete parts (all except last)
                for j in range(len(parts) - 1):
                    p = parts[j]
                    if len(p) >= min_size:
                        try:
                            text = p.decode('utf-8')
                            if '\n' in text:
                                results.append(text)
                        except UnicodeDecodeError:
                            pass

                carry = parts[-1]

            # Final carry
            if len(carry) >= min_size:
                try:
                    text = carry.decode('utf-8')
                    if '\n' in text:
                        results.append(text)
                except UnicodeDecodeError:
                    pass

        results.sort(key=len, reverse=True)
        return results

    # ── Main entry point ─────────────────────────────────────────────────

    def _run_phases_3_to_5(self):
        """Run Phases 3-5 with the current char_type_ptr. Returns results list."""
        self._find_char_segments()

        candidates = self._find_btree_roots()
        print(f"[Phase 4] Found {len(candidates)} root candidates")

        results = []
        for cand in candidates:
            lines = self._validate_root(cand)
            if lines:
                text = ''.join(lines)
                results.append({
                    'vaddr': cand['vaddr'],
                    'level': cand['level'],
                    'n_lines': len(lines),
                    'n_bytes': len(text.encode('utf-8')),
                    'lines': lines,
                    'text': text,
                })

        results.sort(key=lambda r: r['n_bytes'], reverse=True)
        return results

    def recover(self, output_dir='./recovered', scan_buffers=False):
        """Run the full recovery pipeline."""
        self._open()
        try:
            self._parse_elf()
            self._detect_char_type_ptr()

            # Try primary candidate, then fallbacks if needed
            ptrs_to_try = [self._char_type_ptr] + [
                p for p in self._char_type_candidates
                if p != self._char_type_ptr
            ]

            results = []
            for ptr in ptrs_to_try:
                self._char_type_ptr = ptr
                results = self._run_phases_3_to_5()
                if results:
                    break
                print(f"[Phase 5] No tabs found with 0x{ptr:016x}, "
                      f"trying next candidate...")

            print(f"[Phase 5] Validated {len(results)} tabs with content")

            # Phase 6: save
            os.makedirs(output_dir, exist_ok=True)
            print(f"\n{'=' * 60}")
            print(f" Recovered {len(results)} gedit tab(s)")
            print(f"{'=' * 60}")

            for i, r in enumerate(results, 1):
                fname = f"tab{i}.txt"
                fpath = os.path.join(output_dir, fname)
                with open(fpath, 'w', encoding='utf-8') as f:
                    f.write(r['text'])
                preview = r['text'][:80].replace('\n', '\\n').strip()
                print(f"  {fname}: {r['n_lines']:>4} lines, "
                      f"{r['n_bytes']:>6} bytes  | {preview}")

            # Optional: scan for GIO file buffers
            if scan_buffers:
                print(f"\n[Buffers] Scanning for large text blocks "
                      f"(GIO file copies)...")
                buffers = self._scan_text_buffers(min_size=1024)
                if buffers:
                    print(f"[Buffers] Found {len(buffers)} text block(s)")
                    for i, text in enumerate(buffers, 1):
                        fname = f"buffer{i}.txt"
                        fpath = os.path.join(output_dir, fname)
                        with open(fpath, 'w', encoding='utf-8') as f:
                            f.write(text)
                        n_bytes = len(text.encode('utf-8'))
                        preview = text[:80].replace('\n', '\\n').strip()
                        print(f"  {fname}: {n_bytes:>6} bytes  | {preview}")
                else:
                    print("[Buffers] No large text blocks found")

            print(f"\nFiles saved to {os.path.abspath(output_dir)}/")
            return results

        finally:
            self._close()


def main():
    parser = argparse.ArgumentParser(
        description='Recover text from gedit core dump files by tracing '
                    'GtkTextBTree structures.'
    )
    parser.add_argument('core_dump',
                        help='Path to gedit ELF core dump file')
    parser.add_argument('-o', '--output', default='./recovered',
                        help='Output directory (default: ./recovered)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Enable verbose/debug output')
    parser.add_argument('--scan-buffers', action='store_true',
                        help='Also scan for large text blocks (GIO file copies)')
    parser.add_argument('--char-type-ptr', type=str, default=None,
                        help='Manual override for GtkTextCharType pointer '
                             '(hex, e.g. 0x76f126c17580)')
    args = parser.parse_args()

    if not os.path.isfile(args.core_dump):
        print(f"Error: {args.core_dump}: not found", file=sys.stderr)
        sys.exit(1)

    ctp = int(args.char_type_ptr, 16) if args.char_type_ptr else None
    recovery = GeditCoreRecovery(args.core_dump, verbose=args.verbose,
                                 char_type_ptr=ctp)
    recovery.recover(args.output, scan_buffers=args.scan_buffers)


if __name__ == '__main__':
    main()
