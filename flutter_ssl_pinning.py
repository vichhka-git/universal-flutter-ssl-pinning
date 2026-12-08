#!/usr/bin/env python3
from __future__ import annotations

import argparse
import bisect
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import traceback
import warnings
import zipfile
from dataclasses import asdict, dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple


ELF_MAGIC = b"\x7fELF"
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
PT_LOAD = 1
SHT_NOBITS = 8
SHF_ALLOC = 0x2
R_AARCH64_RELATIVE = 1027
R_ARM_RELATIVE = 23
R_X86_64_RELATIVE = 8
STT_FUNC = 2

# BoringSSL alert constants used by ssl_crypto_x509_session_verify_cert_chain:
#   *out_alert = SSL_AD_INTERNAL_ERROR (0x50 / 80)
#   fallback:    SSL_AD_CERTIFICATE_UNKNOWN (0x2e / 46)
SSL_AD_INTERNAL_ERROR = 0x50
SSL_AD_CERTIFICATE_UNKNOWN = 0x2E

# Minimum structural score required to emit an active hook/patch.
MIN_VERIFIER_SCORE = 5


def _safe_str(value: object) -> str:
    try:
        return str(value)
    except Exception:
        return "<unprintable>"


def _to_hex_offset(program, address) -> Optional[str]:
    image_base = program.getImageBase()
    if image_base is None or address is None:
        return None
    try:
        return hex(int(address.subtract(image_base)))
    except Exception:
        return None


@dataclass
class FunctionRecord:
    name: str
    entry: str
    rva: Optional[str]
    parameter_count: Optional[int]
    signature: str
    arch: str = "unknown"
    thumb: bool = False
    size: Optional[int] = None
    score: int = 0
    confidence: str = "low"
    evidence: List[str] = field(default_factory=list)
    rejected_reason: Optional[str] = None
    backend: str = "elf"

    def rva_int(self) -> Optional[int]:
        if self.rva is None:
            return None
        try:
            return int(self.rva, 16) if isinstance(self.rva, str) else int(self.rva)
        except (TypeError, ValueError):
            return None


@dataclass
class ElfSection:
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_entsize: int


@dataclass
class LoadSegment:
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_memsz: int
    p_flags: int


class ElfBinary:
    """Zero-dependency ELF32/ELF64 reader for stripped Flutter libflutter.so."""

    def __init__(self, data: bytes):
        if len(data) < 64 or data[:4] != ELF_MAGIC:
            raise ValueError("Not an ELF binary")
        self.data = data
        self.ei_class = data[4]
        self.ei_data = data[5]
        if self.ei_data != 1:
            raise ValueError(f"Only little-endian ELF is supported (EI_DATA={self.ei_data})")
        if self.ei_class not in (1, 2):
            raise ValueError(f"Unsupported ELF class: {self.ei_class}")
        self.is_64 = self.ei_class == 2
        self.ptr_size = 8 if self.is_64 else 4

        if self.is_64:
            self.e_machine = struct.unpack_from("<H", data, 18)[0]
            e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
        else:
            self.e_machine = struct.unpack_from("<H", data, 18)[0]
            e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)

        self.arch = {
            EM_AARCH64: "arm64",
            EM_ARM: "arm",
            EM_X86_64: "x86_64",
        }.get(self.e_machine, f"unknown({self.e_machine})")

        self.loads: List[LoadSegment] = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if self.is_64:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                    "<IIQQQQQQ", data, off
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = struct.unpack_from(
                    "<IIIIIIII", data, off
                )
            if p_type == PT_LOAD:
                self.loads.append(LoadSegment(p_offset, p_vaddr, p_filesz, p_memsz, p_flags))

        self.min_load_vaddr = min((seg.p_vaddr & ~0xFFF for seg in self.loads), default=0)

        self.sections: List[ElfSection] = []
        self.sections_by_name: Dict[str, ElfSection] = {}
        if e_shoff and e_shnum:
            shstr_entry_off = e_shoff + e_shstrndx * e_shentsize
            if self.is_64:
                shstr_off = struct.unpack_from("<Q", data, shstr_entry_off + 24)[0]
            else:
                shstr_off = struct.unpack_from("<I", data, shstr_entry_off + 16)[0]
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                if self.is_64:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_align, sh_entsize = (
                        struct.unpack_from("<IIQQQQIIQQ", data, off)
                    )
                else:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_align, sh_entsize = (
                        struct.unpack_from("<IIIIIIIIII", data, off)
                    )
                name_start = shstr_off + sh_name
                name_end = data.find(b"\0", name_start)
                if name_end == -1:
                    name_end = len(data)
                name = data[name_start:name_end].decode("utf-8", "replace")
                sec = ElfSection(name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize)
                self.sections.append(sec)
                self.sections_by_name[name] = sec

    def vaddr_to_offset(self, vaddr: int) -> Optional[int]:
        for seg in self.loads:
            if seg.p_vaddr <= vaddr < seg.p_vaddr + seg.p_filesz:
                return seg.p_offset + (vaddr - seg.p_vaddr)
        return None

    def offset_to_vaddr(self, offset: int) -> Optional[int]:
        for seg in self.loads:
            if seg.p_offset <= offset < seg.p_offset + seg.p_filesz:
                return seg.p_vaddr + (offset - seg.p_offset)
        return None

    def rva_of(self, vaddr: int) -> int:
        return vaddr - self.min_load_vaddr

    def read_ptr_at_vaddr(self, vaddr: int) -> Optional[int]:
        off = self.vaddr_to_offset(vaddr)
        if off is None or off + self.ptr_size > len(self.data):
            return None
        fmt = "<Q" if self.is_64 else "<I"
        return struct.unpack_from(fmt, self.data, off)[0]

    def section_data(self, name: str) -> Optional[Tuple[ElfSection, memoryview]]:
        sec = self.sections_by_name.get(name)
        if sec is None or sec.sh_type == SHT_NOBITS:
            return None
        return sec, memoryview(self.data)[sec.sh_offset : sec.sh_offset + sec.sh_size]

    def find_nul_terminated_strings(self, needle: bytes, exact_boundary: bool = False) -> Set[int]:
        """Return virtual addresses of NUL-terminated strings ending in `needle` (supports LLD tail merging)."""
        pattern = needle + b"\x00"
        vaddrs: Set[int] = set()
        for sec in self.sections:
            if sec.sh_type == SHT_NOBITS or not (sec.sh_flags & SHF_ALLOC) or sec.sh_size == 0:
                continue
            chunk = self.data[sec.sh_offset : sec.sh_offset + sec.sh_size]
            pos = 0
            while True:
                idx = chunk.find(pattern, pos)
                if idx == -1:
                    break
                if not exact_boundary or idx == 0 or chunk[idx - 1] == 0:
                    vaddrs.add(sec.sh_addr + idx)
                pos = idx + 1
        return vaddrs

    def find_containing_strings(self, needle: bytes) -> Set[int]:
        """Return virtual addresses of full NUL-terminated C strings containing `needle`."""
        vaddrs: Set[int] = set()
        for sec in self.sections:
            if sec.sh_type == SHT_NOBITS or not (sec.sh_flags & SHF_ALLOC) or sec.sh_size == 0:
                continue
            chunk = self.data[sec.sh_offset : sec.sh_offset + sec.sh_size]
            pos = 0
            while True:
                idx = chunk.find(needle, pos)
                if idx == -1:
                    break
                start = chunk.rfind(b"\x00", 0, idx) + 1
                vaddrs.add(sec.sh_addr + start)
                pos = idx + 1
        return vaddrs

    def relative_relocations(self) -> Dict[int, int]:
        """Return map of r_offset (vaddr) -> resolved target vaddr for RELATIVE relocations."""
        relocs: Dict[int, int] = {}
        rela = self.sections_by_name.get(".rela.dyn")
        if rela and rela.sh_size > 0 and self.is_64:
            rel_type = R_AARCH64_RELATIVE if self.e_machine == EM_AARCH64 else R_X86_64_RELATIVE
            end = rela.sh_offset + rela.sh_size
            for pos in range(rela.sh_offset, end, 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, pos)
                if (r_info & 0xFFFFFFFF) == rel_type and r_addend > 0:
                    relocs[r_offset] = r_addend

        rel = self.sections_by_name.get(".rel.dyn")
        if rel and rel.sh_size > 0 and not self.is_64:
            end = rel.sh_offset + rel.sh_size
            for pos in range(rel.sh_offset, end, 8):
                r_offset, r_info = struct.unpack_from("<II", self.data, pos)
                if (r_info & 0xFF) == R_ARM_RELATIVE:
                    val = self.read_ptr_at_vaddr(r_offset)
                    if val:
                        relocs[r_offset] = val
        return relocs

    def symbol_functions(self) -> Dict[int, str]:
        """Return map of normalized function vaddr -> symbol name from .symtab / .dynsym."""
        out: Dict[int, str] = {}
        for sec_name in (".symtab", ".dynsym"):
            sec = self.sections_by_name.get(sec_name)
            if not sec or sec.sh_entsize == 0 or sec.sh_link >= len(self.sections):
                continue
            strsec = self.sections[sec.sh_link]
            strtab = self.data[strsec.sh_offset : strsec.sh_offset + strsec.sh_size]
            end = sec.sh_offset + sec.sh_size
            for pos in range(sec.sh_offset, end, sec.sh_entsize):
                if self.is_64:
                    st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from(
                        "<IBBHQQ", self.data, pos
                    )
                else:
                    st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                        "<IIIBBH", self.data, pos
                    )
                if st_shndx == 0 or st_value == 0:
                    continue
                if (st_info & 0xF) != STT_FUNC:
                    continue
                name_end = strtab.find(b"\0", st_name)
                if name_end == -1:
                    name_end = len(strtab)
                name = strtab[st_name:name_end].decode("utf-8", "replace")
                norm_va = st_value & ~1 if self.arch == "arm" else st_value
                if name and norm_va not in out:
                    out[norm_va] = name
        return out

    def _read_eh_pointer(self, offset: int, vaddr: int, encoding: int, datarel_base: int) -> Tuple[Optional[int], int]:
        if encoding == 0xFF:
            return None, offset
        fmt_kind = encoding & 0x0F
        rel_kind = encoding & 0x70

        if fmt_kind == 0x00:  # absptr
            if self.is_64:
                val = struct.unpack_from("<Q", self.data, offset)[0]
                size = 8
            else:
                val = struct.unpack_from("<I", self.data, offset)[0]
                size = 4
        elif fmt_kind == 0x02:  # udata2
            val = struct.unpack_from("<H", self.data, offset)[0]
            size = 2
        elif fmt_kind == 0x03:  # udata4
            val = struct.unpack_from("<I", self.data, offset)[0]
            size = 4
        elif fmt_kind == 0x04:  # udata8
            val = struct.unpack_from("<Q", self.data, offset)[0]
            size = 8
        elif fmt_kind == 0x0A:  # sdata2
            val = struct.unpack_from("<h", self.data, offset)[0]
            size = 2
        elif fmt_kind == 0x0B:  # sdata4
            val = struct.unpack_from("<i", self.data, offset)[0]
            size = 4
        elif fmt_kind == 0x0C:  # sdata8
            val = struct.unpack_from("<q", self.data, offset)[0]
            size = 8
        else:
            return None, offset

        if rel_kind == 0x10:  # pcrel
            val = vaddr + val
        elif rel_kind == 0x30:  # datarel
            val = datarel_base + val
        return val, offset + size

    def parse_eh_frame_hdr_fdes(self) -> List[Tuple[int, int]]:
        """Return sorted list of (func_start_va, fde_va) from .eh_frame_hdr."""
        sec = self.sections_by_name.get(".eh_frame_hdr")
        if not sec or sec.sh_size < 12:
            return []
        off = sec.sh_offset
        ver, eh_enc, fde_enc, tbl_enc = struct.unpack_from("<BBBB", self.data, off)
        if ver != 1 or fde_enc == 0xFF or tbl_enc == 0xFF:
            return []
        cur = off + 4
        _eh_ptr, cur = self._read_eh_pointer(cur, sec.sh_addr + (cur - off), eh_enc, sec.sh_addr)
        fde_count, cur = self._read_eh_pointer(cur, sec.sh_addr + (cur - off), fde_enc, sec.sh_addr)
        if fde_count is None or fde_count <= 0:
            return []

        entry_kind = tbl_enc & 0x0F
        entry_elem_size = {0x02: 2, 0x0A: 2, 0x03: 4, 0x0B: 4, 0x04: 8, 0x0C: 8}.get(entry_kind)
        if entry_elem_size is None:
            return []
        max_entries = (sec.sh_offset + sec.sh_size - cur) // (entry_elem_size * 2)
        count = min(int(fde_count), max_entries)

        # Fast path for the universal Android NDK encoding: DW_EH_PE_datarel | DW_EH_PE_sdata4 (0x3b)
        if tbl_enc == 0x3B:
            base = sec.sh_addr
            out: List[Tuple[int, int]] = []
            for i in range(count):
                loc_rel, fde_rel = struct.unpack_from("<ii", self.data, cur + i * 8)
                out.append((base + loc_rel, base + fde_rel))
            return out

        out = []
        for _ in range(count):
            loc_va, cur = self._read_eh_pointer(cur, sec.sh_addr + (cur - off), tbl_enc, sec.sh_addr)
            fde_va, cur = self._read_eh_pointer(cur, sec.sh_addr + (cur - off), tbl_enc, sec.sh_addr)
            if loc_va is not None and fde_va is not None:
                out.append((loc_va, fde_va))
        return out

    def read_fde_range(self, fde_va: int) -> Optional[Tuple[int, int]]:
        """Read exact (pc_begin, pc_range) for a single FDE in .eh_frame."""
        fde_off = self.vaddr_to_offset(fde_va)
        if fde_off is None or fde_off + 16 > len(self.data):
            return None
        length = struct.unpack_from("<I", self.data, fde_off)[0]
        if length == 0 or length == 0xFFFFFFFF:
            return None
        cie_delta = struct.unpack_from("<I", self.data, fde_off + 4)[0]
        if cie_delta == 0:
            return None
        cie_off = (fde_off + 4) - cie_delta
        if cie_off < 0 or cie_off + 12 > len(self.data):
            return None

        # Parse CIE augmentation to find FDE pointer encoding ('R')
        p = cie_off + 8
        if p >= len(self.data):
            return None
        cie_ver = self.data[p]
        p += 1
        aug_end = self.data.find(b"\0", p)
        if aug_end == -1:
            return None
        aug = self.data[p:aug_end]
        p = aug_end + 1
        if cie_ver >= 4:
            p += 2  # address_size, segment_selector_size

        def skip_uleb(pos: int) -> int:
            while pos < len(self.data) and (self.data[pos] & 0x80):
                pos += 1
            return pos + 1

        def read_uleb(pos: int) -> Tuple[int, int]:
            val = 0
            shift = 0
            while pos < len(self.data):
                b = self.data[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            return val, pos

        p = skip_uleb(p)  # code alignment factor
        p = skip_uleb(p)  # data alignment factor (sleb128 has same continuation bit)
        p = skip_uleb(p)  # return address register

        fde_ptr_enc = 0x00  # default absptr
        if aug.startswith(b"z"):
            _aug_len, p = read_uleb(p)
            for ch in aug[1:]:
                if p >= len(self.data):
                    return None
                if ch == ord("L"):
                    p += 1
                elif ch == ord("P"):
                    p_enc = self.data[p]
                    p += 1
                    _, p = self._read_eh_pointer(p, self.offset_to_vaddr(p) or 0, p_enc, 0)
                elif ch == ord("R"):
                    fde_ptr_enc = self.data[p]
                    p += 1
                elif ch == ord("S"):
                    pass

        hdr_sec = self.sections_by_name.get(".eh_frame_hdr")
        datarel_base = hdr_sec.sh_addr if hdr_sec else 0
        pc_begin_off = fde_off + 8
        pc_begin_va = fde_va + 8
        if pc_begin_off + 8 > len(self.data):
            return None
        pc_begin, next_off = self._read_eh_pointer(pc_begin_off, pc_begin_va, fde_ptr_enc, datarel_base)
        if next_off + 4 > len(self.data):
            return None
        # pc_range uses the same value width as pc_begin, always absolute (no pcrel)
        pc_range, _ = self._read_eh_pointer(next_off, fde_va + (next_off - fde_off), fde_ptr_enc & 0x0F, 0)
        if pc_begin is None or pc_range is None or pc_range <= 0:
            return None
        return pc_begin, pc_range

    def parse_eh_frame_fdes(self) -> List[Tuple[int, int]]:
        """Direct .eh_frame FDE scan fallback when .eh_frame_hdr is absent."""
        sec = self.sections_by_name.get(".eh_frame")
        if not sec or sec.sh_size < 16:
            return []
        out: List[Tuple[int, int]] = []
        pos = sec.sh_offset
        end = sec.sh_offset + sec.sh_size
        while pos + 8 <= end:
            length = struct.unpack_from("<I", self.data, pos)[0]
            if length == 0:
                break
            if length == 0xFFFFFFFF:
                if pos + 12 > end:
                    break
                length = struct.unpack_from("<Q", self.data, pos + 4)[0]
                rec_end = pos + 12 + length
                cie_id_off = pos + 12
            else:
                rec_end = pos + 4 + length
                cie_id_off = pos + 4
            if rec_end > end or cie_id_off + 4 > end:
                break
            cie_id = struct.unpack_from("<I", self.data, cie_id_off)[0]
            if cie_id != 0 and length != 0xFFFFFFFF:
                fde_va = sec.sh_addr + (pos - sec.sh_offset)
                info = self.read_fde_range(fde_va)
                if info is not None:
                    out.append((info[0], fde_va))
            pos = rec_end
        return out

    def parse_arm_exidx_funcs(self) -> List[int]:
        """Return sorted function start vaddrs from .ARM.exidx."""
        sec = self.sections_by_name.get(".ARM.exidx")
        if not sec or sec.sh_size < 8:
            return []
        funcs: List[int] = []
        for i in range(0, sec.sh_size - 7, 8):
            w0 = struct.unpack_from("<I", self.data, sec.sh_offset + i)[0]
            off31 = w0 & 0x7FFFFFFF
            if off31 & 0x40000000:
                off31 -= 0x80000000
            fn_va = (sec.sh_addr + i + off31) & 0xFFFFFFFF
            funcs.append(fn_va)
        return sorted(set(funcs))


def _sign_extend(value: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


class NativeFlutterAnalyzer:
    """Fast, zero-dependency structural verifier locator for stripped libflutter.so."""

    def __init__(self, elf: ElfBinary):
        self.elf = elf
        self.text_sec = elf.sections_by_name.get(".text")
        if self.text_sec is None:
            raise ValueError("ELF binary has no .text section")
        self.tva = self.text_sec.sh_addr
        self.toff = self.text_sec.sh_offset
        self.tsize = self.text_sec.sh_size
        self.tend = self.tva + self.tsize
        self.relocs = elf.relative_relocations()
        self.symbols = elf.symbol_functions()

        # Build reverse relocation index for .text pointers (captures vtables such as ssl_crypto_x509_method)
        self.text_reloc_slots: Dict[int, List[int]] = {}
        self.thumb_reloc_funcs: Set[int] = set()
        self.slot_to_text_target: Dict[int, int] = {}
        for r_off, target in self.relocs.items():
            norm = target & ~1 if elf.arch == "arm" else target
            if self.tva <= norm < self.tend:
                self.text_reloc_slots.setdefault(norm, []).append(r_off)
                self.slot_to_text_target[r_off] = norm
                if elf.arch == "arm" and (target & 1):
                    self.thumb_reloc_funcs.add(norm)

        # Build sorted function-start table from unwind tables + symbols + vtable relocations
        self.fde_by_start: Dict[int, int] = {}
        starts: Set[int] = set(self.symbols.keys()) | set(self.text_reloc_slots.keys())
        if elf.arch in ("arm64", "x86_64"):
            fdes = elf.parse_eh_frame_hdr_fdes() or elf.parse_eh_frame_fdes()
            for fn_va, fde_va in fdes:
                if self.tva <= fn_va < self.tend:
                    self.fde_by_start[fn_va] = fde_va
                    starts.add(fn_va)
        elif elf.arch == "arm":
            for fn_va in elf.parse_arm_exidx_funcs():
                if self.tva <= fn_va < self.tend:
                    starts.add(fn_va)
        self.func_starts = sorted(starts)

    def enclosing_function(self, code_va: int) -> Optional[Tuple[int, int]]:
        """Return (fn_start, fn_end) enclosing `code_va`."""
        if not self.func_starts:
            return None
        idx = bisect.bisect_right(self.func_starts, code_va) - 1
        if idx < 0:
            return None
        fn_start = self.func_starts[idx]
        next_start = self.func_starts[idx + 1] if idx + 1 < len(self.func_starts) else self.tend

        fde_va = self.fde_by_start.get(fn_start)
        if fde_va is not None:
            fde_info = self.elf.read_fde_range(fde_va)
            if fde_info is not None:
                pc_begin, pc_range = fde_info
                if pc_begin == fn_start and fn_start <= code_va < fn_start + pc_range:
                    return fn_start, min(fn_start + pc_range, self.tend)

        # Cap fallback window if unwind info is absent
        fn_end = min(next_start, fn_start + 0x4000, self.tend)
        if code_va >= fn_end:
            return None
        return fn_start, fn_end

    def _scan_arm64_refs(self, target_map: Dict[int, str], start_va: int, end_va: int) -> Tuple[List[Tuple[int, int, str]], Set[int]]:
        data = self.elf.data
        s_off = self.toff + (start_va - self.tva)
        e_off = self.toff + (end_va - self.tva)
        adrp_regs: Dict[int, Tuple[int, int]] = {}
        refs: List[Tuple[int, int, str]] = []
        callees: Set[int] = set()

        for off in range(s_off, e_off - 3, 4):
            insn = struct.unpack_from("<I", data, off)[0]
            pc = self.tva + (off - self.toff)
            top8 = insn >> 24

            if (insn & 0x9F000000) == 0x90000000:  # ADRP
                rd = insn & 0x1F
                imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
                page = (pc & ~0xFFF) + (_sign_extend(imm, 21) << 12)
                adrp_regs[rd] = (page, pc)
            elif (insn & 0xFF800000) == 0x91000000:  # ADD (imm, 64-bit)
                rd = insn & 0x1F
                rn = (insn >> 5) & 0x1F
                if rn in adrp_regs:
                    page, apc = adrp_regs[rn]
                    if pc - apc <= 128:
                        imm12 = (insn >> 10) & 0xFFF
                        if (insn >> 22) & 1:
                            imm12 <<= 12
                        val = page + imm12
                        if val in target_map:
                            refs.append((pc, val, target_map[val]))
                adrp_regs.pop(rd, None)
            elif (insn & 0xFFC00000) == 0xF9400000:  # LDR Xt, [Xn, #uimm12*8]
                rt = insn & 0x1F
                rn = (insn >> 5) & 0x1F
                if rn in adrp_regs:
                    page, apc = adrp_regs[rn]
                    if pc - apc <= 128:
                        slot_va = page + (((insn >> 10) & 0xFFF) << 3)
                        target = self.relocs.get(slot_va)
                        if target is None:
                            target = self.elf.read_ptr_at_vaddr(slot_va)
                        if target in target_map:
                            refs.append((pc, target, target_map[target]))
                adrp_regs.pop(rt, None)
            elif (insn & 0x9F000000) == 0x10000000:  # ADR
                imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
                val = pc + _sign_extend(imm, 21)
                if val in target_map:
                    refs.append((pc, val, target_map[val]))
            elif (top8 & 0xFC) == 0x94:  # BL
                imm26 = _sign_extend(insn & 0x3FFFFFF, 26)
                callees.add(pc + (imm26 << 2))
            elif (top8 & 0xFC) == 0x14:  # B (tail call if outside current function)
                imm26 = _sign_extend(insn & 0x3FFFFFF, 26)
                tgt = pc + (imm26 << 2)
                if not (start_va <= tgt < end_va):
                    callees.add(tgt)

        return refs, callees

    def _scan_arm32_refs(self, target_map: Dict[int, str], start_va: int, end_va: int) -> Tuple[List[Tuple[int, int, str]], Set[int]]:
        data = self.elf.data
        s_off = self.toff + (start_va - self.tva)
        e_off = self.toff + (end_va - self.tva)
        refs: List[Tuple[int, int, str]] = []
        callees: Set[int] = set()

        pos = s_off
        while pos <= e_off - 2:
            hw = struct.unpack_from("<H", data, pos)[0]
            pc = self.tva + (pos - self.toff)

            # Thumb 16-bit `ADD rN, pc`
            if (hw & 0xFF78) == 0x4478:
                rd = (hw & 7) | ((hw & 0x80) >> 4)
                lit_val: Optional[int] = None
                movw: Optional[int] = None
                movt: Optional[int] = None
                back = max(s_off, pos - 40)
                p = back
                while p < pos:
                    h1 = struct.unpack_from("<H", data, p)[0]
                    if (h1 & 0xF800) == 0x4800:  # 16-bit LDR r0..r7, [pc, #imm8*4]
                        if ((h1 >> 8) & 7) == rd:
                            p_va = self.tva + (p - self.toff)
                            pool_va = ((p_va + 4) & ~3) + ((h1 & 0xFF) << 2)
                            pool_off = self.elf.vaddr_to_offset(pool_va)
                            if pool_off is not None and pool_off + 4 <= len(data):
                                lit_val = struct.unpack_from("<i", data, pool_off)[0]
                        p += 2
                    elif (h1 & 0xF800) in (0xE800, 0xF000, 0xF800) and p + 2 < pos:
                        h2 = struct.unpack_from("<H", data, p + 2)[0]
                        if h1 in (0xF8DF, 0xF85F):  # 32-bit LDR.W rT, [pc, #+/-imm12]
                            if ((h2 >> 12) & 0xF) == rd:
                                p_va = self.tva + (p - self.toff)
                                base_va = (p_va + 4) & ~3
                                imm12 = h2 & 0xFFF
                                pool_va = base_va + imm12 if h1 == 0xF8DF else base_va - imm12
                                pool_off = self.elf.vaddr_to_offset(pool_va)
                                if pool_off is not None and pool_off + 4 <= len(data):
                                    lit_val = struct.unpack_from("<i", data, pool_off)[0]
                        elif (h1 & 0xFBF0) == 0xF240 and (h2 & 0x8000) == 0:  # MOVW
                            if ((h2 >> 8) & 0xF) == rd:
                                movw = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                        elif (h1 & 0xFBF0) == 0xF2C0 and (h2 & 0x8000) == 0:  # MOVT
                            if ((h2 >> 8) & 0xF) == rd:
                                movt = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                        p += 4
                    else:
                        p += 2

                candidates_vals: List[int] = []
                if lit_val is not None:
                    candidates_vals.append(lit_val)
                if movw is not None and movt is not None:
                    candidates_vals.append(_sign_extend((movt << 16) | movw, 32))

                for v in candidates_vals:
                    addr = (pc + 4 + v) & 0xFFFFFFFF
                    if addr in target_map:
                        refs.append((pc, addr, target_map[addr]))
                pos += 2
                continue

            # Thumb-2 32-bit BL / BLX
            if (hw & 0xF800) == 0xF000 and pos + 2 <= e_off - 2:
                h2 = struct.unpack_from("<H", data, pos + 2)[0]
                if (h2 & 0xD000) == 0xD000:  # BL
                    s_bit = (hw >> 10) & 1
                    j1 = (h2 >> 13) & 1
                    j2 = (h2 >> 11) & 1
                    i1 = 1 - (j1 ^ s_bit)
                    i2 = 1 - (j2 ^ s_bit)
                    imm = (s_bit << 24) | (i1 << 23) | (i2 << 22) | ((hw & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
                    tgt = (pc + 4 + _sign_extend(imm, 25)) & 0xFFFFFFFF
                    callees.add(tgt)
                    pos += 4
                    continue
                if (h2 & 0xD001) == 0xC000:  # BLX
                    s_bit = (hw >> 10) & 1
                    j1 = (h2 >> 13) & 1
                    j2 = (h2 >> 11) & 1
                    i1 = 1 - (j1 ^ s_bit)
                    i2 = 1 - (j2 ^ s_bit)
                    imm = (s_bit << 24) | (i1 << 23) | (i2 << 22) | ((hw & 0x3FF) << 12) | ((h2 & 0x7FE) << 1)
                    tgt = (((pc + 4) & ~3) + _sign_extend(imm, 25)) & 0xFFFFFFFF
                    callees.add(tgt)
                    pos += 4
                    continue

            pos += 2

        return refs, callees

    def _scan_x86_64_refs(self, target_map: Dict[int, str], start_va: int, end_va: int) -> Tuple[List[Tuple[int, int, str]], Set[int]]:
        data = self.elf.data
        s_off = self.toff + (start_va - self.tva)
        e_off = self.toff + (end_va - self.tva)
        refs: List[Tuple[int, int, str]] = []
        callees: Set[int] = set()

        pos = s_off
        while pos < e_off - 6:
            b0 = data[pos]
            if b0 in (0x48, 0x4C) and data[pos + 1] == 0x8D and (data[pos + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", data, pos + 3)[0]
                pc = self.tva + (pos - self.toff)
                target = pc + 7 + disp
                if target in target_map:
                    refs.append((pc, target, target_map[target]))
                pos += 7
                continue
            if b0 == 0xE8 and pos + 5 <= e_off:
                disp = struct.unpack_from("<i", data, pos + 1)[0]
                pc = self.tva + (pos - self.toff)
                tgt = pc + 5 + disp
                if self.tva <= tgt < self.tend:
                    callees.add(tgt)
            pos += 1
        return refs, callees

    def scan_refs(self, target_map: Dict[int, str], start_va: int, end_va: int) -> Tuple[List[Tuple[int, int, str]], Set[int]]:
        if self.elf.arch == "arm64":
            return self._scan_arm64_refs(target_map, start_va, end_va)
        if self.elf.arch == "arm":
            return self._scan_arm32_refs(target_map, start_va, end_va)
        if self.elf.arch == "x86_64":
            return self._scan_x86_64_refs(target_map, start_va, end_va)
        return [], set()

    def _has_alert_pattern(self, start_va: int, end_va: int) -> Tuple[bool, bool]:
        """Check whether the function writes BoringSSL alert constants 0x50 and/or 0x2e."""
        data = self.elf.data
        s_off = self.toff + (start_va - self.tva)
        e_off = self.toff + (end_va - self.tva)
        has_50 = False
        has_2e = False
        has_strb = False

        if self.elf.arch == "arm64":
            for off in range(s_off, e_off - 3, 4):
                insn = struct.unpack_from("<I", data, off)[0]
                if (insn & 0xFFE00000) == 0x52800000:  # MOVZ Wd, #imm16
                    imm = (insn >> 5) & 0xFFFF
                    if imm == SSL_AD_INTERNAL_ERROR:
                        has_50 = True
                    elif imm == SSL_AD_CERTIFICATE_UNKNOWN:
                        has_2e = True
                elif (insn & 0xFFC00000) == 0x39000000:  # STRB Wt, [Xn, #imm]
                    has_strb = True
            return (has_50 and has_strb), (has_2e and has_strb)

        if self.elf.arch == "arm":
            for off in range(s_off, e_off - 1, 2):
                hw = struct.unpack_from("<H", data, off)[0]
                if (hw & 0xF800) == 0x2000:  # MOVS r0..r7, #imm8
                    imm = hw & 0xFF
                    if imm == SSL_AD_INTERNAL_ERROR:
                        has_50 = True
                    elif imm == SSL_AD_CERTIFICATE_UNKNOWN:
                        has_2e = True
                elif (hw & 0xF800) == 0x7000:  # STRB rT, [rN, #imm5]
                    has_strb = True
                elif (hw & 0xFFF0) in (0xF880, 0xF800):  # STRB.W
                    has_strb = True
            return (has_50 and has_strb), (has_2e and has_strb)

        if self.elf.arch == "x86_64":
            body = data[s_off:e_off]
            # mov byte ptr [reg+...], 0x50 / 0x2e (opcode 0xc6)
            has_50 = bool(re.search(rb"\xc6.{1,5}\x50", body, re.DOTALL))
            has_2e = bool(re.search(rb"\xc6.{1,5}\x2e", body, re.DOTALL))
            return has_50, has_2e

        return False, False

    def _check_vtable_membership(self, fn_start: int, x509_cc_funcs: Set[int]) -> Tuple[bool, bool, Optional[int]]:
        """Check if fn_start is an entry in an SSL_X509_METHOD-shaped function pointer table."""
        slots = self.text_reloc_slots.get(fn_start, [])
        if not slots:
            return False, False, None
        step = self.elf.ptr_size
        best_count = 0
        best_slot: Optional[int] = None
        sibling_has_x509_cc = False

        for slot in slots:
            # Count nearby function pointers in a window of +/- 16 slots (SSL_X509_METHOD has ~15-17 slots)
            neighbors: List[int] = []
            for delta in range(-12, 13):
                tgt = self.slot_to_text_target.get(slot + delta * step)
                if tgt is not None:
                    neighbors.append(tgt)
            if len(neighbors) > best_count:
                best_count = len(neighbors)
                best_slot = slot
            if any(tgt in x509_cc_funcs for tgt in neighbors):
                sibling_has_x509_cc = True

        in_vtable = best_count >= 8
        return in_vtable, (in_vtable and sibling_has_x509_cc), best_slot

    def analyze(self) -> dict:
        if self.elf.arch not in ("arm64", "arm", "x86_64"):
            raise ValueError(f"Unsupported ELF architecture for native analyzer: {self.elf.arch}")

        ssl_client_vas = self.elf.find_nul_terminated_strings(b"ssl_client")
        ssl_server_vas = self.elf.find_nul_terminated_strings(b"ssl_server")
        smime_sign_vas = self.elf.find_nul_terminated_strings(b"smime_sign")
        pkcs7_vas = self.elf.find_nul_terminated_strings(b"pkcs7")
        default_vas = self.elf.find_nul_terminated_strings(b"default")
        x509_cc_vas = self.elf.find_containing_strings(b"ssl_x509.cc")

        target_map: Dict[int, str] = {}
        for va in ssl_client_vas:
            target_map[va] = "ssl_client"
        for va in ssl_server_vas:
            target_map[va] = "ssl_server"
        for va in smime_sign_vas:
            target_map[va] = "smime_sign"
        for va in pkcs7_vas:
            target_map[va] = "pkcs7"
        for va in default_vas:
            target_map[va] = "default"
        for va in x509_cc_vas:
            target_map[va] = "ssl_x509.cc"

        diagnostics = {
            "backend": "elf",
            "arch": self.elf.arch,
            "is_64bit": self.elf.is_64,
            "min_load_vaddr": hex(self.elf.min_load_vaddr),
            "text_vaddr": hex(self.tva),
            "text_size": self.tsize,
            "function_count": len(self.func_starts),
            "eh_frame_fdes": len(self.fde_by_start),
            "relative_text_relocs": len(self.text_reloc_slots),
            "ssl_client_strings": len(ssl_client_vas),
            "ssl_server_strings": len(ssl_server_vas),
            "ssl_x509_cc_strings": len(x509_cc_vas),
            "references_to_keyword_strings": 0,
            "references_outside_functions": 0,
        }

        if not ssl_client_vas:
            return {
                "unique_functions_on_xrefs": [],
                "verified_candidates": [],
                "rejected_candidates": [],
                "diagnostics": diagnostics,
            }

        # Single full .text sweep for all tracked string references
        all_refs, _ = self.scan_refs(target_map, self.tva, self.tend)

        # Map each ssl_x509.cc xref to its enclosing function for vtable sibling corroboration
        x509_cc_funcs: Set[int] = set()
        ssl_client_funcs: Dict[int, Tuple[int, int]] = {}
        for pc, _str_va, label in all_refs:
            bounds = self.enclosing_function(pc)
            if label == "ssl_client":
                diagnostics["references_to_keyword_strings"] += 1
                if bounds is None:
                    diagnostics["references_outside_functions"] += 1
                else:
                    ssl_client_funcs[bounds[0]] = bounds
            elif label == "ssl_x509.cc" and bounds is not None:
                x509_cc_funcs.add(bounds[0])

        # First pass over ssl_client functions: collect each function's string labels & callees
        fn_labels: Dict[int, Set[str]] = {}
        fn_callees: Dict[int, Set[int]] = {}
        lookup_helpers: Set[int] = set()

        for fn_start, (s_va, e_va) in sorted(ssl_client_funcs.items()):
            refs, callees = self.scan_refs(target_map, s_va, e_va)
            labels = {lbl for _, _, lbl in refs}
            fn_labels[fn_start] = labels
            fn_callees[fn_start] = callees
            # Identify X509_VERIFY_PARAM_lookup-like functions ("smime_sign", "pkcs7", or "default"+"ssl_client"+"ssl_server")
            if ("smime_sign" in labels) or ("pkcs7" in labels) or (
                {"default", "ssl_client", "ssl_server"}.issubset(labels)
            ):
                lookup_helpers.add(fn_start)

        all_records: List[FunctionRecord] = []
        verified: List[FunctionRecord] = []
        rejected: List[FunctionRecord] = []

        for fn_start, (s_va, e_va) in sorted(ssl_client_funcs.items()):
            size = e_va - s_va
            rva = self.elf.rva_of(fn_start)
            sym_name = self.symbols.get(fn_start)
            name = sym_name or f"sub_{fn_start:x}"
            if self.elf.arch == "arm":
                if fn_start in self.thumb_reloc_funcs:
                    is_thumb = True
                elif fn_start in self.text_reloc_slots:
                    is_thumb = False
                else:
                    # Native ARM32 xref scanner currently scans Thumb-2 sequences
                    is_thumb = True
            else:
                is_thumb = False
            labels = fn_labels[fn_start]
            callees = fn_callees[fn_start]

            evidence: List[str] = []
            score = 0
            rejected_reason: Optional[str] = None

            if fn_start in lookup_helpers:
                matched_lookup = sorted(labels & {"default", "pkcs7", "smime_sign"})
                rejected_reason = (
                    f"references X509_VERIFY_PARAM lookup table strings ({', '.join(matched_lookup)}); "
                    "pointer-returning config helper, not certificate verifier"
                )
            else:
                if sym_name and "session_verify_cert_chain" in sym_name:
                    score += 10
                    evidence.append(f"symbol={sym_name}")

                if {"ssl_client", "ssl_server"}.issubset(labels):
                    score += 3
                    evidence.append("refs_ssl_client_and_ssl_server")
                else:
                    evidence.append("refs_ssl_client_only")

                called_lookups = callees & lookup_helpers
                if called_lookups:
                    score += 4
                    evidence.append(
                        "calls_param_lookup(" + ",".join(hex(c) for c in sorted(called_lookups)) + ")"
                    )

                in_vtable, sibling_x509, vtable_slot = self._check_vtable_membership(fn_start, x509_cc_funcs)
                if in_vtable:
                    score += 4
                    evidence.append(f"in_x509_method_vtable(slot={hex(vtable_slot)})")
                if sibling_x509:
                    score += 2
                    evidence.append("vtable_sibling_refs_ssl_x509.cc")

                if "ssl_x509.cc" in labels:
                    score += 2
                    evidence.append("refs_ssl_x509.cc")

                has_50, has_2e = self._has_alert_pattern(s_va, e_va)
                if has_50 and has_2e:
                    score += 2
                    evidence.append("writes_tls_alerts(0x50,0x2e)")
                elif has_50 or has_2e:
                    score += 1
                    evidence.append("writes_tls_alert(" + ("0x50" if has_50 else "0x2e") + ")")

                if 0xC0 <= size <= 0x2000:
                    score += 1
                    evidence.append(f"size={hex(size)}")
                elif size < 0x80:
                    score -= 2
                    evidence.append(f"small_size={hex(size)}")

                if score < MIN_VERIFIER_SCORE:
                    rejected_reason = f"insufficient structural score ({score} < {MIN_VERIFIER_SCORE})"

            confidence = "high" if score >= 9 else ("medium" if score >= MIN_VERIFIER_SCORE else "low")
            sig = f"bool {name}(SSL_SESSION *session, SSL_HANDSHAKE *hs, uint8_t *out_alert)" if rejected_reason is None else f"unknown {name}(...)"
            rec = FunctionRecord(
                name=name,
                entry=hex(fn_start),
                rva=hex(rva),
                parameter_count=3 if rejected_reason is None else None,
                signature=sig,
                arch=self.elf.arch,
                thumb=is_thumb,
                size=size,
                score=score,
                confidence=confidence,
                evidence=evidence,
                rejected_reason=rejected_reason,
                backend="elf",
            )
            all_records.append(rec)
            if rejected_reason is None:
                verified.append(rec)
            else:
                rejected.append(rec)

        # Keep only the top-scoring verified candidate(s) if multiple passed
        if len(verified) > 1:
            max_score = max(c.score for c in verified)
            kept: List[FunctionRecord] = []
            for c in verified:
                if c.score == max_score:
                    kept.append(c)
                else:
                    c.rejected_reason = f"lower score than top candidate ({c.score} < {max_score})"
                    rejected.append(c)
            verified = kept

        return {
            "unique_functions_on_xrefs": [asdict(f) for f in all_records],
            "verified_candidates": [asdict(f) for f in verified],
            "rejected_candidates": [asdict(f) for f in rejected],
            "diagnostics": diagnostics,
        }


# ---------------------------------------------------------------------------
# PyGhidra backend (improved to recover stripped / vtable-only functions)
# ---------------------------------------------------------------------------

def _iter_defined_strings(listing) -> Iterable:
    data_iter = listing.getDefinedData(True)
    while data_iter.hasNext():
        data = data_iter.next()
        try:
            if data.hasStringValue():
                yield data
        except Exception:
            continue


def _extract_function_record(program, func) -> FunctionRecord:
    entry = func.getEntryPoint()
    return FunctionRecord(
        name=_safe_str(func.getName()),
        entry=_safe_str(entry),
        rva=_to_hex_offset(program, entry),
        parameter_count=int(func.getParameterCount()),
        signature=_safe_str(func.getSignature()),
        backend="ghidra",
    )


def _count_params_from_signature(signature: str) -> Optional[int]:
    match = re.search(r"\((.*)\)", signature)
    if not match:
        return None
    content = match.group(1).strip()
    if not content or content == "void":
        return 0
    return len([p for p in content.split(",") if p.strip()])


def _decompile_signature_and_count(decomp_ifc, func) -> Tuple[Optional[str], Optional[int]]:
    try:
        result = decomp_ifc.decompileFunction(func, 60, None)
        if not result or not result.decompileCompleted():
            return None, None
        decompiled_fn = result.getDecompiledFunction()
        if decompiled_fn is None:
            return None, None
        signature = _safe_str(decompiled_fn.getSignature())
        return signature, _count_params_from_signature(signature)
    except Exception:
        return None, None


def _extract_function_record_with_fallback(program, func, decomp_ifc) -> FunctionRecord:
    record = _extract_function_record(program, func)
    if record.parameter_count != 0:
        return record
    decomp_sig, decomp_count = _decompile_signature_and_count(decomp_ifc, func)
    if decomp_sig is None or decomp_count is None:
        return record
    return FunctionRecord(
        name=record.name,
        entry=record.entry,
        rva=record.rva,
        parameter_count=int(decomp_count),
        signature=decomp_sig,
        backend="ghidra",
    )


def _ghidra_lang_to_arch(language_id: str) -> str:
    low = language_id.lower()
    if "aarch64" in low or "arm64" in low:
        return "arm64"
    if "arm" in low:
        return "arm"
    if "x86:le:64" in low or "x86_64" in low:
        return "x86_64"
    return "unknown"


def _ghidra_strings_referenced_by_func(program, func) -> Set[str]:
    """Collect string values referenced from instructions inside `func`."""
    listing = program.getListing()
    ref_mgr = program.getReferenceManager()
    strings: Set[str] = set()
    body = func.getBody()
    inst_iter = listing.getInstructions(body, True)
    while inst_iter.hasNext():
        inst = inst_iter.next()
        for ref in ref_mgr.getReferencesFrom(inst.getAddress()):
            data = listing.getDefinedDataAt(ref.getToAddress())
            if data is not None:
                try:
                    if data.hasStringValue():
                        strings.add(_safe_str(data.getValue()))
                except Exception:
                    continue
    return strings


def _analyze_program_ghidra(flat_api, keyword: str, elf_helper: Optional[NativeFlutterAnalyzer] = None) -> dict:
    program = flat_api.getCurrentProgram()
    listing = program.getListing()
    function_manager = program.getFunctionManager()
    reference_manager = program.getReferenceManager()
    image_base = program.getImageBase()
    language_id = _safe_str(program.getLanguageID())
    arch = _ghidra_lang_to_arch(language_id)

    diagnostics = {
        "backend": "ghidra",
        "arch": arch,
        "language": language_id,
        "compiler": _safe_str(program.getCompilerSpec().getCompilerSpecID()),
        "image_base": _safe_str(image_base),
        "function_count": int(function_manager.getFunctionCount()),
        "defined_strings": 0,
        "keyword_string_matches": 0,
        "references_to_keyword_strings": 0,
        "references_outside_functions": 0,
        "recovered_stripped_functions": 0,
    }

    try:
        from ghidra.framework import Application
        diagnostics["ghidra_version"] = _safe_str(Application.getApplicationVersion())
    except Exception:
        diagnostics["ghidra_version"] = "unknown"

    from ghidra.app.decompiler import DecompInterface
    decomp_ifc = DecompInterface()
    decomp_ifc.openProgram(program)

    keyword_lc = keyword.lower()
    unique_function_keys: Set[str] = set()
    unique_functions: List[FunctionRecord] = []
    verified_candidates: List[FunctionRecord] = []
    rejected_candidates: List[FunctionRecord] = []

    try:
        for data in _iter_defined_strings(listing):
            diagnostics["defined_strings"] += 1
            value_text = _safe_str(data.getValue())
            if keyword_lc not in value_text.lower():
                continue
            diagnostics["keyword_string_matches"] += 1

            refs_iter = reference_manager.getReferencesTo(data.getAddress())
            while refs_iter.hasNext():
                ref = refs_iter.next()
                diagnostics["references_to_keyword_strings"] += 1
                from_addr = ref.getFromAddress()
                from_func = function_manager.getFunctionContaining(from_addr)

                # Recover stripped vtable-only functions using ELF unwind/reloc boundaries
                if from_func is None and elf_helper is not None and image_base is not None:
                    try:
                        ref_rva = int(from_addr.subtract(image_base))
                        ref_va = ref_rva + elf_helper.elf.min_load_vaddr
                        bounds = elf_helper.enclosing_function(ref_va)
                        if bounds is not None:
                            fn_rva = elf_helper.elf.rva_of(bounds[0])
                            fn_addr = image_base.add(fn_rva)
                            flat_api.disassemble(fn_addr)
                            from_func = function_manager.getFunctionAt(fn_addr) or flat_api.createFunction(fn_addr, None)
                            if from_func is not None:
                                diagnostics["recovered_stripped_functions"] += 1
                    except Exception:
                        from_func = None

                if from_func is None:
                    diagnostics["references_outside_functions"] += 1
                    continue

                func_record = _extract_function_record_with_fallback(program, from_func, decomp_ifc)
                func_record.arch = arch
                func_key = func_record.entry
                if func_key in unique_function_keys:
                    continue
                unique_function_keys.add(func_key)

                ref_strings = _ghidra_strings_referenced_by_func(program, from_func)
                ref_strings_lc = {s.lower() for s in ref_strings}
                evidence: List[str] = []
                score = 0
                rejected_reason: Optional[str] = None

                lookup_hits = [k for k in ("smime_sign", "pkcs7") if k in ref_strings_lc]
                if lookup_hits or {"default", "ssl_client", "ssl_server"}.issubset(ref_strings_lc):
                    rejected_reason = (
                        f"references X509_VERIFY_PARAM lookup strings ({', '.join(lookup_hits or ['default'])}); "
                        "pointer-returning config helper, not certificate verifier"
                    )
                else:
                    if func_record.parameter_count == 3:
                        score += 3
                        evidence.append("decompiler_params=3")
                    if "ssl_client" in ref_strings_lc and "ssl_server" in ref_strings_lc:
                        score += 3
                        evidence.append("refs_ssl_client_and_ssl_server")
                    if any("ssl_x509.cc" in s for s in ref_strings_lc):
                        score += 2
                        evidence.append("refs_ssl_x509.cc")
                    if elf_helper is not None and func_record.rva_int() is not None:
                        fn_va = func_record.rva_int() + elf_helper.elf.min_load_vaddr
                        in_vt, _sib, slot = elf_helper._check_vtable_membership(fn_va, set())
                        if in_vt:
                            score += 4
                            evidence.append(f"in_x509_method_vtable(slot={hex(slot)})")
                    if score < MIN_VERIFIER_SCORE:
                        rejected_reason = f"insufficient structural score ({score} < {MIN_VERIFIER_SCORE})"

                func_record.score = score
                func_record.confidence = "high" if score >= 8 else ("medium" if score >= MIN_VERIFIER_SCORE else "low")
                func_record.evidence = evidence
                func_record.rejected_reason = rejected_reason
                unique_functions.append(func_record)
                if rejected_reason is None:
                    verified_candidates.append(func_record)
                else:
                    rejected_candidates.append(func_record)
    finally:
        try:
            decomp_ifc.dispose()
        except Exception:
            pass

    return {
        "unique_functions_on_xrefs": [asdict(f) for f in sorted(unique_functions, key=lambda f: f.entry)],
        "verified_candidates": [asdict(f) for f in sorted(verified_candidates, key=lambda f: (-f.score, f.entry))],
        "rejected_candidates": [asdict(f) for f in sorted(rejected_candidates, key=lambda f: f.entry)],
        "diagnostics": diagnostics,
    }


@contextlib.contextmanager
def _java_output(verbose: bool):
    if verbose:
        yield lambda message: print(message, flush=True)
        return

    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    saved_out = os.dup(1)
    saved_err = os.dup(2)
    os.dup2(devnull_fd, 1)
    os.dup2(devnull_fd, 2)
    os.close(devnull_fd)

    def write_status(message: str) -> None:
        try:
            os.write(saved_err, (message + "\n").encode("utf-8", errors="replace"))
        except OSError:
            pass

    try:
        yield write_status
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(saved_out, 1)
        os.dup2(saved_err, 2)
        os.close(saved_out)
        os.close(saved_err)


@contextlib.contextmanager
def _progress_heartbeat(write_status: Callable[[str], None], interval: int = 15):
    stopped = threading.Event()
    started = time.monotonic()

    def heartbeat() -> None:
        while not stopped.wait(interval):
            elapsed = int(time.monotonic() - started)
            write_status(f"[*] Ghidra analysis still running ({elapsed}s elapsed) ...")

    thread = threading.Thread(target=heartbeat, name="ghidra-progress", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stopped.set()
        thread.join(timeout=1)


def _package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"


def _binary_diagnostics_bytes(raw: bytes, display_path: str, keyword: str) -> dict:
    digest = hashlib.sha256(raw).hexdigest()
    raw_keyword_matches = raw.lower().count(keyword.encode("utf-8").lower())
    return {
        "path": display_path,
        "size": len(raw),
        "sha256": digest,
        "raw_keyword_matches": raw_keyword_matches,
    }


def _load_input_binary(input_path: Path, abi: Optional[str]) -> Tuple[bytes, str, Optional[Path]]:
    """Load libflutter.so directly or extract it from an .apk/.zip archive."""
    if zipfile.is_zipfile(input_path):
        with zipfile.ZipFile(input_path) as zf:
            matches = [n for n in zf.namelist() if n.endswith("libflutter.so")]
            if not matches:
                raise ValueError(f"No libflutter.so found inside archive: {input_path}")
            preferred_order = [abi] if abi else ["arm64-v8a", "armeabi-v7a", "x86_64"]
            chosen = None
            for want in preferred_order:
                for m in matches:
                    if want and (f"/{want}/" in m or m.startswith(f"lib/{want}/") or m.startswith(f"{want}/")):
                        chosen = m
                        break
                if chosen:
                    break
            if chosen is None:
                if abi:
                    raise ValueError(f"ABI '{abi}' not found in {input_path}; available: {', '.join(matches)}")
                chosen = matches[0]
            return zf.read(chosen), f"{input_path}!{chosen}", None
    return input_path.read_bytes(), str(input_path), input_path


def _write_debug_report(path: Path, payload: dict) -> None:
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Debug report: {path}")


def _open_program_with_fallbacks(pyghidra_mod, binary_path: str, project_dir: str, project_name: str):
    attempts = [
        {"binary_path": binary_path, "project_location": project_dir, "project_name": project_name, "analyze": True},
        {"binary_path": binary_path, "analyze": True},
    ]
    last_error = None
    for params in attempts:
        try:
            return pyghidra_mod.open_program(**params)
        except TypeError as exc:
            last_error = exc
    raise RuntimeError(f"Unable to open program with pyghidra.open_program: {last_error}")


def _js_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("*/", "* /").replace("\n", " ").replace("\r", "")


def _parse_rva_int(fn: dict) -> int:
    rva = fn.get("rva")
    if isinstance(rva, int):
        return rva
    if isinstance(rva, str):
        return int(rva, 16)
    raise ValueError(f"Invalid RVA: {rva!r}")


def generate_js(candidates: List[dict], module_name: str, rejected: Optional[List[dict]] = None) -> str:
    rejected = rejected or []
    header_notes: List[str] = []
    if not candidates and rejected:
        header_notes.append("// Diagnostic-only: no verified ssl_crypto_x509_session_verify_cert_chain candidate found.")
        for rej in rejected:
            reason = _js_escape(rej.get("rejected_reason") or "rejected")
            header_notes.append(f"// Rejected {rej.get('name')} @ {rej.get('rva')}: {reason}")
    header_block = ("\n".join(header_notes) + "\n") if header_notes else ""

    lines = ["var HOOK_CANDIDATES = ["]
    for i, fn in enumerate(candidates):
        comma = "," if i < len(candidates) - 1 else ""
        rva_num = _parse_rva_int(fn)
        sig = _js_escape(fn.get("signature", ""))
        arch = _js_escape(fn.get("arch", "unknown"))
        conf = _js_escape(fn.get("confidence", "unknown"))
        thumb_js = "true" if fn.get("thumb") else "false"
        lines.append(
            f'  {{ name: "{_js_escape(fn["name"])}", rva: 0x{rva_num:x}, '
            f'arch: "{arch}", thumb: {thumb_js}, confidence: "{conf}", sig: "{sig}" }}{comma}'
        )
    lines.append("];")
    candidates_block = "\n".join(lines)

    return f'''"use strict";
{header_block}var TARGET_MODULE = "{_js_escape(module_name)}";
{candidates_block}

var IS_FRIDA_17 = typeof Module.getGlobalExportByName === "function";
var BYPASS_APPLIED = false;

function _findModuleExport(libName, symName) {{
    try {{
        if (IS_FRIDA_17) {{
            var m = Process.findModuleByName(libName);
            return m ? m.findExportByName(symName) : null;
        }}
        return Module.findExportByName(libName, symName);
    }} catch (_) {{ return null; }}
}}

function _findGlobalExport(symName) {{
    try {{
        if (IS_FRIDA_17) {{
            return Module.getGlobalExportByName(symName);
        }}
        return Module.findExportByName(null, symName);
    }} catch (_) {{ return null; }}
}}

function _findExportInModule(moduleObj, symName) {{
    try {{
        if (IS_FRIDA_17) {{
            return moduleObj.findExportByName(symName);
        }}
        return Module.findExportByName(moduleObj.name, symName);
    }} catch (_) {{ return null; }}
}}

function _resolveDlopen() {{
    var libNames    = ["libdl.so", "libdl-android.so"];
    var symNames    = ["android_dlopen_ext", "dlopen"];
    var linkerNames = ["linker64", "linker"];
    var linkerSyms  = ["android_dlopen_ext", "__loader_android_dlopen_ext", "dlopen"];

    for (var li = 0; li < libNames.length; li++)
        for (var si = 0; si < symNames.length; si++) {{
            var ep = _findModuleExport(libNames[li], symNames[si]);
            if (ep) return ep;
        }}

    for (var li2 = 0; li2 < linkerNames.length; li2++)
        for (var si2 = 0; si2 < linkerSyms.length; si2++) {{
            var ep2 = _findModuleExport(linkerNames[li2], linkerSyms[si2]);
            if (ep2) return ep2;
        }}

    for (var si3 = 0; si3 < symNames.length; si3++) {{
        var ep3 = _findGlobalExport(symNames[si3]);
        if (ep3) return ep3;
    }}

    var found = null;
    Process.enumerateModules().forEach(function (m) {{
        if (found) return;
        for (var si4 = 0; si4 < symNames.length; si4++) {{
            var ep4 = _findExportInModule(m, symNames[si4]);
            if (ep4) {{ found = ep4; break; }}
        }}
    }});
    return found;
}}

function hookCandidate(mod, candidate) {{
    if (typeof candidate.rva !== "number" || candidate.rva < 0 || candidate.rva >= mod.size) {{
        console.error("[-] " + candidate.name + ": RVA 0x" + candidate.rva.toString(16) + " outside module bounds (size 0x" + mod.size.toString(16) + ")");
        return false;
    }}
    var offset = candidate.rva + (candidate.thumb ? 1 : 0);
    var addr = mod.base.add(offset);
    try {{
        Interceptor.attach(addr, {{
            onLeave: function (retval) {{
                retval.replace(ptr(1));
            }}
        }});
        console.log("[+] Hooked " + candidate.name + " @ " + addr + " (+0x" + candidate.rva.toString(16) + (candidate.thumb ? ", thumb" : "") + ")");
        return true;
    }} catch (e) {{
        console.error("[-] Failed to hook " + candidate.name + " @ " + addr + ": " + e.message);
        return false;
    }}
}}

function bypassSslPinning(mod) {{
    if (BYPASS_APPLIED) return;
    if (HOOK_CANDIDATES.length === 0) {{
        console.error("[!] No verified SSL verifier candidate was found; no hook installed.");
        return;
    }}
    BYPASS_APPLIED = true;
    var installed = 0;
    HOOK_CANDIDATES.forEach(function (c) {{
        if (hookCandidate(mod, c)) installed += 1;
    }});
    if (installed > 0) {{
        console.log("[+] SSL pinning bypass active on " + mod.name + " @ " + mod.base + " (" + installed + "/" + HOOK_CANDIDATES.length + " hook(s) installed)");
    }} else {{
        console.error("[!] Failed to install any SSL pinning hook on " + mod.name + " @ " + mod.base);
    }}
}}

var mod = Process.findModuleByName(TARGET_MODULE);
if (mod) {{
    bypassSslPinning(mod);
}} else {{
    var dlopenPtr = _resolveDlopen();
    if (dlopenPtr) {{
        var listener = Interceptor.attach(dlopenPtr, {{
            onEnter: function (args) {{
                this.isTarget = false;
                if (args[0].isNull()) return;
                try {{
                    var path = args[0].readCString();
                    if (path && path.indexOf(TARGET_MODULE) !== -1) {{
                        this.isTarget = true;
                    }}
                }} catch (_) {{ }}
            }},
            onLeave: function (retval) {{
                if (!this.isTarget || BYPASS_APPLIED) return;
                var loadedMod = Process.findModuleByName(TARGET_MODULE);
                if (loadedMod) {{
                    bypassSslPinning(loadedMod);
                    listener.detach();
                }}
            }}
        }});
        var lateMod = Process.findModuleByName(TARGET_MODULE);
        if (lateMod) {{
            bypassSslPinning(lateMod);
            listener.detach();
        }}
    }} else {{
        console.error("[!] Could not resolve dlopen/android_dlopen_ext to wait for " + TARGET_MODULE);
    }}
}}
'''


def _lua_patch_spec(arch: str, thumb: bool) -> Optional[Tuple[str, str]]:
    if arch == "arm64":
        return "\\x20\\x00\\x80\\xd2\\xc0\\x03\\x5f\\xd6", "MOV X0, #1 ; RET (ARM64)"
    if arch == "arm" and thumb:
        return "\\x01\\x20\\x70\\x47", "MOVS R0, #1 ; BX LR (ARM Thumb-2)"
    if arch == "arm":
        return "\\x01\\x00\\xa0\\xe3\\x1e\\xff\\x2f\\xe1", "MOV R0, #1 ; BX LR (ARM32)"
    if arch == "x86_64":
        return "\\xb8\\x01\\x00\\x00\\x00\\xc3", "MOV EAX, 1 ; RET (x86_64)"
    return None


def generate_lua(candidates: List[dict], module_name: str, rejected: Optional[List[dict]] = None) -> str:
    rejected = rejected or []
    header_notes: List[str] = []
    if not candidates and rejected:
        header_notes.append("-- Diagnostic-only: no verified ssl_crypto_x509_session_verify_cert_chain candidate found.")
        for rej in rejected:
            reason = (rej.get("rejected_reason") or "rejected").replace("\n", " ")
            header_notes.append(f"-- Rejected {rej.get('name')} @ {rej.get('rva')}: {reason}")
    header_block = ("\n".join(header_notes) + "\n") if header_notes else ""

    patchable: List[Tuple[dict, str, str]] = []
    for fn in candidates:
        spec = _lua_patch_spec(fn.get("arch", "unknown"), bool(fn.get("thumb")))
        if spec is not None:
            patchable.append((fn, spec[0], spec[1]))

    lines = ["local HOOK_CANDIDATES = {"]
    for i, (fn, patch_bytes, patch_desc) in enumerate(patchable):
        rva_num = _parse_rva_int(fn)
        comma = "," if i < len(patchable) - 1 else ""
        lines.append(
            f'  {{ name = "{fn["name"]}", rva = 0x{rva_num:x}, '
            f'patch = "{patch_bytes}", desc = "{patch_desc}" }}{comma}'
        )
    lines.append("}")
    candidates_block = "\n".join(lines)

    return f'''{header_block}local TARGET_MODULE = "{module_name}"

{candidates_block}

if #HOOK_CANDIDATES == 0 then
    print("[!] No verified SSL verifier candidate (with supported arch patch) was found; no patch installed.")
    return
end

local base = Module.find(TARGET_MODULE)
if not base then
    print("[-] Module not found: " .. TARGET_MODULE)
    return
end

print("[*] SSL pinning bypass starting (" .. #HOOK_CANDIDATES .. " candidate(s))")
print(string.format("[+] %s found at: 0x%x", TARGET_MODULE, base))

-- ssl_crypto_x509_session_verify_cert_chain returns bool: true (1) = success.
-- Patch the function entry to return 1 immediately.
for _, candidate in ipairs(HOOK_CANDIDATES) do
    local addr = base + candidate.rva
    Memory.patch(addr, candidate.patch)
    print(string.format("[+] Patched %s @ 0x%x (%s)", candidate.name, addr, candidate.desc))
end

print("[+] Done.")
'''


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Locate BoringSSL ssl_crypto_x509_session_verify_cert_chain in libflutter.so (or .apk) and emit Frida/Renef scripts"
    )
    parser.add_argument("binary", help="Path to libflutter.so or an .apk containing libflutter.so")
    parser.add_argument("output", nargs="?", default="flutter_ssl_pinning", help="Output base name (generates <name>.js and <name>.lua)")
    parser.add_argument("--module", default="libflutter.so", help="Module name in target process")
    parser.add_argument(
        "--backend",
        choices=("auto", "elf", "ghidra"),
        default="auto",
        help="Analysis backend: 'auto' uses fast native ELF analysis first and falls back to PyGhidra (default: auto)",
    )
    parser.add_argument("--abi", default=None, help="ABI to extract when input is an .apk (default: arm64-v8a)")
    parser.add_argument("--print-only", action="store_true", help="Only print discovered candidates; do not write .js/.lua files")
    parser.add_argument("--ghidra-install-dir", default=None, help="Ghidra installation directory (for ghidra backend)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show verbose diagnostics, PyGhidra output, and tracebacks")
    parser.add_argument(
        "--debug-report",
        nargs="?",
        const="flutter_ssl_pinning.debug.json",
        metavar="PATH",
        help="Write a portable JSON diagnostic report (default: flutter_ssl_pinning.debug.json)",
    )
    parser.add_argument("--keep-project", action="store_true", help="Keep the temporary Ghidra project for inspection")
    args = parser.parse_args(argv)

    input_path = Path(args.binary).expanduser().resolve()
    if not input_path.exists():
        sys.exit(f"[!] Binary not found: {input_path}")

    keyword = "ssl_client"
    started = time.monotonic()

    try:
        raw_bytes, display_path, direct_file_path = _load_input_binary(input_path, args.abi)
    except Exception as exc:
        print(f"[!] Failed to load input: {exc}", file=sys.stderr)
        return 1

    debug_payload = {
        "environment": {
            "os": platform.platform(),
            "python": sys.version,
            "pyghidra": _package_version("pyghidra"),
            "jpype1": _package_version("jpype1"),
            "ghidra_install_dir": args.ghidra_install_dir or os.environ.get("GHIDRA_INSTALL_DIR"),
        },
        "binary": _binary_diagnostics_bytes(raw_bytes, display_path, keyword),
        "analysis": {},
    }

    backend = args.backend
    if backend == "auto" and args.ghidra_install_dir:
        backend = "ghidra"

    report: Optional[dict] = None
    elf_analyzer: Optional[NativeFlutterAnalyzer] = None

    if raw_bytes[:4] == ELF_MAGIC:
        try:
            elf_bin = ElfBinary(raw_bytes)
            elf_analyzer = NativeFlutterAnalyzer(elf_bin)
        except Exception as exc:
            if backend == "elf":
                print(f"[!] Native ELF parsing failed: {exc}", file=sys.stderr)
                return 1
            if args.verbose:
                print(f"[*] Native ELF parser skipped ({exc}); falling back to PyGhidra ...", flush=True)

    if backend in ("auto", "elf") and elf_analyzer is not None:
        print(f"[*] Analyzing {Path(display_path).name} ({elf_analyzer.elf.arch}, native ELF) ...", flush=True)
        try:
            report = elf_analyzer.analyze()
        except Exception as exc:
            if backend == "elf":
                debug_payload["error"] = {
                    "type": type(exc).__name__,
                    "message": _safe_str(exc),
                    "traceback": traceback.format_exc(),
                }
                debug_payload["duration_seconds"] = round(time.monotonic() - started, 3)
                if args.debug_report:
                    _write_debug_report(Path(args.debug_report), debug_payload)
                print(f"[!] Native ELF analysis failed: {exc}", file=sys.stderr)
                return 1
            if args.verbose:
                print(f"[*] Native ELF analysis error ({exc}); falling back to PyGhidra ...", flush=True)
            report = None

    if report is None:
        if backend == "elf":
            print("[!] Input is not a supported ELF binary for --backend elf.", file=sys.stderr)
            return 1

        project_parent = Path("ghidra_projects").resolve() if args.keep_project else None
        if project_parent:
            project_parent.mkdir(parents=True, exist_ok=True)
        project_dir = tempfile.mkdtemp(prefix="flutter_ssl_recon_", dir=project_parent)
        temp_extracted: Optional[Path] = None
        if direct_file_path is None:
            temp_extracted = Path(project_dir) / "libflutter.so"
            temp_extracted.write_bytes(raw_bytes)
            ghidra_binary_path = str(temp_extracted)
        else:
            ghidra_binary_path = str(direct_file_path)

        warnings.filterwarnings("ignore", category=DeprecationWarning)
        print(f"[*] Analyzing {Path(display_path).name} (PyGhidra) ...", flush=True)
        print("[*] First-time Ghidra analysis commonly takes 2-5 minutes.", flush=True)

        try:
            import pyghidra

            with _java_output(args.verbose) as write_status:
                write_status("[*] Starting PyGhidra ...")
                start_options: Dict[str, object] = {"verbose": args.verbose}
                if args.ghidra_install_dir:
                    start_options["install_dir"] = Path(args.ghidra_install_dir).expanduser().resolve()
                pyghidra.start(**start_options)
                write_status("[*] PyGhidra started; importing and analyzing the binary ...")

                with _progress_heartbeat(write_status):
                    with _open_program_with_fallbacks(
                        pyghidra, ghidra_binary_path, project_dir, "flutter_ssl_recon"
                    ) as flat_api:
                        report = _analyze_program_ghidra(flat_api, keyword, elf_helper=elf_analyzer)

                write_status(f"[*] Ghidra analysis completed in {time.monotonic() - started:.1f}s.")
        except Exception as exc:
            debug_payload["error"] = {
                "type": type(exc).__name__,
                "message": _safe_str(exc),
                "traceback": traceback.format_exc(),
            }
            debug_payload["duration_seconds"] = round(time.monotonic() - started, 3)
            if args.debug_report:
                _write_debug_report(Path(args.debug_report), debug_payload)
            print(f"[!] Analysis failed: {type(exc).__name__}: {_safe_str(exc)}", file=sys.stderr)
            if args.verbose:
                traceback.print_exc()
            else:
                print("[!] Re-run with --verbose --debug-report and attach the log plus JSON report.", file=sys.stderr)
            return 1
        finally:
            if args.keep_project:
                print(f"[*] Kept Ghidra project: {project_dir}")
            else:
                shutil.rmtree(project_dir, ignore_errors=True)

    elapsed = round(time.monotonic() - started, 3)
    debug_payload["analysis"] = report.get("diagnostics", {})
    debug_payload["verified_candidates"] = report.get("verified_candidates", [])
    debug_payload["rejected_candidates"] = report.get("rejected_candidates", [])
    debug_payload["duration_seconds"] = elapsed
    if args.debug_report:
        _write_debug_report(Path(args.debug_report), debug_payload)

    candidates = [fn for fn in report.get("verified_candidates", []) if fn.get("rva")]
    rejected = report.get("rejected_candidates", [])

    no_candidates = not candidates
    if no_candidates:
        diag = report.get("diagnostics", {})
        print(f"[!] No verified SSL verifier candidate found ({elapsed:.2f}s); emitting diagnostic-only scripts.", file=sys.stderr)
        print(
            "[!] Diagnostics: "
            f"backend={diag.get('backend', 'unknown')}, "
            f"arch={diag.get('arch', 'unknown')}, "
            f"raw keyword={debug_payload['binary']['raw_keyword_matches']}, "
            f"xrefs={diag.get('references_to_keyword_strings', 0)}, "
            f"outside_funcs={diag.get('references_outside_functions', 0)}, "
            f"functions={diag.get('function_count', 0)}",
            file=sys.stderr,
        )
        for rej in rejected:
            print(f"    [-] Rejected {rej['name']}  RVA={rej['rva']}  reason={rej.get('rejected_reason')}", file=sys.stderr)
    else:
        print(f"[+] Found {len(candidates)} verified SSL verifier candidate(s) in {elapsed:.2f}s:")
        for fn in candidates:
            thumb_tag = " [thumb]" if fn.get("thumb") else ""
            print(
                f"    {fn['name']}  RVA={fn['rva']}{thumb_tag}  arch={fn.get('arch', 'unknown')}  "
                f"score={fn.get('score', 0)} ({fn.get('confidence', 'unknown')})"
            )
            if fn.get("evidence"):
                print(f"      evidence: {', '.join(fn['evidence'])}")
        if args.verbose and rejected:
            print(f"[*] Rejected {len(rejected)} non-verifier xref(s):")
            for rej in rejected:
                print(f"    [-] {rej['name']}  RVA={rej['rva']}  reason={rej.get('rejected_reason')}")

    if args.print_only:
        return 2 if no_candidates else 0

    js_text = generate_js(candidates, args.module, rejected=rejected)
    output_base = Path(args.output).expanduser().resolve().with_suffix("")
    output_base.parent.mkdir(parents=True, exist_ok=True)
    output_path = output_base.with_suffix(".js")
    output_path.write_text(js_text, encoding="utf-8")

    lua_output_path = output_base.with_suffix(".lua")
    lua_text = generate_lua(candidates, args.module, rejected=rejected)
    lua_output_path.write_text(lua_text, encoding="utf-8")

    print(f"[+] Written: {output_path}")
    print(f"[+] Written: {lua_output_path}")
    if not no_candidates:
        print(f"\n    frida -U -f <package> -l {output_path.name}")
        print(f"    renef -s <package> -l {lua_output_path.name}")

    return 2 if no_candidates else 0


if __name__ == "__main__":
    raise SystemExit(main())
