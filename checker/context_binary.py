"""Bounded, read-only ELF/DWARF extraction and bpftool BTF decoding.

No source comments, test expectations, verifier logs or load outcomes are read.
The decoder is bpftool, not a new general-purpose BTF binary parser.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import tempfile



def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Unsupported(ValueError):
    """Input is outside the deliberately bounded analysis profile."""


@dataclass(frozen=True)
class Instruction:
    opcode: int
    dst: int
    src: int
    offset: int
    immediate: int


@dataclass(frozen=True)
class Relocation:
    byte_offset: int
    type: int
    symbol: str
    weak: bool
    undefined: bool


@dataclass(frozen=True)
class MemberBinding:
    map_symbol: str
    struct_name: str
    member: str
    object_byte_offset: int
    map_section: str = '.struct_ops.link'
    map_byte_offset: int = 0
    map_size: int = 0


@dataclass(frozen=True)
class DwarfPrototype:
    extern: str
    result: str
    parameters: tuple[str, ...]


@dataclass(frozen=True)
class ElfProgram:
    object_sha256: str
    object_btf_sha256: str | None
    name: str
    section: str
    section_byte_offset: int
    instructions: tuple[Instruction, ...]
    relocations: tuple[Relocation, ...]
    members: tuple[MemberBinding, ...]
    gaps: tuple[str, ...]
    dwarf_prototypes: tuple[DwarfPrototype, ...] = ()

    def to_dict(self):
        return asdict(self)


def _name(die):
    attr = die.attributes.get("DW_AT_name")
    return attr.value.decode("utf-8") if attr else ""


def _unqualify(die):
    seen = set()
    while die is not None and die.tag in {
        "DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"
    }:
        if die.offset in seen:
            raise Unsupported("cyclic DWARF type")
        seen.add(die.offset)
        die = die.get_DIE_from_attribute("DW_AT_type") if 'DW_AT_type' in die.attributes else None
    return die


def _dwarf_bindings(elf, map_symbols, program, externs):
    """Only declarative map relocations, tied to the map variable's type.

    DWARF is extraction evidence, not authority for kernel member offsets.
    Actual predictions additionally check the object's BTF and kernel BTF.
    """
    from elftools.common.exceptions import DWARFError
    if not elf.has_dwarf_info():
        return (), ("object_dwarf_missing",), ()
    variables, prototypes = {}, []

    def type_name(die, depth=0):
        if depth > 16:
            raise Unsupported('DWARF prototype depth')
        die = _unqualify(die)
        if die is None:
            return 'void'
        if die.tag == 'DW_TAG_pointer_type':
            pointee = die.get_DIE_from_attribute('DW_AT_type') if 'DW_AT_type' in die.attributes else None
            return 'ptr(' + type_name(pointee, depth + 1) + ')'
        size = die.attributes.get('DW_AT_byte_size')
        return f'{die.tag.removeprefix("DW_TAG_")}:{_name(die)}:{size.value if size else "?"}'
    try:
        for cu in elf.get_dwarf_info().iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag == "DW_TAG_variable" and _name(die) in {v[0] for v in map_symbols.values()}:
                    variables.setdefault(_name(die), []).append(die)
                if die.tag == 'DW_TAG_subprogram' and _name(die) in externs and 'DW_AT_declaration' in die.attributes:
                    result = die.get_DIE_from_attribute('DW_AT_type') if 'DW_AT_type' in die.attributes else None
                    params = tuple(type_name(c.get_DIE_from_attribute('DW_AT_type'))
                                   for c in die.iter_children() if c.tag == 'DW_TAG_formal_parameter')
                    prototypes.append(DwarfPrototype(_name(die), type_name(result), params))
        bindings, gaps = [], []
        for symbol, relative_offset, map_section, map_offset, map_size in map_symbols.values():
            candidates = variables.get(symbol, [])
            if len(candidates) != 1:
                gaps.append("struct_ops_variable_type_unresolved")
                continue
            typ = _unqualify(candidates[0].get_DIE_from_attribute("DW_AT_type"))
            if typ is None or typ.tag != "DW_TAG_structure_type":
                gaps.append("struct_ops_variable_not_struct")
                continue
            found = []
            for member in typ.iter_children():
                loc = member.attributes.get("DW_AT_data_member_location")
                if member.tag == "DW_TAG_member" and loc and loc.value == relative_offset:
                    ptr = _unqualify(member.get_DIE_from_attribute("DW_AT_type"))
                    fun = _unqualify(ptr.get_DIE_from_attribute("DW_AT_type")) if ptr and ptr.tag == "DW_TAG_pointer_type" else None
                    if fun and fun.tag == "DW_TAG_subroutine_type":
                        found.append(MemberBinding(symbol, _name(typ), _name(member), relative_offset,
                                                   map_section, map_offset, map_size))
            if len(found) != 1:
                gaps.append("struct_ops_member_type_unresolved")
            bindings.extend(found)
        return (tuple(sorted(set(bindings), key=lambda b: (b.map_symbol, b.member))), tuple(sorted(set(gaps))),
                tuple(sorted(set(prototypes), key=lambda p: p.extern)))
    except (DWARFError, KeyError, AttributeError, TypeError) as exc:
        raise Unsupported(f"unsupported DWARF binding for {program}: {exc}") from exc


def extract_program(path: Path, program: str) -> ElfProgram:
    """Extract one ELF symbol and its map attachment, never infer from its name."""
    raw = Path(path).read_bytes()
    try:
        from elftools.common.exceptions import ELFError
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
    except ImportError as exc:
        raise Unsupported('ELF extraction requires pyelftools>=0.32; install checker/requirements.txt') from exc
    try:
        elf = ELFFile(BytesIO(raw))
        if elf['e_machine'] != 'EM_BPF' or elf.elfclass != 64 or not elf.little_endian:
            raise Unsupported("only little-endian ELF64 BPF objects are supported")
        if elf['e_type'] != 'ET_REL':
            raise Unsupported("relocatable BPF object required")
        symtab = elf.get_section_by_name('.symtab')
        if symtab is None:
            raise Unsupported("ELF symbol table missing")
        matches = [(i, s) for i, s in enumerate(symtab.iter_symbols())
                   if s.name == program and s['st_info']['type'] == 'STT_FUNC']
        if len(matches) != 1:
            raise ValueError("program symbol missing or ambiguous")
        symbol_index, symbol = matches[0]
        if not isinstance(symbol['st_shndx'], int):
            raise ValueError("program must be defined in an ELF section")
        section_index = symbol['st_shndx']
        section = elf.get_section(section_index)
        start, size = symbol['st_value'], symbol['st_size']
        if not size or start % 8 or size % 8 or start + size > section.data_size:
            raise ValueError("invalid program instruction bounds")
        code = section.data()[start:start + size]
        instructions = tuple(Instruction(op, regs & 15, regs >> 4, off, imm)
                             for op, regs, off, imm in struct.iter_unpack('<BBhi', code))
        relocs, maps, gaps = [], {}, []
        for relsec in elf.iter_sections():
            if not isinstance(relsec, RelocationSection):
                continue
            syms = elf.get_section(relsec['sh_link'])
            target = elf.get_section(relsec['sh_info'])
            for reloc in relsec.iter_relocations():
                rsym = syms.get_symbol(reloc['r_info_sym'])
                off = reloc['r_offset']
                if relsec['sh_info'] == section_index and start <= off < start + size:
                    if relsec.is_RELA():
                        gaps.append("rela_program_relocation_unsupported")
                    relocs.append(Relocation(off - start, reloc['r_info_type'], rsym.name,
                                             rsym['st_info']['bind'] == 'STB_WEAK',
                                             rsym['st_shndx'] == 'SHN_UNDEF'))
                if target.name in ('.struct_ops', '.struct_ops.link') and rsym.name == program:
                    # Map owner selected by its actual data range, not by t_ops.
                    owners = [s for s in symtab.iter_symbols()
                              if s['st_info']['type'] == 'STT_OBJECT' and s['st_shndx'] == relsec['sh_info']
                              and s['st_value'] <= off < s['st_value'] + s['st_size']]
                    if (len(owners) != 1 or reloc['r_info_type'] != 2 or relsec.is_RELA()
                            or rsym['st_value'] != start or target.data()[off:off + 8] != b'\0' * 8):
                        gaps.append("struct_ops_relocation_unsupported")
                        continue
                    owner = owners[0]
                    maps[(owner.name, off)] = (owner.name, off - owner['st_value'], target.name,
                                              owner['st_value'], owner['st_size'])
        bindings, more, prototypes = _dwarf_bindings(elf, maps, program, {r.symbol for r in relocs if r.undefined})
        gaps.extend(more)
        if len(bindings) != 1:
            gaps.append("attachment_missing_or_ambiguous")
        if section.name not in ('struct_ops/' + program, 'struct_ops.s/' + program):
            gaps.append("program_section_profile_unsupported")
        if any(i.dst > 10 or i.src > 10 for i in instructions):
            raise ValueError("invalid BPF register")
        btf = elf.get_section_by_name('.BTF')
        return ElfProgram(digest(raw), digest(btf.data()) if btf else None, program,
                          section.name, start, instructions,
                          tuple(sorted(relocs, key=lambda r: (r.byte_offset, r.symbol))), bindings,
                          tuple(sorted(set(gaps))), prototypes)
    except ELFError as exc:
        raise ValueError(f"invalid ELF: {exc}") from exc


class BtfTypes:
    """Private decoded view; JSON by itself never establishes build provenance."""
    def __init__(self, types):
        if not isinstance(types, list):
            raise ValueError("bpftool BTF types must be an array")
        self.types = {}
        for typ in types:
            if (not isinstance(typ, dict) or type(typ.get('id')) is not int
                    or typ['id'] <= 0 or typ['id'] in self.types or not isinstance(typ.get('kind'), str)):
                raise ValueError("invalid/duplicate BTF type")
            self.types[typ['id']] = json.loads(json.dumps(typ))
        self.source_sha256 = None
        self.decoded_snapshot = self.snapshot_digest()

    def snapshot_digest(self):
        return digest(json.dumps(self.types, sort_keys=True, separators=(',', ':')).encode())

    def find(self, name, kind):
        matches = [t for t in self.types.values() if t.get('name') == name and t['kind'] == kind]
        if len(matches) > 1:
            raise Unsupported(f"ambiguous {kind} {name}")
        return matches[0] if matches else None

    def get(self, ident):
        if type(ident) is not int:
            raise ValueError('BTF ID must be an integer')
        if ident == 0:
            return {'id': 0, 'kind': 'VOID'}
        if type(ident) is not int or ident not in self.types:
            raise ValueError("dangling BTF type reference")
        return self.types[ident]

    def base(self, ident):
        seen = set()
        while True:
            if ident in seen or len(seen) > 32:
                raise Unsupported("BTF type cycle/depth")
            seen.add(ident)
            t = self.get(ident)
            if t['kind'] not in ('TYPEDEF', 'CONST', 'VOLATILE', 'RESTRICT', 'TYPE_TAG'):
                return t
            ident = t['type_id']


def decode_btf(path: Path, *, bpftool: str = 'bpftool') -> BtfTypes:
    """Run the existing offline decoder; failure is explicit, never empty BTF."""
    raw = Path(path).read_bytes()
    try:
        # Decode a snapshot, so an input change cannot bind a new hash to an
        # earlier decoder result. No kernel load or experiment takes place.
        with tempfile.TemporaryDirectory(prefix='scxa-btf-input-') as td:
            snapshot = Path(td) / 'input.btf'
            snapshot.write_bytes(raw)
            proc = subprocess.run([bpftool, '-j', 'btf', 'dump', 'file', str(snapshot),
                                   'format', 'raw'], capture_output=True, text=True, check=True, timeout=60)
    except OSError as exc:
        raise Unsupported('bpftool_decoder_unavailable') from exc
    except subprocess.TimeoutExpired as exc:
        raise Unsupported('bpftool_decoder_timeout') from exc
    except subprocess.CalledProcessError as exc:
        # Exclude randomized snapshot paths from deterministic report gaps.
        raise Unsupported(f'bpftool_decoder_failed:exit={exc.returncode}') from exc
    try:
        result = json.loads(proc.stdout)
        view = BtfTypes(result['types'])
        view.source_sha256 = digest(raw)
        return view
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("malformed bpftool BTF output") from exc


def essential_name(name: str) -> str:
    # Pinned libbpf.c:5720-5742: LAST X___Y, X/Y not underscores.
    for i in range(len(name) - 5, -1, -1):
        if name[i] != '_' and name[i + 1:i + 4] == '___' and name[i + 4] != '_':
            return name[:i + 1]
    return name


def compatible(local: BtfTypes, lid: int, kernel: BtfTypes, kid: int, depth=0) -> bool:
    """Supported subset of pinned relo_core.c:145-223 (not strict C equality).

    UNKNOWN/unsupported kinds raise, so cannot be mistaken for weak absence.
    Integer width/signedness are intentionally NOT stricter than libbpf.
    """
    if depth > 32:
        raise Unsupported("prototype compatibility depth")
    a, b = local.base(lid), kernel.base(kid)
    if a['kind'] in ('ENUM', 'ENUM64') and b['kind'] in ('ENUM', 'ENUM64'):
        return True
    if a['kind'] != b['kind']:
        return False
    kind = a['kind']
    if kind in ('VOID', 'STRUCT', 'UNION', 'ENUM', 'FWD', 'ENUM64'):
        return True
    if kind == 'INT':
        return a['bits_offset'] == 0 and b['bits_offset'] == 0
    if kind == 'PTR':
        return compatible(local, a['type_id'], kernel, b['type_id'], depth + 1)
    if kind == 'FUNC_PROTO':
        aa, bb = a['params'], b['params']
        return (len(aa) == len(bb)
                and all(compatible(local, x['type_id'], kernel, y['type_id'], depth + 1)
                        for x, y in zip(aa, bb))
                and compatible(local, a['ret_type_id'], kernel, b['ret_type_id'], depth + 1))
    raise Unsupported(f"prototype kind {kind} unsupported")


@dataclass(frozen=True)
class ExternResolution:
    extern: str
    status: str
    kernel_name: str | None = None
    btf_id: int | None = None
    prototype_id: int | None = None
    detail: str = ''


def resolve_extern(reloc: Relocation, local: BtfTypes, kernel: BtfTypes) -> ExternResolution:
    if not reloc.undefined:
        raise Unsupported("external function must be undefined in ELF")
    lf = local.find(reloc.symbol, 'FUNC')
    if lf is None:
        raise ValueError("ELF extern has no object BTF FUNC")
    if lf.get('linkage') != 'extern':
        raise Unsupported('object_extern_func_linkage_unresolved')
    name = essential_name(reloc.symbol)
    kf = kernel.find(name, 'FUNC')
    if kf is None:
        # Module BTF is deliberately outside this built-in-only profile.
        return ExternResolution(reloc.symbol, 'unresolved', detail='kernel target absent; module fallback unmodeled')
    if not compatible(local, lf['type_id'], kernel, kf['type_id']):
        if reloc.weak:
            return ExternResolution(reloc.symbol, 'weak_unset', detail='libbpf weak prototype mismatch')
        raise ValueError("non-weak extern prototype mismatch")
    return ExternResolution(reloc.symbol, 'resolved', name, kf['id'], kf['type_id'])
