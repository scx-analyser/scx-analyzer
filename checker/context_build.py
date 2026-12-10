"""Consume D-owned scxa-kernel-build-v1 artifacts; never build or boot a kernel.

Hashes identify bytes, not producers. Only acquire_ci_build creates a build
credential after authenticated Actions association and trusted-main checks.
inspect_archive validates offline/PR files but grants no producer trust.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import zipfile

from .context import SOURCE_COMMIT, SOURCE_VERSION
from .context_binary import BtfTypes, Unsupported, decode_btf, digest, extract_program

REPOSITORY = 'scx-analyser/scx-analyzer'
WORKFLOW = '.github/workflows/validation-vm.yml'
FORMAT = 'scxa-kernel-build-v1'
ARTIFACT = 'kernel-build'
_SEAL = object()
_REQUIRED_CONFIG = ('CONFIG_X86_64', 'CONFIG_64BIT', 'CONFIG_BPF_SYSCALL', 'CONFIG_BPF_JIT',
                    'CONFIG_DEBUG_INFO_BTF', 'CONFIG_SCHED_CLASS_EXT')
_TOOLCHAIN = {'cc', 'clang', 'pahole', 'objcopy', 'libbpf', 'virtme-ng'}
# tools/lib/bpf/libbpf_version.h at SOURCE_COMMIT. The reviewed semantics
# apply to that in-tree library, not an arbitrary distro libbpf.
_LIBBPF_VERSION = '1.8'
_MAX_MEMBER = 256 * 1024 * 1024
_MAX_TOTAL = 1024 * 1024 * 1024


def _run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout


def _json_api(path):
    return json.loads(_run(['gh', 'api', '--hostname', 'github.com', path], text=True, encoding='utf-8'))


def _source_at(commit, file):
    result = _json_api(f'repos/{REPOSITORY}/contents/{file}?ref={commit}')
    return base64.b64decode(result['content'], validate=False)


def _positive(value, label):
    if type(value) is not int or value <= 0:
        raise ValueError(f'{label} must be a positive integer')
    return value


def _sha(value, length, label):
    if not isinstance(value, str) or not re.fullmatch(f'[0-9a-f]{{{length}}}', value):
        raise ValueError(f'{label} missing or malformed')
    return value


def _name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*', value):
        raise ValueError('invalid archive member path')
    if any(p in ('.', '..') for p in value.split('/')):
        raise ValueError('invalid archive member path')
    return value


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate manifest key: ' + key)
        result[key] = value
    return result


def _config(raw):
    values = {}
    for line in raw.decode('utf-8').splitlines():
        disabled = re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set', line)
        if disabled:
            key, value = disabled.group(1), 'n'
        elif line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
        else:
            continue
        if key in values:
            raise ValueError('duplicate kernel config entry')
        values[key] = value
    if any(values.get(c) != 'y' for c in _REQUIRED_CONFIG):
        raise Unsupported('required x86-64 SCX/BPF/BTF build support unresolved or disabled')


@dataclass(frozen=True)
class BuildArtifact:
    """Validated files only, never a KernelBuild credential."""
    manifest: dict
    files: tuple[tuple[str, bytes], ...]
    archive_sha256: str

    def read(self, name):
        return dict(self.files)[name]


def inspect_archive(archive: bytes) -> BuildArtifact:
    """Validate an offline D bundle without granting producer or boot trust."""
    try:
        return _inspect_archive(archive)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as exc:
        raise ValueError(f'invalid or unsupported build archive: {exc}') from exc


def _inspect_archive(archive: bytes) -> BuildArtifact:
    """Validate D's manifest and every payload without granting producer trust.

    Suitable for conditional analysis of PR evidence. Archive contents are read,
    never extracted; no test outcomes or verifier logs are decoded.
    """
    if not isinstance(archive, bytes) or len(archive) > _MAX_TOTAL:
        raise ValueError('unsupported archive bytes/size')
    if not zipfile.is_zipfile(BytesIO(archive)):
        raise ValueError('build archive is not a valid ZIP')
    with zipfile.ZipFile(BytesIO(archive)) as zf:
        entries = zf.infolist()
        if not entries or len(entries) > 512 or sum(i.file_size for i in entries) > _MAX_TOTAL:
            raise Unsupported('build archive exceeds supported size')
        names = []
        for info in entries:
            _name(info.filename[:-1] if info.is_dir() else info.filename)
            mode = stat.S_IFMT(info.external_attr >> 16)
            if (info.flag_bits & 1 or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or (mode != 0 and (mode == stat.S_IFDIR) != info.is_dir())
                    or (info.is_dir() and info.file_size != 0)
                    or info.file_size > _MAX_MEMBER):
                raise Unsupported('unsupported archive member type/size')
            names.append(info.filename)
        if len(set(names)) != len(names):
            raise ValueError('duplicate archive member')
        if 'manifest.json' not in names or zf.getinfo('manifest.json').file_size > 1024 * 1024:
            raise ValueError('build manifest missing/oversized')
        meta = json.loads(zf.read('manifest.json'), object_pairs_hook=_pairs)
        fields = {'format', 'kernel_version', 'kernel_commit', 'kernel_release',
                  'repository_commit', 'run_id', 'image', 'toolchain', 'files'}
        if not isinstance(meta, dict) or set(meta) != fields or meta['format'] != FORMAT:
            raise ValueError('unsupported build manifest format/fields')
        if (meta['kernel_version'], meta['kernel_commit']) != (SOURCE_VERSION, SOURCE_COMMIT):
            raise ValueError('build kernel pin mismatch')
        _sha(meta['repository_commit'], 40, 'repository commit')
        if not isinstance(meta['run_id'], str) or not re.fullmatch(r'[1-9][0-9]*', meta['run_id']):
            raise ValueError('manifest run identity malformed')
        if not isinstance(meta['kernel_release'], str) or not re.fullmatch(r'7\.1(?:\.0)?(?:[-+][A-Za-z0-9_.+-]*)?', meta['kernel_release']):
            raise Unsupported('unsupported recorded kernel release')
        if meta['image'] != 'bzImage':
            raise Unsupported('only the x86-64 bzImage profile is supported')
        tools = meta['toolchain']
        if (not isinstance(tools, dict) or set(tools) != _TOOLCHAIN
                or any(not isinstance(v, str) or not v.strip() or v != v.strip()
                       or '\n' in v or '\r' in v or v.lower() == 'unknown' for v in tools.values())):
            raise ValueError('toolchain identity missing or malformed')
        if tools['libbpf'] != _LIBBPF_VERSION:
            raise Unsupported('unsupported libbpf version for the pinned resolution semantics')
        records = meta['files']
        if not isinstance(records, dict):
            raise ValueError('manifest file bindings missing')
        required = {'bzImage', 'kernel.btf', 'notes', 'config', 'System.map', 'loader', 'libbpf.a'}
        if not required <= records.keys() or not any(n.startswith('objects/') and n.endswith('.bpf.o') for n in records):
            raise ValueError('required build files/program objects missing')
        if {i.filename for i in entries if not i.is_dir()} != set(records) | {'manifest.json'}:
            raise ValueError('archive/manifest file inventory mismatch')
        payload = []
        for name, record in sorted(records.items()):
            _name(name)
            if name == 'manifest.json' or not isinstance(record, dict) or set(record) != {'sha256', 'size'}:
                raise ValueError('invalid manifest file record')
            expected = _sha(record['sha256'], 64, 'file digest')
            size = _positive(record['size'], 'file size')
            if size > _MAX_MEMBER or zf.getinfo(name).file_size != size:
                raise ValueError('build file size mismatch: ' + name)
            raw = zf.read(name)
            if len(raw) != size or digest(raw) != expected:
                raise ValueError('build file digest mismatch: ' + name)
            payload.append((name, raw))
        _config(dict(payload)['config'])
    return BuildArtifact(meta, tuple(payload), digest(archive))


@dataclass(frozen=True)
class BuildProvenance:
    kernel_version: str
    kernel_commit: str
    repository_commit: str
    btf_sha256: str
    config_sha256: str
    image_sha256: str
    notes_sha256: str
    loader_sha256: str
    libbpf_sha256: str
    run_id: int
    artifact_id: int
    archive_sha256: str
    repository: str
    workflow_path: str
    workflow_id: int
    run_attempt: int
    trusted_main_commit: str
    kernel_release: str
    toolchain: tuple[tuple[str, str], ...]
    file_bindings: tuple[tuple[str, str, int], ...]
    runtime_kernel_verification: str = 'not_performed'


@dataclass(frozen=True, init=False)
class KernelBuild:
    """Producer credential; neither a manifest nor a caller flag can mint one."""
    btf: BtfTypes
    btf_sha256: str
    origin: str
    _objects: tuple[str, ...]
    _decoded_digest: str
    provenance: BuildProvenance
    _raw_objects: tuple[tuple[str, bytes], ...]
    _bpftool: str

    def __init__(self, btf, btf_sha256, origin, objects, provenance=None, *, bpftool='bpftool', _seal=None):
        if _seal is not _SEAL:
            raise TypeError('use acquire_ci_build; a caller cannot assert build trust')
        for key, value in {'btf': btf, 'btf_sha256': btf_sha256, 'origin': origin,
                           '_objects': tuple(h for h, _ in objects), '_decoded_digest': btf.snapshot_digest(),
                           '_raw_objects': tuple(objects), '_bpftool': bpftool, 'provenance': provenance}.items():
            object.__setattr__(self, key, value)

    def check(self, program, object_btf, kernel_btf, khash):
        if program.object_sha256 not in self._objects:
            raise ValueError('program object not present in authenticated build bundle')
        if (kernel_btf is not self.btf or khash != self.btf_sha256
                or self.btf.source_sha256 != self.btf_sha256 or self.btf.snapshot_digest() != self._decoded_digest):
            raise ValueError('kernel BTF changed after build association')
        if object_btf is None or object_btf.source_sha256 != program.object_sha256:
            raise ValueError('decoded object BTF not bound to this ELF')
        if object_btf.snapshot_digest() != object_btf.decoded_snapshot:
            raise ValueError('decoded object BTF changed')
        raw = dict(self._raw_objects)[program.object_sha256]
        with tempfile.TemporaryDirectory(prefix='scxa-checked-object-') as td:
            path = Path(td) / 'program.bpf.o'
            path.write_bytes(raw)
            if extract_program(path, program.name) != program:
                raise ValueError('program facts contradict authenticated ELF extraction')
            if decode_btf(path, bpftool=self._bpftool).snapshot_digest() != object_btf.snapshot_digest():
                raise ValueError('object BTF facts contradict authenticated ELF decoding')


def _timestamp(value):
    if not isinstance(value, str):
        raise ValueError('CI timestamp missing')
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None:
        raise ValueError('CI timestamp must include timezone')
    return result


def acquire_ci_build(run_id: int, artifact_id: int, *, bpftool='bpftool') -> KernelBuild:
    """Authenticate D's versioned artifact from a completed trusted-main run.

    Source text and step names are deliberately not pinned. Reviewed main and
    Actions are the producer boundary. Run conclusion and experiment outcomes
    are never inspected. This authenticates a BUILD, not a booted replay guest.
    """
    _positive(run_id, 'CI run ID')
    _positive(artifact_id, 'CI artifact ID')
    if bpftool != 'bpftool':
        raise ValueError('real CI predictions require the installed bpftool decoder; custom decoders are offline-only')
    try:
        run = _json_api(f'repos/{REPOSITORY}/actions/runs/{run_id}')
        artifact = _json_api(f'repos/{REPOSITORY}/actions/artifacts/{artifact_id}')
        if (run.get('id') != run_id or run.get('repository', {}).get('full_name') != REPOSITORY
                or run.get('head_repository', {}).get('full_name') != REPOSITORY
                or run.get('status') != 'completed' or run.get('event') not in ('push', 'workflow_dispatch')
                or run.get('path') != WORKFLOW or run.get('head_branch') != 'main'):
            raise Unsupported('only completed trusted-main push/dispatch runs can authenticate a build')
        revision = _sha(run.get('head_sha'), 40, 'CI revision')
        workflow_id = _positive(run.get('workflow_id'), 'workflow ID')
        attempt = _positive(run.get('run_attempt'), 'run attempt')
        attempt_started = run.get('run_started_at')
        if attempt > 1:
            specific = _json_api(f'repos/{REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}')
            if any(specific.get(k) != run.get(k) for k in
                   ('id', 'run_attempt', 'head_sha', 'workflow_id', 'path', 'status')):
                raise ValueError('CI run-attempt identity mismatch')
            attempt_started = specific.get('run_started_at')
        workflow = _json_api(f'repos/{REPOSITORY}/actions/workflows/{workflow_id}')
        if workflow.get('id') != workflow_id or workflow.get('path') != WORKFLOW:
            raise ValueError('CI workflow identity mismatch')
        association = artifact.get('workflow_run', {})
        repo_id = _positive(run['repository'].get('id'), 'repository ID')
        if _positive(run['head_repository'].get('id'), 'head repository ID') != repo_id:
            raise ValueError('CI head repository identity mismatch')
        if (artifact.get('id') != artifact_id or artifact.get('name') != ARTIFACT
                or artifact.get('expired') is not False or association.get('id') != run_id
                or association.get('head_sha') != revision or association.get('head_branch') != 'main'
                or association.get('repository_id') != repo_id or association.get('head_repository_id') != repo_id):
            raise ValueError('CI artifact/run/repository association mismatch')
        if _timestamp(artifact.get('created_at')) < _timestamp(attempt_started):
            raise Unsupported('artifact predates the current run attempt')
        if _positive(artifact.get('size_in_bytes'), 'artifact size') > _MAX_TOTAL:
            raise Unsupported('CI artifact exceeds supported size')
        main = _json_api(f'repos/{REPOSITORY}/git/ref/heads/main')
        main_sha = _sha(main.get('object', {}).get('sha'), 40, 'trusted main revision')
        ancestry = _json_api(f'repos/{REPOSITORY}/compare/{revision}...{main_sha}')
        if (ancestry.get('status') not in ('ahead', 'identical')
                or ancestry.get('base_commit', {}).get('sha') != revision
                or ancestry.get('merge_base_commit', {}).get('sha') != revision):
            raise Unsupported('CI producer revision is outside trusted main ancestry')
        if (_source_at(revision, 'KERNEL_COMMIT').decode().strip() != SOURCE_COMMIT
                or _source_at(revision, 'KERNEL_VERSION').decode().strip() != SOURCE_VERSION):
            raise ValueError('CI repository kernel pin mismatch')
        archive = _run(['gh', 'api', '--hostname', 'github.com', f'repos/{REPOSITORY}/actions/artifacts/{artifact_id}/zip'])
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unsupported(f'authenticated CI evidence unavailable: {exc}') from exc
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f'malformed CI association metadata: {exc}') from exc
    if artifact.get('digest') != 'sha256:' + digest(archive):
        raise ValueError('CI archive digest mismatch')
    bundle = inspect_archive(archive)
    meta, files = bundle.manifest, dict(bundle.files)
    if meta['repository_commit'] != revision or meta['run_id'] != str(run_id):
        raise ValueError('manifest repository/run identity mismatch')
    with tempfile.TemporaryDirectory(prefix='scxa-context-btf-') as td:
        path = Path(td) / 'kernel.btf'
        path.write_bytes(files['kernel.btf'])
        decoded = decode_btf(path, bpftool=bpftool)
    provenance = BuildProvenance(SOURCE_VERSION, SOURCE_COMMIT, revision,
        *(digest(files[n]) for n in ('kernel.btf', 'config', 'bzImage', 'notes', 'loader', 'libbpf.a')),
        run_id, artifact_id, bundle.archive_sha256, REPOSITORY, WORKFLOW, workflow_id, attempt, main_sha,
        meta['kernel_release'], tuple(sorted(meta['toolchain'].items())),
        tuple((n, r['sha256'], r['size']) for n, r in sorted(meta['files'].items())))
    objects = tuple((digest(raw), raw) for name, raw in bundle.files
                    if name.startswith('objects/') and name.endswith('.bpf.o'))
    return KernelBuild(decoded, digest(files['kernel.btf']),
        f'github_actions:{run_id}/{artifact_id}@{revision}', objects, provenance, _seal=_SEAL)
