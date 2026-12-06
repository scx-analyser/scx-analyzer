"""Narrow build association producer for the D3 context pair.

Collect uses an ALREADY BUILT kernel; it never builds one. An offline manifest
or matching hashes alone are not credentials. acquire_ci_build authenticates
the archive and checks the exact reviewed workflow/producer before admitting it.
No experiment logs/outcomes are consumed. Publish the workflow template only
after the D owner reviews it; no existing workflow is changed by this module.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from elftools.elf.elffile import ELFFile

from .context import SOURCE_COMMIT, SOURCE_VERSION
from .context_binary import BtfTypes, Unsupported, decode_btf, digest, extract_program

REPOSITORY = 'scx-analyser/scx-analyzer'
ROOT = Path(__file__).resolve().parents[1]
_SEAL = object()
_REQUIRED_CONFIG = ('CONFIG_BPF_SYSCALL', 'CONFIG_BPF_JIT', 'CONFIG_DEBUG_INFO_BTF', 'CONFIG_SCHED_CLASS_EXT')


def _run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout


def _json_api(path):
    return json.loads(_run(['gh', 'api', '--hostname', 'github.com', path], text=True))


def _source_at(commit, file):
    result = _json_api(f'repos/{REPOSITORY}/contents/{file}?ref={commit}')
    return base64.b64decode(result['content'], validate=False)


def _config(raw):
    values = {}
    for line in raw.decode('utf-8').splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
            if key in values:
                raise ValueError('duplicate kernel config entry')
            values[key] = value
    if any(values.get(c) != 'y' for c in _REQUIRED_CONFIG):
        raise Unsupported('required SCX/BPF/BTF build support unresolved or disabled')


@dataclass(frozen=True, init=False)
class KernelBuild:
    """Producer credential, not a JSON-loadable assertion or assurance flag."""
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
                           '_raw_objects': tuple(objects), '_bpftool': bpftool,
                           'provenance': provenance}.items():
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
        # A digest field on a caller-constructed ElfProgram/BtfTypes is not
        # proof. Re-derive both views from the actual authenticated ELF bytes.
        raw = dict(self._raw_objects)[program.object_sha256]
        with tempfile.TemporaryDirectory(prefix='scxa-checked-object-') as td:
            path = Path(td) / 'program.bpf.o'
            path.write_bytes(raw)
            if extract_program(path, program.name) != program:
                raise ValueError('program facts contradict authenticated ELF extraction')
            if decode_btf(path, bpftool=self._bpftool).snapshot_digest() != object_btf.snapshot_digest():
                raise ValueError('object BTF facts contradict authenticated ELF decoding')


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


def acquire_ci_build(run_id: int, artifact_id: int, *, bpftool='bpftool') -> KernelBuild:
    """Only authenticated outputs of the exact supplied CI template qualify.

    The template binds the pinned fresh kernel build, this producer and the
    unchanged D3 harness. A new workflow/producer revision needs code review.
    Existing historical bundles do not contain the required BTF collection.
    """
    if type(run_id) is not int or run_id <= 0 or type(artifact_id) is not int or artifact_id <= 0:
        raise ValueError('positive CI run/artifact IDs required')
    if bpftool != 'bpftool':
        raise ValueError('real CI predictions require the installed bpftool decoder; custom decoders are offline-only')
    try:
        run = _json_api(f'repos/{REPOSITORY}/actions/runs/{run_id}')
        artifact = _json_api(f'repos/{REPOSITORY}/actions/artifacts/{artifact_id}')
        if (run['repository']['full_name'] != REPOSITORY or run['status'] != 'completed'
                or run['event'] not in ('push', 'workflow_dispatch') or run['path'] != '.github/workflows/validation-vm.yml'
                or run.get('head_branch') != 'main'
                or artifact['workflow_run']['id'] != run_id or artifact['expired']
                or artifact['name'] != 'harness-results'):
            raise Unsupported('unsupported or unsuccessful CI producer/run')
        # D3 observations MUST NOT decide whether a prediction can be made.
        # Admit a completed failed run if raw capture/upload succeeded; ignore
        # the harness outcome and the run's overall conclusion.
        jobs = _json_api(f'repos/{REPOSITORY}/actions/runs/{run_id}/jobs?per_page=100')
        captures = [s for j in jobs['jobs'] for s in j.get('steps', [])
                    if s['name'] == 'Collect context kernel evidence']
        if len(captures) != 1 or captures[0]['conclusion'] != 'success':
            raise Unsupported('CI raw evidence collection did not complete')
        revision = run['head_sha']
        ancestry = _json_api(f'repos/{REPOSITORY}/compare/{revision}...main')
        if ancestry['status'] not in ('ahead', 'identical'):
            raise Unsupported('CI producer revision is outside trusted main ancestry')
        def text_bytes(raw):
            return raw.replace(b'\r\n', b'\n')
        template = text_bytes((ROOT / 'checker/context-ci-workflow.yml').read_bytes())
        if text_bytes(_source_at(revision, run['path'])) != template:
            raise Unsupported('CI workflow is not the reviewed context capture profile')
        for file in ('checker/__init__.py', 'checker/context.py',
                     'checker/context_build.py', 'checker/context_binary.py',
                     'validation/vm/run-selftests.sh', 'validation/harness/harness.py',
                     'validation/harness/loader.c'):
            if text_bytes(_source_at(revision, file)) != text_bytes((ROOT / file).read_bytes()):
                raise Unsupported('CI source producer changed: ' + file)
        if _source_at(revision, 'KERNEL_COMMIT').decode().strip() != SOURCE_COMMIT:
            raise ValueError('CI kernel source commit mismatch')
        if _source_at(revision, 'KERNEL_VERSION').decode().strip() != SOURCE_VERSION:
            raise ValueError('CI kernel version mismatch')
        archive = _run(['gh', 'api', '--hostname', 'github.com', f'repos/{REPOSITORY}/actions/artifacts/{artifact_id}/zip'])
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unsupported(f'authenticated CI evidence unavailable: {exc}') from exc
    if artifact.get('digest') != 'sha256:' + digest(archive):
        raise ValueError('CI archive digest mismatch')
    if not zipfile.is_zipfile(BytesIO(archive)):
        raise ValueError('CI evidence archive is not a valid ZIP')
    with zipfile.ZipFile(BytesIO(archive)) as zf:
        def read(name):
            if len([n for n in zf.namelist() if n == name]) != 1:
                raise Unsupported('CI context member missing/ambiguous: ' + name)
            info = zf.getinfo(name)
            if info.file_size > 128 * 1024 * 1024:
                raise Unsupported('CI evidence exceeds supported size')
            return zf.read(name)
        meta = json.loads(read('context-kernel/manifest.json'))
        btf, config = read('context-kernel/kernel.btf'), read('context-kernel/config')
        if (meta['format'] != 'scxa-context-build-v1' or meta['kernel_version'] != SOURCE_VERSION
                or meta['kernel_commit'] != SOURCE_COMMIT or meta['repository_commit'] != revision
                or meta['btf_sha256'] != digest(btf) or meta['config_sha256'] != digest(config)):
            raise ValueError('CI source/config/BTF provenance mismatch')
        if any(not isinstance(meta.get(key), str) or not re.fullmatch('[0-9a-f]{64}', meta[key])
               for key in ('btf_sha256', 'config_sha256', 'image_sha256', 'notes_sha256',
                           'loader_sha256', 'libbpf_sha256')):
            raise ValueError('CI build digest missing or malformed')
        _config(config)
        objects = meta['program_objects']
        if not isinstance(objects, dict) or not objects:
            raise ValueError('CI program-object binding missing')
        objects_raw = []
        for name, expected in sorted(objects.items()):
            if '/' in name or '\\' in name or not name.endswith('.bpf.o'):
                raise ValueError('invalid CI object member')
            raw = read('build/' + name)
            if digest(raw) != expected:
                raise ValueError('CI program object digest mismatch')
            objects_raw.append((expected, raw))
        if digest(read('build/loader')) != meta['loader_sha256']:
            raise ValueError('CI loader digest mismatch')
    with tempfile.TemporaryDirectory(prefix='scxa-context-btf-') as td:
        path = Path(td) / 'kernel.btf'
        path.write_bytes(btf)
        decoded = decode_btf(path, bpftool=bpftool)
    provenance = BuildProvenance(SOURCE_VERSION, SOURCE_COMMIT, revision, digest(btf), digest(config),
        meta['image_sha256'], meta['notes_sha256'], meta['loader_sha256'], meta['libbpf_sha256'],
        run_id, artifact_id, digest(archive))
    return KernelBuild(decoded, digest(btf), f'github_actions:{run_id}/{artifact_id}@{revision}', objects_raw,
                       provenance, bpftool=bpftool, _seal=_SEAL)


def collect(kernel_src: Path, output: Path):
    """Collect raw build/boot association after the existing CI build and pair.

    This performs one boot of the prebuilt image to compare raw BTF/notes. It
    never compiles a kernel. Local output remains untrusted until authenticated
    via acquire_ci_build and the reviewed workflow/producer profile.
    """
    ksrc = Path(kernel_src).resolve()
    pin = _run(['git', '-C', str(ksrc), 'rev-parse', 'HEAD'], text=True).strip()
    if pin != SOURCE_COMMIT:
        raise ValueError('kernel source HEAD mismatch')
    config = (ksrc / '.config').read_bytes()
    _config(config)
    with (ksrc / 'vmlinux').open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_X86_64':
            raise Unsupported('only x86-64 capture profile supported')
        btf_section, notes = elf.get_section_by_name('.BTF'), elf.get_section_by_name('.notes')
        if btf_section is None or notes is None:
            raise ValueError('vmlinux BTF/notes missing')
        raw_btf, raw_notes = btf_section.data(), notes.data()
    script = ("import base64,json,pathlib; p=pathlib.Path('/sys/kernel'); "
              "print('SCXA_CONTEXT_KERNEL '+json.dumps({'btf':base64.b64encode((p/'btf/vmlinux').read_bytes()).decode(),"
              "'notes':base64.b64encode((p/'notes').read_bytes()).decode()}))")
    log = _run(['vng', '--user', 'root', '--cpus', '2', '--memory', '2G', '--',
                'python3', '-c', script], cwd=ksrc, text=True, timeout=180)
    records = [json.loads(line[len('SCXA_CONTEXT_KERNEL '):]) for line in log.splitlines()
               if line.startswith('SCXA_CONTEXT_KERNEL ')]
    if len(records) != 1 or base64.b64decode(records[0]['btf'], validate=True) != raw_btf or base64.b64decode(records[0]['notes'], validate=True) != raw_notes:
        raise ValueError('running kernel BTF/notes do not match the built vmlinux')
    build = ROOT / 'validation/results/build'
    objects = {p.name: digest(p.read_bytes()) for p in sorted(build.glob('*.bpf.o'))}
    if not objects:
        raise ValueError('compiled D3 program objects missing')
    meta = {
        'format': 'scxa-context-build-v1', 'kernel_version': SOURCE_VERSION, 'kernel_commit': pin,
        'repository_commit': _run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip(),
        'btf_sha256': digest(raw_btf), 'notes_sha256': digest(raw_notes),
        'config_sha256': digest(config), 'image_sha256': digest((ksrc / 'arch/x86/boot/bzImage').read_bytes()),
        'loader_sha256': digest((build / 'loader').read_bytes()),
        'libbpf_sha256': digest((ksrc / 'tools/testing/selftests/sched_ext/build/obj/libbpf/libbpf.a').read_bytes()),
        'program_objects': objects,
    }
    output.mkdir(parents=True, exist_ok=False)
    (output / 'kernel.btf').write_bytes(raw_btf)
    (output / 'config').write_bytes(config)
    (output / 'manifest.json').write_text(json.dumps(meta, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-src', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    collect(args.kernel_src, args.output)


if __name__ == '__main__':
    main()
