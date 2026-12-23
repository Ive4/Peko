"""Use the same pinned Windows GNU toolchain in CI and local desktop builds."""
import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

import build_inputs
from build_support import (ROOT, bundle_directory, clean_package_target_dir, download, host_arch,
                           host_system, resolve_target_dir, sha256, validate_binary_arch,
                           validate_cleanable_target_dir)

ARCHITECTURES = {'x64': 'x86_64', 'arm64': 'aarch64'}
WINDOWS_GNU_TARGETS = {arch: f'{cpu}-pc-windows-gnullvm' for arch, cpu in ARCHITECTURES.items()}
MINGW_TARGETS = {arch: f'{cpu}-w64-mingw32' for arch, cpu in ARCHITECTURES.items()}
WRAPPERS = {'CC': 'clang', 'CXX': 'clang++', 'AR': 'ar', 'RANLIB': 'ranlib', 'WINDRES': 'windres'}
RUNTIME_DLL = re.compile(
    r'(?:lib(?:c\+\+|unwind|gcc|stdc\+\+|winpthread)[\w-]*|'
    r'(?:msvcp|msvcr|vcruntime|concrt|vcomp)\d[\w-]*|msvcrt|ucrtbased)\.dll', re.IGNORECASE)


def llvm_mingw_identity():
    pin = build_inputs.approved()['upstream']['llvm_mingw']
    version = pin['version']
    if not re.fullmatch(r'[0-9]{8}', version) or set(pin['architectures']) != set(ARCHITECTURES):
        raise ValueError('Invalid approved LLVM-MinGW release')
    for arch, cpu in ARCHITECTURES.items():
        asset = pin['architectures'][arch]
        url = f'https://github.com/mstorsjo/llvm-mingw/releases/download/{version}/llvm-mingw-{version}-ucrt-{cpu}.zip'
        if asset.get('url') != url or not re.fullmatch(r'[0-9a-f]{64}', asset.get('sha256', '')):
            raise ValueError(f'Invalid approved LLVM-MinGW archive for {arch}')
    if snapshot := build_inputs.manifest():
        frozen = snapshot.get('upstream', {}).get('llvm_mingw', {})
        if {name: value for name, value in frozen.items() if name != 'resolution'} != pin:
            raise ValueError('LLVM-MinGW differs from the verified dependency snapshot')
    return pin


def extract_toolchain(archive, stage, name):
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        if len(members) > 50_000 or sum(entry.file_size for entry in members) > 4 * 1024**3:
            raise ValueError('LLVM-MinGW archive exceeds extraction limits')
        seen = set()
        for entry in members:
            path = entry.filename.rstrip('/')
            parts = path.split('/')
            if (parts[0] != name or any(part in ('', '..', '.') for part in parts)
                    or '\\' in path or ':' in path or path.casefold() in seen
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR)):
                raise ValueError('Invalid LLVM-MinGW archive member: ' + entry.filename)
            seen.add(path.casefold())
        source.extractall(stage)


def verify_tools(directory, arch):
    bin_dir = directory/'bin'
    required = [bin_dir/'clang.exe', bin_dir/'ld.lld.exe', bin_dir/'llvm-readobj.exe', directory/'include/windows.h']
    required.extend(bin_dir/f'{target}-{name}.exe' for target in MINGW_TARGETS.values() for name in WRAPPERS.values())
    if any(path.is_symlink() or not path.is_file() for path in required):
        raise ValueError('Incomplete LLVM-MinGW installation: ' + str(directory))
    validate_binary_arch(bin_dir/'llvm-readobj.exe', 'windows', arch)


def prepare_toolchain(arch, proxy):
    pin = llvm_mingw_identity()
    asset = pin['architectures'][arch]
    name = f"llvm-mingw-{pin['version']}-ucrt-{ARCHITECTURES[arch]}"
    digest = asset['sha256']
    # The hosted compiler cache walks Cargo's target directory and removes non-Cargo files.
    cache_root = Path(os.environ['RUNNER_TEMP']) if os.environ.get('GITHUB_ACTIONS') == 'true' else ROOT
    cache = cache_root/'target/windows-toolchain'
    directory = cache/f'{name}-{digest[:12]}'
    receipt = directory/'archive.sha256'
    if directory.exists():
        if directory.is_symlink() or not receipt.is_file() or receipt.read_text(encoding='ascii').strip() != digest:
            raise ValueError('Invalid LLVM-MinGW installation receipt: ' + str(directory))
    else:
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.llvm-', dir=cache) as temporary:
            stage = Path(temporary)
            archive = cache/f'{name}.zip'
            if not archive.is_file() or archive.is_symlink() or sha256(archive) != digest:
                archive = stage/archive.name
                download(asset['url'], archive, proxy, digest)
            extract_toolchain(archive, stage, name)
            payload = stage/name
            verify_tools(payload, arch)
            (payload/'archive.sha256').write_text(digest+'\n', encoding='ascii')
            try:
                payload.rename(directory)
            except OSError:
                # Another process may have published the verified install while we extracted it.
                if not receipt.is_file() or receipt.read_text(encoding='ascii').strip() != digest:
                    raise
        print(f'Prepared LLVM-MinGW {pin["version"]} UCRT for {arch} ({digest})', flush=True)
    verify_tools(directory, arch)
    return directory


def native_libclang(environment, arch):
    # LLVM-MinGW omits the libclang C API. Bindgen uses a separate host parser.
    if location := environment.get('LIBCLANG_PATH'):
        library = Path(location).resolve(strict=True)
        if library.is_dir():
            library /= 'libclang.dll'
    else:
        programs = environment.get('ProgramFiles')
        if not programs or not (library := Path(programs)/'LLVM/bin/libclang.dll').is_file():
            return None
    validate_binary_arch(library, 'windows', arch)
    environment['LIBCLANG_PATH'] = str(library)
    # Builtins such as the intrinsic headers must match the parser's LLVM version.
    resources = list((library.parent.parent/'lib/clang').glob('*/include/stddef.h'))
    if len(resources) == 1:
        return resources[0].parent.parent
    return None


def windows_gnu_environment(arch, env=None, proxy='') -> dict[str, str]:
    """Choose GNU tools for a Windows target, keeping the Rust and LLVM host tools native."""
    if host_system() != 'windows' or arch not in WINDOWS_GNU_TARGETS:
        raise ValueError('LLVM-MinGW setup requires Windows and a supported GNU target')
    native = host_arch()
    toolchain = prepare_toolchain(native, proxy)
    bin_dir = toolchain/'bin'
    environment = dict(os.environ if env is None else env)
    rust = build_inputs.tool_versions()['rust']
    rust_toolchain = f'{rust}-{WINDOWS_GNU_TARGETS[native]}'
    environment['RUSTUP_TOOLCHAIN'] = rust_toolchain
    rustup = shutil.which('rustup', path=environment.get('PATH'))
    if not rustup:
        raise FileNotFoundError('Rustup is required to locate '+rust_toolchain)
    rustc = Path(subprocess.check_output([rustup, 'which', '--toolchain', rust_toolchain, 'rustc'],
                                        env=environment, text=True, timeout=30).strip())
    pinned_path = [str(bin_dir), str(rustc.parent)]
    original_path = environment.get('PATH', '').split(os.pathsep)
    pinned_path_keys = {os.path.normcase(path) for path in pinned_path}
    environment['PATH'] = os.pathsep.join([*pinned_path, *(
        path for path in original_path if path and os.path.normcase(path) not in pinned_path_keys)])
    environment.update(RUSTC=str(rustc), CMAKE_GENERATOR='Ninja', CXXSTDLIB='c++', CXXSTDLIB_STATIC='1')
    resource_dir = native_libclang(environment, native)
    if resource_dir is None:
        resource_dir = Path(subprocess.check_output([bin_dir/'clang.exe', '-print-resource-dir'],
                                                    env=environment, text=True, timeout=30).strip())
        if not resource_dir.resolve().is_relative_to(toolchain.resolve()):
            raise ValueError('Clang resource directory is outside the verified toolchain')
    for platform in dict.fromkeys((native, arch)):
        target, mingw = WINDOWS_GNU_TARGETS[platform], MINGW_TARGETS[platform]
        commands = {key: str(bin_dir/f'{mingw}-{name}.exe') for key, name in WRAPPERS.items()}
        target_env = target.replace('-', '_')
        for key, command in commands.items():
            environment[f'{key}_{target_env}'] = command
            if f'{key}_{target}' in environment:
                environment[f'{key}_{target}'] = command
        environment[f'CARGO_TARGET_{target_env.upper()}_LINKER'] = commands['CC']
        clang_args = (f'--target={mingw} --sysroot="{toolchain.as_posix()}" '
                      f'-resource-dir="{resource_dir.as_posix()}" '
                      f'-isystem "{(toolchain/"include").as_posix()}"')
        environment[f'BINDGEN_EXTRA_CLANG_ARGS_{target_env}'] = clang_args
        if f'BINDGEN_EXTRA_CLANG_ARGS_{target}' in environment:
            environment[f'BINDGEN_EXTRA_CLANG_ARGS_{target}'] = clang_args
        if platform == arch:
            environment.update(commands, RC=commands['WINDRES'])
    return environment


def verify_runtime_imports(paths):
    """Reject Windows redistributable DLL dependencies in exported product binaries."""
    if host_system() != 'windows':
        raise ValueError('Windows runtime imports must be checked on the native build host')
    readobj = prepare_toolchain(host_arch(), '')/'bin/llvm-readobj.exe'
    for path in paths:
        imports = subprocess.check_output([readobj, '--coff-imports', path], text=True, timeout=60)
        dlls = re.findall(r'(?m)^  Name: (.+\.dll)$', imports, re.IGNORECASE)
        blocked = sorted({dll for dll in dlls if RUNTIME_DLL.fullmatch(dll)})
        if blocked:
            raise ValueError(f'{path.name} requires Windows runtime DLLs: {", ".join(blocked)}')
        print('Verified Windows runtime imports:', path.name, flush=True)


def local_package_plan(
    arch,
    *,
    native=None,
    proxy='',
    skip_resources=False,
    skip_installer=False,
    only_meow=False,
    meow_source_dir='',
    target_dir=None,
    stage_dir=None,
):
    """Build the ordered step list and output directory for Windows GNU packaging."""
    if arch not in WINDOWS_GNU_TARGETS:
        raise ValueError(f'Unsupported Windows GNU architecture: {arch}')
    if only_meow:
        if skip_resources:
            raise ValueError('--only-meow cannot be combined with --skip-resources')
        if skip_installer:
            raise ValueError('--only-meow cannot be combined with --skip-installer')
        del meow_source_dir  # Passed via MEOW_SOURCE_DIR during execution.
        step = [
            sys.executable, str(ROOT/'scripts/meow_build.py'), 'stage',
            '--system', 'windows', '--arch', arch,
        ]
        if proxy:
            step.extend(['--proxy', proxy])
        return [step], bundle_directory('windows', arch)/'resources'
    native = host_arch() if native is None else native
    if not skip_installer and arch != native:
        raise ValueError('Windows installer packaging requires a native build on the selected architecture')
    del meow_source_dir  # Passed via MEOW_SOURCE_DIR during execution.
    resolved_target_dir = resolve_target_dir(target_dir, ROOT/'target/desktop', ROOT)
    binaries_dir = (resolved_target_dir/'release'
                    if arch == native
                    else resolved_target_dir/WINDOWS_GNU_TARGETS[arch]/'release')
    steps = [
        [sys.executable, str(ROOT/'scripts/build_inputs.py'), 'resolve'],
    ]
    if not skip_resources:
        resource_command = [
            sys.executable, str(ROOT/'scripts/prepare-resources.py'),
            '--system', 'windows', '--arch', arch,
        ]
        if proxy:
            resource_command.extend(['--proxy', proxy])
        steps.append(resource_command)
    steps.append([
        'cargo', 'build', '--target-dir', str(resolved_target_dir),
        '-p', 'peko', '-p', 'peko-desktop-ui', '-p', 'peko-cli', '-p', 'peko-tun-launcher',
        '--release', '--locked', '--bins',
    ])
    if not skip_installer:
        stage = Path(stage_dir) if stage_dir else Path('<stage>')
        export_dir = stage/'export'
        build_dir = stage/'build'
        steps.append([
            sys.executable, '-X', 'utf8', '-c',
            'import sys; sys.path.insert(0, sys.argv[1]); import windows_gnu; '
            'windows_gnu._export_and_extract(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])',
            str(ROOT/'scripts'), arch, str(resolved_target_dir), str(binaries_dir), str(export_dir), str(build_dir),
        ])
        installer_command = [
            sys.executable, str(ROOT/'scripts/build-installer.py'),
            '--system', 'windows', '--arch', arch, '--prebuilt', str(build_dir),
        ]
        if proxy:
            installer_command.extend(['--proxy', proxy])
        steps.append(installer_command)
    return steps, binaries_dir


def _export_and_extract(arch, target_dir, binaries_dir, export_dir, build_dir):
    from build_support import cargo_messages
    from workflow_artifacts import export_build, extract_build, test_binaries

    cargo = shutil.which('cargo') or 'cargo'
    messages = cargo_messages([
        cargo, 'test', '--target-dir', str(target_dir),
        '-p', 'peko', '--test', 'core_integration',
        '--release', '--locked', '--no-run', '--message-format=json',
    ])
    tests = test_binaries(messages)
    archive = export_build('windows', arch, tests, Path(export_dir), binaries=Path(binaries_dir))
    extract_build(archive, Path(build_dir))


def package_windows(args):
    if host_system() != 'windows':
        raise ValueError('Windows local packaging requires a Windows host')
    if args.clean_target and args.skip_installer:
        raise ValueError('--clean-target cannot be combined with --skip-installer')
    if args.only_meow and args.clean_target:
        raise ValueError('--only-meow cannot be combined with --clean-target')
    native = host_arch()
    arch = args.arch or native
    resolved_target_dir = resolve_target_dir(args.target_dir, ROOT/'target/desktop', ROOT)
    if args.clean_target:
        validate_cleanable_target_dir(resolved_target_dir, ROOT)
    steps, binaries_dir = local_package_plan(
        arch,
        native=native,
        proxy=args.proxy,
        skip_resources=args.skip_resources,
        skip_installer=args.skip_installer,
        only_meow=args.only_meow,
        meow_source_dir=args.meow_source_dir,
        target_dir=resolved_target_dir,
    )
    if args.dry_run:
        print(f'Target architecture: {arch} (native: {native})', flush=True)
        if args.only_meow:
            print('Mode: only-meow', flush=True)
            print(f'Meow resources directory: {binaries_dir}', flush=True)
        else:
            print(f'Cargo target directory: {resolved_target_dir}', flush=True)
            print(f'Release binaries directory: {binaries_dir}', flush=True)
            if args.clean_target:
                print(f'Post-package cleanup: remove {resolved_target_dir}', flush=True)
        for index, step in enumerate(steps, start=1):
            print(f'[{index}/{len(steps)}] {subprocess.list2cmdline(step)}', flush=True)
        return 0

    if args.only_meow:
        environment = dict(os.environ, PYTHONUTF8='1', CARGO_INCREMENTAL='0')
        if args.meow_source_dir:
            environment['MEOW_SOURCE_DIR'] = str(Path(args.meow_source_dir).resolve(strict=True))
        for step in steps:
            subprocess.run(step, cwd=ROOT, env=environment, check=True)
        print('Windows Meow core ready:', binaries_dir, flush=True)
        return 0

    environment = windows_gnu_environment(arch, proxy=args.proxy)
    environment['CARGO_INCREMENTAL'] = '0'
    if args.meow_source_dir:
        environment['MEOW_SOURCE_DIR'] = str(Path(args.meow_source_dir).resolve(strict=True))
    if arch != native:
        environment['CARGO_BUILD_TARGET'] = WINDOWS_GNU_TARGETS[arch]

    def run_step(step):
        executable = step[0]
        if executable == 'cargo':
            resolved = shutil.which('cargo', path=environment['PATH'])
            if not resolved:
                raise FileNotFoundError('cargo')
            executable = resolved
        subprocess.run([executable, *step[1:]], cwd=ROOT, env=environment, check=True)

    if args.skip_installer:
        for step in steps:
            run_step(step)
        print('Windows binaries ready:', binaries_dir, flush=True)
        return 0

    dist_dir = ROOT/'dist'
    dist_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.win-stage-', dir=dist_dir) as temporary:
        staged_steps, binaries_dir = local_package_plan(
            arch,
            native=native,
            proxy=args.proxy,
            skip_resources=args.skip_resources,
            skip_installer=False,
            meow_source_dir=args.meow_source_dir,
            target_dir=resolved_target_dir,
            stage_dir=temporary,
        )
        for step in staged_steps:
            run_step(step)
    from build_support import package_filename, package_version
    version = package_version()
    installer = dist_dir/package_filename(version, f'windows-{arch}-setup.exe')
    checksum = installer.with_name(installer.name+'.sha256')
    print('Windows installer ready:', installer, flush=True)
    print('Windows installer checksum:', checksum, flush=True)
    if args.clean_target and clean_package_target_dir(resolved_target_dir, ROOT):
        print('Cleaned packaging target directory:', resolved_target_dir, flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('actions', 'run', 'package'))
    parser.add_argument('--arch', choices=WINDOWS_GNU_TARGETS)
    parser.add_argument('--proxy', default='')
    parser.add_argument('--skip-resources', action='store_true')
    parser.add_argument('--skip-installer', action='store_true')
    parser.add_argument('--only-meow', action='store_true')
    parser.add_argument('--meow-source-dir', default='')
    parser.add_argument('--target-dir', default='')
    parser.add_argument('--clean-target', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    arguments = sys.argv[1:]
    separator = arguments.index('--') if '--' in arguments else len(arguments)
    args = parser.parse_args(arguments[:separator])
    command = arguments[separator+1:]
    if args.operation == 'run' and not command:
        parser.error('run requires a command after --')
    if args.operation in ('actions', 'package') and separator < len(arguments):
        parser.error(f'{args.operation} does not accept a command')
    if args.operation != 'package' and (
        args.skip_resources or args.skip_installer or args.only_meow or args.meow_source_dir
        or args.target_dir or args.clean_target or args.dry_run
    ):
        parser.error('package options are only valid with the package operation')
    if args.operation == 'package':
        return package_windows(args)
    native = host_arch()
    arch = args.arch or native
    if args.operation == 'actions' and arch != native:
        parser.error('CI requires a native Windows GNU toolchain')
    environment = windows_gnu_environment(arch, proxy=args.proxy)
    if args.operation == 'run':
        if arch != native:
            environment['CARGO_BUILD_TARGET'] = WINDOWS_GNU_TARGETS[arch]
        executable = shutil.which(command[0], path=environment['PATH'])
        if not executable:
            raise FileNotFoundError(command[0])
        return subprocess.call([executable, *command[1:]], env=environment)
    with open(os.environ['GITHUB_PATH'], 'a', encoding='utf-8') as path_file:
        for tool in ('RUSTC', 'CC'):
            path_file.write(str(Path(environment[tool]).parent)+'\n')
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as environment_file:
        for key, value in environment.items():
            if key != 'PATH' and os.environ.get(key) != value:
                environment_file.write(f'{key}={value}\n')
    subprocess.run([environment['CC'], '--version'], check=True, env=environment, timeout=30)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
