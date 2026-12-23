"""Native .app/DMG assembly and local macOS package orchestration."""
import argparse
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from build_support import (ROOT, bundle_directory, clean_package_target_dir, host_arch, host_system,
                           package_filename, package_version, resolve_target_dir, run, sha256,
                           validate_binary_arch, validate_cleanable_target_dir, write_json)

APP_NAME = 'Peko.app'
INSTALL_COMMAND = ROOT/'installer/install-and-open.command'
BUNDLE_ID = 'org.peko.desktop'
UI_APP = Path('Contents/Helpers/Peko UI.app')
UI_BUNDLE_ID = BUNDLE_ID+'.renderer'
MACOS_TARGETS = {'x64': 'x86_64-apple-darwin', 'arm64': 'aarch64-apple-darwin'}


def disk_image(arguments, timeout=120):
    """Retry only DiskImages' transient busy error, within one total deadline."""
    command = ['/usr/bin/hdiutil', *(str(value) for value in arguments)]
    deadline = time.monotonic()+timeout
    for attempt in range(5):
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=remaining)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        sys.stdout.flush()
        sys.stderr.flush()
        if result.returncode == 0:
            return result
        if 'Resource busy' not in result.stdout+result.stderr or attempt == 4:
            raise subprocess.CalledProcessError(result.returncode, command,
                                                result.stdout, result.stderr)
        print(f'DiskImages resource busy; retry {attempt+1}/4', flush=True)
        time.sleep(min(attempt+1, max(0, deadline-time.monotonic())))


def build_app(payload, destination, version, arch):
    contents = destination/'Contents'
    binaries, resources = contents/'MacOS', contents/'Resources'
    binaries.mkdir(parents=True)
    resources.mkdir()
    for name in ('peko', 'peko-tun-launcher', 'peko-cli'):
        validate_binary_arch(payload/name, 'macos', arch)
        shutil.copy2(payload/name, binaries/name)
        (binaries/name).chmod(0o755)
    shutil.copytree(payload/'resources', resources/'resources')
    shutil.copy2(payload/'LICENSE', resources/'LICENSE')
    info = {'CFBundleIdentifier': BUNDLE_ID, 'CFBundleName': 'Peko',
            'CFBundleDisplayName': 'Peko', 'CFBundleExecutable': 'peko',
            'CFBundlePackageType': 'APPL', 'CFBundleShortVersionString': version.split('-')[0],
            'CFBundleVersion': version.split('-')[0], 'PekoVersion': version,
            'CFBundleIconFile': 'AppIcon', 'LSMinimumSystemVersion': '14.0',
            'NSHighResolutionCapable': True, 'NSSupportsAutomaticGraphicsSwitching': True}
    (contents/'Info.plist').write_bytes(plistlib.dumps(info))
    # Launch Services must know this is an agent before the renderer executes.
    # Sharing the owner's bundle identity and changing activation policy later
    # can leave an additional Dock/recent-app entry after each relaunch.
    helper = destination/UI_APP
    helper_binary = helper/'Contents/MacOS/peko-desktop-ui'
    helper_binary.parent.mkdir(parents=True)
    validate_binary_arch(payload/'peko-desktop-ui','macos',arch)
    shutil.copy2(payload/'peko-desktop-ui',helper_binary)
    helper_binary.chmod(0o755)
    helper_info = {key:value for key,value in info.items() if key != 'CFBundleIconFile'}
    helper_info.update(CFBundleIdentifier=UI_BUNDLE_ID,CFBundleExecutable='peko-desktop-ui',LSUIElement=True)
    (helper/'Contents/Info.plist').write_bytes(plistlib.dumps(helper_info))
    iconset = destination.parent/'AppIcon.iconset'
    iconset.mkdir()
    macos_icon = ROOT/'resources/icons/app-macos.png'
    icon_source = macos_icon if macos_icon.is_file() else ROOT/'resources/icons/app.png'
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            name = f'icon_{size}x{size}'+('@2x' if scale == 2 else '')+'.png'
            run(['/usr/bin/sips', '-z', size*scale, size*scale, icon_source, '--out', iconset/name], stdout=subprocess.DEVNULL)
    run(['/usr/bin/iconutil', '-c', 'icns', iconset, '-o', resources/'AppIcon.icns'])
    shutil.rmtree(iconset)
    identity = os.environ.get('MACOS_SIGNING_IDENTITY', '-')
    core_binary = resources/'resources/meow'
    for binary in (core_binary, helper_binary, helper, binaries/'peko-tun-launcher', binaries/'peko-cli', binaries/'peko'):
        command = ['/usr/bin/codesign', '--force', '--sign', identity]
        if identity != '-': command += ['--options', 'runtime', '--timestamp']
        run([*command, binary])
    # The old updater opens this path before replacing its own app bundle.
    core_binary.with_name('mihomo').symlink_to(core_binary.name)
    # Signing changes the Mach-O bytes tracked by the installed manifest.
    core_manifest = resources/'resources/core.json'
    import json
    core = json.loads(core_manifest.read_text())
    core['exe_sha256'] = sha256(core_binary)
    write_json(core_manifest, core)
    command = ['/usr/bin/codesign', '--force', '--sign', identity]
    if identity != '-': command += ['--options', 'runtime', '--timestamp']
    run([*command, destination])
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', destination])
    return destination


def build_dmg(payload, version, arch):
    artifact = ROOT/'dist'/package_filename(version, f'macos-{arch}.dmg')
    with tempfile.TemporaryDirectory(prefix='clash-macos-') as temporary:
        root = Path(temporary)
        contents = root/'contents'
        contents.mkdir()
        build_app(payload, contents/APP_NAME, version, arch)
        (contents/'Applications').symlink_to('/Applications')
        command = contents/'Install and Open.command'
        shutil.copyfile(INSTALL_COMMAND, command)
        command.chmod(0o755)
        candidates = []
        failures = []
        for image_format, options in (
            ('ULMO', []),
            ('UDBZ', []),
            ('ULFO', []),
            ('UDZO', ['-imagekey', 'zlib-level=9']),
        ):
            image = root/(image_format+'.dmg')
            started = time.monotonic()
            try:
                disk_image(['create', '-volname', 'Peko', '-srcfolder', contents,
                            '-fs', 'HFS+', '-format', image_format, *options, '-ov', image],
                           timeout=300)
                size = image.stat().st_size
                if size <= 0:
                    raise ValueError('DiskImages produced an empty image')
                disk_image(['verify', image])
            except (subprocess.SubprocessError, OSError, ValueError) as error:
                failures.append(f'{image_format}: {error}')
                print(f'DMG compression {image_format} failed: {error}', flush=True)
                continue
            print(f'DMG compression {image_format}: {size} bytes, '
                  f'{time.monotonic()-started:.2f} seconds', flush=True)
            candidates.append(image)
            if image_format == 'ULMO':
                break
        if not candidates:
            raise RuntimeError('No verified DMG compression candidate: '+'; '.join(failures))
        selected = min(candidates, key=lambda image: image.stat().st_size)
        print('Selected DMG compression: '+selected.stem, flush=True)
        partial = artifact.with_name(artifact.name+'.partial')
        try:
            shutil.copyfile(selected, partial)
            partial.replace(artifact)
        finally:
            partial.unlink(missing_ok=True)
    profile = os.environ.get('MACOS_NOTARY_PROFILE')
    if profile:
        if os.environ.get('MACOS_SIGNING_IDENTITY', '-') == '-':
            raise ValueError('Notarization requires a Developer ID signing identity')
        run(['/usr/bin/xcrun', 'notarytool', 'submit', artifact, '--keychain-profile', profile, '--wait'])
        run(['/usr/bin/xcrun', 'stapler', 'staple', artifact])
        run(['/usr/bin/xcrun', 'stapler', 'validate', artifact])
    return artifact


def default_target_dir(toolchain='') -> Path:
    if toolchain == 'ohm' or toolchain.startswith('ohm-'):
        return ROOT/'target/desktop'
    return ROOT/'target/desktop-package'


def macos_build_environment(
    arch,
    *,
    native=None,
    toolchain='',
    meow_source_dir='',
    signing_identity='',
    env=None,
) -> dict[str, str]:
    """Configure environment variables and validate the selected macOS Rust toolchain."""
    if host_system() != 'macos' or arch not in MACOS_TARGETS:
        raise ValueError('macOS build setup requires macOS and a supported target architecture')
    native = host_arch() if native is None else native
    environment = dict(os.environ if env is None else env)
    homebrew_bin = Path('/opt/homebrew/bin')
    path_entries = [entry for entry in environment.get('PATH', '').split(os.pathsep) if entry]
    if homebrew_bin.is_dir() and str(homebrew_bin) not in path_entries:
        path_entries.append(str(homebrew_bin))
    environment['PATH'] = os.pathsep.join(path_entries)

    import build_inputs
    selected_toolchain = toolchain or f"{build_inputs.tool_versions()['rust']}-{MACOS_TARGETS[native]}"
    rustup = shutil.which('rustup', path=environment.get('PATH'))
    if not rustup:
        raise FileNotFoundError('rustup is required to locate ' + selected_toolchain)
    subprocess.run(
        [rustup, 'which', '--toolchain', selected_toolchain, 'rustc'],
        env=environment, check=True, stdout=subprocess.DEVNULL, timeout=30,
    )
    environment['RUSTUP_TOOLCHAIN'] = selected_toolchain
    environment['CARGO_INCREMENTAL'] = '0'
    environment['MACOSX_DEPLOYMENT_TARGET'] = '14.0'
    environment['PYTHONUTF8'] = '1'
    if arch != native:
        environment['CARGO_BUILD_TARGET'] = MACOS_TARGETS[arch]
    if meow_source_dir:
        environment['MEOW_SOURCE_DIR'] = str(Path(meow_source_dir).resolve(strict=True))
    if signing_identity:
        environment['MACOS_SIGNING_IDENTITY'] = signing_identity
    return environment


def local_package_plan(
    arch,
    *,
    native=None,
    proxy='',
    skip_resources=False,
    skip_installer=False,
    only_meow=False,
    meow_source_dir='',
    toolchain='',
    target_dir=None,
    stage_dir=None,
):
    """Build the ordered step list and output directory for macOS packaging."""
    if arch not in MACOS_TARGETS:
        raise ValueError(f'Unsupported macOS architecture: {arch}')
    if only_meow:
        if skip_resources:
            raise ValueError('--only-meow cannot be combined with --skip-resources')
        if skip_installer:
            raise ValueError('--only-meow cannot be combined with --skip-installer')
        del meow_source_dir  # Passed via MEOW_SOURCE_DIR during execution.
        step = [
            sys.executable, str(ROOT/'scripts/meow_build.py'), 'stage',
            '--system', 'macos', '--arch', arch,
        ]
        if proxy:
            step.extend(['--proxy', proxy])
        return [step], bundle_directory('macos', arch)/'resources'
    native = host_arch() if native is None else native
    if not skip_installer and arch != native:
        raise ValueError('macOS installer packaging requires a native build on the selected architecture')
    del meow_source_dir  # Passed via MEOW_SOURCE_DIR during execution.
    resolved_target_dir = resolve_target_dir(target_dir, default_target_dir(toolchain), ROOT)
    binaries_dir = (resolved_target_dir/'release'
                    if arch == native
                    else resolved_target_dir/MACOS_TARGETS[arch]/'release')
    steps = []
    if not skip_installer:
        resolve_command = [sys.executable, str(ROOT/'scripts/build_inputs.py'), 'resolve']
        if proxy:
            resolve_command.extend(['--proxy', proxy])
        steps.append(resolve_command)
    if not skip_resources:
        resource_command = [
            sys.executable, str(ROOT/'scripts/prepare-resources.py'),
            '--system', 'macos', '--arch', arch,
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
            'import sys; sys.path.insert(0, sys.argv[1]); import macos_package; '
            'macos_package._export_and_extract(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])',
            str(ROOT/'scripts'), arch, str(resolved_target_dir), str(binaries_dir), str(export_dir), str(build_dir),
        ])
        steps.append([
            sys.executable, str(ROOT/'scripts/build-installer.py'),
            '--system', 'macos', '--arch', arch, '--prebuilt', str(build_dir),
        ])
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
    archive = export_build('macos', arch, tests, Path(export_dir), binaries=Path(binaries_dir))
    extract_build(archive, Path(build_dir))


def package_macos(args):
    if host_system() != 'macos':
        raise ValueError('macOS local packaging requires a macOS host')
    if args.clean_target and args.skip_installer:
        raise ValueError('--clean-target cannot be combined with --skip-installer')
    if args.only_meow and args.clean_target:
        raise ValueError('--only-meow cannot be combined with --clean-target')
    native = host_arch()
    arch = args.arch or native
    resolved_target_dir = resolve_target_dir(
        args.target_dir, default_target_dir(args.toolchain), ROOT
    )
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
        toolchain=args.toolchain,
        target_dir=resolved_target_dir,
    )
    if args.dry_run:
        import build_inputs
        selected_toolchain = (
            f"{build_inputs.tool_versions()['rust']}-{MACOS_TARGETS[native]}"
            if args.only_meow or not args.toolchain
            else args.toolchain
        )
        print(f'Target architecture: {arch} (native: {native})', flush=True)
        print(f'Rust toolchain: {selected_toolchain}', flush=True)
        if args.only_meow:
            print('Mode: only-meow', flush=True)
            print(f'Meow resources directory: {binaries_dir}', flush=True)
        else:
            print(f'Cargo target directory: {resolved_target_dir}', flush=True)
            print(f'Release binaries directory: {binaries_dir}', flush=True)
            if args.clean_target:
                print(f'Post-package cleanup: remove {resolved_target_dir}', flush=True)
        for index, step in enumerate(steps, start=1):
            print(f'[{index}/{len(steps)}] {shlex.join(step)}', flush=True)
        return 0

    environment = macos_build_environment(
        arch,
        native=native,
        toolchain='' if args.only_meow else args.toolchain,
        meow_source_dir=args.meow_source_dir,
        signing_identity=args.signing_identity,
    )

    def run_step(step):
        executable = step[0]
        if executable == 'cargo':
            resolved = shutil.which('cargo', path=environment['PATH'])
            if not resolved:
                raise FileNotFoundError('cargo')
            executable = resolved
        subprocess.run([executable, *step[1:]], cwd=ROOT, env=environment, check=True)

    if args.only_meow:
        for step in steps:
            run_step(step)
        print('macOS Meow core ready:', binaries_dir, flush=True)
        return 0

    if args.skip_installer:
        for step in steps:
            run_step(step)
        print('macOS binaries ready:', binaries_dir, flush=True)
        return 0

    dist_dir = ROOT/'dist'
    dist_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.mac-stage-', dir=dist_dir) as temporary:
        staged_steps, binaries_dir = local_package_plan(
            arch,
            native=native,
            proxy=args.proxy,
            skip_resources=args.skip_resources,
            skip_installer=False,
            meow_source_dir=args.meow_source_dir,
            toolchain=args.toolchain,
            target_dir=resolved_target_dir,
            stage_dir=temporary,
        )
        for step in staged_steps:
            run_step(step)
    version = package_version()
    artifact = dist_dir/package_filename(version, f'macos-{arch}.dmg')
    checksum = artifact.with_name(artifact.name+'.sha256')
    print('macOS DMG ready:', artifact, flush=True)
    print('macOS DMG checksum:', checksum, flush=True)
    if args.clean_target and clean_package_target_dir(resolved_target_dir, ROOT):
        print('Cleaned packaging target directory:', resolved_target_dir, flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('package',))
    parser.add_argument('--arch', choices=tuple(MACOS_TARGETS))
    parser.add_argument('--proxy', default='')
    parser.add_argument('--skip-resources', action='store_true')
    parser.add_argument('--skip-installer', action='store_true')
    parser.add_argument('--only-meow', action='store_true')
    parser.add_argument('--meow-source-dir', default='')
    parser.add_argument('--toolchain', default='')
    parser.add_argument('--signing-identity', default='')
    parser.add_argument('--target-dir', default='')
    parser.add_argument('--clean-target', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    return package_macos(args)


if __name__ == '__main__':
    raise SystemExit(main())
