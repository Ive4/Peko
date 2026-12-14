"""Native .app/DMG assembly from verified CI binaries; no Rust recompilation."""
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
from build_support import ROOT, package_filename, run, sha256, validate_binary_arch, write_json

APP_NAME = 'Peko.app'
BUNDLE_ID = 'org.peko.desktop'
UI_APP = Path('Contents/Helpers/Peko UI.app')
UI_BUNDLE_ID = BUNDLE_ID+'.renderer'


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
