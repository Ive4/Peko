"""Compile the unqualified macOS capture sources without signing or installation."""

import argparse
from pathlib import Path
import plistlib
import re
import subprocess
import sys

SOURCE = Path(__file__).resolve().parent
APP = 'Peko.app'
EXTENSION_ID = 'org.peko.desktop.capture'
MODULE = 'PekoCapture'
MINIMUM_MACOS = '14.0'
USAGE = 'Peko uses a transparent proxy to route selected applications.'


def target(architecture):
    machine = {'x64': 'x86_64', 'arm64': 'arm64'}.get(architecture)
    if machine is None:
        raise ValueError('Unsupported macOS architecture')
    return f'{machine}-apple-macos{MINIMUM_MACOS}'


def write_metadata(output, team, version):
    if not re.fullmatch(r'[A-Z0-9]{10}', team):
        raise ValueError('Expected a 10-character Apple team identifier')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('Expected a numeric macOS bundle version')
    group = f'{team}.{EXTENSION_ID}'
    bundle = output / APP / 'Contents/Library/SystemExtensions' / (EXTENSION_ID + '.systemextension')
    executable = bundle / 'Contents/MacOS/CaptureProvider'
    executable.parent.mkdir(parents=True)
    info = {
        'CFBundleIdentifier': EXTENSION_ID,
        'CFBundleName': 'Peko Application Capture',
        'CFBundleExecutable': executable.name,
        'CFBundlePackageType': 'SYSX',
        'CFBundleShortVersionString': version,
        'CFBundleVersion': version,
        'LSMinimumSystemVersion': MINIMUM_MACOS,
        'NSSystemExtensionUsageDescription': USAGE,
        'NetworkExtension': {
            'NEMachServiceName': group + '.provider',
            'NEProviderClasses': {
                'com.apple.networkextension.app-proxy': MODULE + '.TransparentProxyProvider',
            },
        },
    }
    (bundle / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
    resources = bundle / 'Contents/Resources'
    resources.mkdir()
    (resources / 'Qualification.json').write_bytes((SOURCE / 'Qualification.json').read_bytes())
    entitlements = {
        'com.apple.developer.networking.networkextension': ['app-proxy-provider-systemextension'],
        'com.apple.security.application-groups': [group],
    }
    (output / 'extension.entitlements').write_bytes(plistlib.dumps(entitlements))
    entitlements['com.apple.developer.system-extension.install'] = True
    (output / 'app.entitlements').write_bytes(plistlib.dumps(entitlements))
    return executable


def compile_candidate(output, architecture):
    if sys.platform != 'darwin':
        raise RuntimeError('A macOS SDK and Swift compiler are required')
    return [
        '/usr/bin/xcrun', '--sdk', 'macosx', 'swiftc',
        '-target', target(architecture),
        '-swift-version', '5',
        '-module-cache-path', str(output / 'module-cache'),
        '-module-name', MODULE,
        '-import-objc-header', str(SOURCE / 'PeerAuditToken.h'),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=('x64', 'arm64'), required=True)
    parser.add_argument('--team', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    swift = compile_candidate(output, args.arch)
    executable = write_metadata(output, args.team, args.version)
    shared = [SOURCE / name for name in ('CapturePolicy.swift', 'CaptureIdentity.swift')]
    subprocess.run([*swift, '-typecheck', *shared, SOURCE / 'CaptureManager.swift'], check=True)
    subprocess.run([
        *swift, *shared, SOURCE / 'TransparentProxyProvider.swift', SOURCE / 'main.swift',
        '-o', executable,
    ], check=True)


if __name__ == '__main__':
    main()
