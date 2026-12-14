import json
import plistlib
from pathlib import Path
import tempfile
import unittest

import build_capture


class CaptureBundleTests(unittest.TestCase):
    def test_unsigned_candidate_layout_and_entitlements(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            executable = build_capture.write_metadata(output, 'ABCDE12345', '0.7.3')
            extension = output / (
                'Peko.app/Contents/Library/SystemExtensions/'
                'org.peko.desktop.capture.systemextension'
            )
            self.assertEqual(executable, extension / 'Contents/MacOS/CaptureProvider')
            self.assertFalse(executable.exists())
            info = plistlib.loads((extension / 'Contents/Info.plist').read_bytes())
            self.assertEqual(info['CFBundlePackageType'], 'SYSX')
            self.assertEqual(info['CFBundleIdentifier'], 'org.peko.desktop.capture')
            self.assertEqual(info['CFBundleExecutable'], executable.name)
            self.assertEqual(info['LSMinimumSystemVersion'], '14.0')
            ne = info['NetworkExtension']
            self.assertEqual(ne['NEProviderClasses'], {
                'com.apple.networkextension.app-proxy': 'PekoCapture.TransparentProxyProvider',
            })
            for filename in ('app.entitlements', 'extension.entitlements'):
                entitlements = plistlib.loads((output / filename).read_bytes())
                self.assertEqual(
                    entitlements['com.apple.developer.networking.networkextension'],
                    ['app-proxy-provider-systemextension'],
                )
                group, = entitlements['com.apple.security.application-groups']
                self.assertTrue(ne['NEMachServiceName'].startswith(group + '.'))
                self.assertEqual(
                    'com.apple.developer.system-extension.install' in entitlements,
                    filename == 'app.entitlements',
                )
            self.assertFalse((extension / 'Contents/embedded.provisionprofile').exists())
            qualification = extension / 'Contents/Resources/Qualification.json'
            self.assertEqual(json.loads(qualification.read_bytes()), {'verifiedBuilds': []})

    def test_invalid_build_metadata_leaves_no_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            for team, version in [
                ('missing', '0.7.3'),
                ('ABCDE12345', '0.7.3-test.1'),
                ('ABCDE12345', '0.7.3\n'),
            ]:
                with self.subTest(team=team, version=version):
                    with self.assertRaises(ValueError):
                        build_capture.write_metadata(output, team, version)
            self.assertEqual(list(output.iterdir()), [])

    def test_link_target_matches_existing_desktop_baseline(self):
        self.assertEqual(build_capture.target('x64'), 'x86_64-apple-macos14.0')
        self.assertEqual(build_capture.target('arm64'), 'arm64-apple-macos14.0')
        with self.assertRaises(ValueError):
            build_capture.target('universal')


if __name__ == '__main__':
    unittest.main()
