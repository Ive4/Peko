"""Focused native system proxy/HTTP/TUN traffic checks on disposable Actions VMs."""
import argparse
import contextlib
import os
from pathlib import Path
import sys
import shutil
import tempfile
import subprocess

from build_support import ROOT, run, host_system

SYSTEM_PROXY_TEST = 'basic_system_proxy_and_tun'
APPLICATION_OUTBOUND_TEST = 'application_outbound_uses_exact_image_path'


@contextlib.contextmanager
def optional_proxy_smoke_fixture(test_case):
    if test_case == SYSTEM_PROXY_TEST:
        from ci_test_policy import proxy_benchmark
        from proxy_benchmark import fixture
        with fixture(benchmark=proxy_benchmark()) as proxy_environment:
            yield proxy_environment
    else:
        yield {}


def check(binary, bundle, test_case=SYSTEM_PROXY_TEST):
    from linux_guest_environment import is_disposable_test_environment
    if not is_disposable_test_environment():
        raise RuntimeError('Proxy/TUN checks require a disposable Actions runner or VM')
    system = host_system()
    resources = bundle/'resources'
    helper = bundle/('peko-tun-launcher.exe' if system == 'windows' else 'peko-tun-launcher')
    if system == 'macos' and bundle.suffix == '.app':
        resources = bundle/'Contents/Resources/resources'
        helper = bundle/'Contents/MacOS/peko-tun-launcher'
    env = dict(os.environ, CLASH_PROXY_SMOKE='1', MEOW_TEST_RESOURCES=str(resources.resolve()))
    cli = (bundle/'Contents/MacOS/peko-cli' if system == 'macos' and bundle.suffix == '.app'
           else bundle/('peko-cli.exe' if system == 'windows' else 'peko-cli'))
    env['MEOW_TEST_CLI'] = str(cli.resolve(strict=True))
    command = [binary, test_case, '--exact', '--ignored', '--nocapture']
    if system == 'linux':
        from ci_test_policy import linux_user_tests, proxy_benchmark
        sudo = ['sudo']
        user_tests = ['--with-user-tests'] if test_case == SYSTEM_PROXY_TEST and linux_user_tests() else []
        if os.environ.get('PEKO_LINUX_VM_ACCELERATION') == 'tcg':
            user_tests += ['--tcg']
        if test_case == SYSTEM_PROXY_TEST and proxy_benchmark():
            user_tests += ['--proxy-benchmark']
        installed = Path('/opt/peko')
        if bundle.resolve() != installed:
            # Install only the raw tested binaries/resources, never package in CI.
            if installed.exists():
                raise RuntimeError('Refusing to overwrite an existing installation')
            try:
                run(['sudo', 'mkdir', '-p', installed/'libexec'])
                run(['sudo', 'cp', '-a', str(bundle.resolve())+'/.', installed])
                run(['sudo', 'cp', '/usr/bin/resolvectl', installed/'libexec/resolvectl'])
                run(['sudo', 'chown', '-R', 'root:root', installed])
                run(['sudo', 'chown', 'root:root', '/opt'])
                run(['sudo', 'chmod', '-R', 'go-w', installed])
                run(['sudo', 'chmod', '0755', '/opt', installed])
                run([*sudo, sys.executable, ROOT/'scripts/test-linux-tun.py',
                     '--test-binary', binary, '--uid', os.getuid(), '--test-case', test_case,
                     *user_tests])
            finally:
                run(['sudo', 'rm', '-rf', installed])
        else:
            run([*sudo, sys.executable, ROOT/'scripts/test-linux-tun.py',
                 '--test-binary', binary, '--uid', os.getuid(), '--test-case', test_case,
                 *user_tests])
    elif system == 'macos':
        from macos_test_network import network_service
        report = ROOT/'target/macos-report'
        report.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='clash-proxy-smoke-') as temporary, network_service(report):
            # Mac's production service/bridge locates its bundled core relative
            # to current_exe, rather than the integration-test environment.
            # Preserve the installed app's seal; stage the unchanged test and
            # helper next to a link to its actual signed resources instead.
            stage = Path(temporary)
            shutil.copy2(binary, stage/'proxy-smoke')
            shutil.copy2(helper, stage/'peko-tun-launcher')
            if bundle.suffix != '.app':
                # Intel's raw Rust executable is unsigned until packaging.
                # Give this isolated test copy the same ad-hoc signature used
                # by build_app, preserving the exported prebuilt bytes.
                run(['/usr/bin/codesign', '--force', '--sign', '-', stage/'peko-tun-launcher'])
            run(['/usr/bin/codesign', '--verify', '--strict', stage/'peko-tun-launcher'])
            (stage/'resources').symlink_to(resources.resolve(), target_is_directory=True)
            command[0] = stage/'proxy-smoke'
            # Production helper and launchd service, ordinary-user client. Only
            # initial administrative installation is performed by runner sudo.
            run(['/usr/bin/sudo', '-n', stage/'peko-tun-launcher', '--macos-install-service', os.getuid()])
            with optional_proxy_smoke_fixture(test_case) as proxy_environment:
                run(command, env=dict(env, **proxy_environment),
                    timeout=360 if 'CLASH_PROXY_BENCHMARK_FIXTURE' in proxy_environment else 240)
    elif system == 'windows':
        from ci_test_policy import extended_tests
        from windows_ci import allow_ordinary_user_directory, run_unelevated, wait_unelevated_ready
        # CI tests raw binaries; Publish Release has already installed the
        # package and its service. Only remove the registration we created.
        query = subprocess.run(['sc.exe', 'query', 'Peko.Network'], capture_output=True)
        own_service = query.returncode == 1060
        if query.returncode not in (0, 1060):
            raise RuntimeError('Cannot inspect Windows network service')
        if own_service:
            run([helper, '--windows-service-install'])
        try:
            env['CLASH_EXPECT_UNELEVATED'] = '1'
            with optional_proxy_smoke_fixture(test_case) as proxy_environment:
                run_unelevated(command, dict(env, **proxy_environment),
                               timeout=360 if 'CLASH_PROXY_BENCHMARK_FIXTURE' in proxy_environment else 240)
                if 'CLASH_PAC_SMOKE_FIXTURE' in proxy_environment:
                    env['CLASH_PAC_SMOKE_FIXTURE'] = proxy_environment['CLASH_PAC_SMOKE_FIXTURE']
                if test_case == SYSTEM_PROXY_TEST and extended_tests():
                    run([helper, '--windows-service-stop'])
                    run_unelevated(command, env)
                    import json, socket, time
                    with tempfile.TemporaryDirectory(prefix='windows-service-crash-') as temporary:
                        allow_ordinary_user_directory(temporary)
                        ready = Path(temporary)/'ready.json'
                        crashed = {}
                        def kill_owner(kernel, process):
                            wait_unelevated_ready(kernel, process, ready)
                            crashed.update(json.loads(ready.read_text()))
                            if not kernel.TerminateProcess(process, 0xCAFE):
                                raise RuntimeError('Could not simulate ordinary GUI process loss')
                        run_unelevated(command, dict(env, CLASH_SERVICE_CRASH_REPORT=str(ready)),
                                       on_start=kill_owner, expected_code=0xCAFE)
                        deadline = time.monotonic()+15
                        for port in (crashed['controller'], crashed['mixed']):
                            while True:
                                with socket.socket() as listener:
                                    try:
                                        listener.bind(('127.0.0.1', port))
                                        break
                                    except OSError:
                                        if time.monotonic() >= deadline:
                                            raise RuntimeError('Service core survived its ordinary GUI owner')
                                        time.sleep(0.1)
                        deadline = time.monotonic()+10
                        while Path(crashed['temporary']).exists():
                            try:
                                shutil.rmtree(crashed['temporary'])
                            except OSError as error:
                                if getattr(error,'winerror',None) not in (5,32,145) or time.monotonic()>=deadline:
                                    raise
                                time.sleep(0.1)
                    run_unelevated(command, env)
        finally:
            if own_service:
                run([helper, '--windows-service-uninstall'])
    else:
        with optional_proxy_smoke_fixture(test_case) as proxy_environment:
            run(command, env=dict(env, **proxy_environment), timeout=240)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test-binary', type=Path, required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--test-case', default=SYSTEM_PROXY_TEST,
                        choices=(SYSTEM_PROXY_TEST, APPLICATION_OUTBOUND_TEST))
    args = parser.parse_args()
    check(args.test_binary.resolve(strict=True), args.bundle.resolve(strict=True), args.test_case)


if __name__ == '__main__':
    main()
