"""Build the pinned Meow core and prepare verified Geo assets for desktops."""
import argparse
import os
from pathlib import Path
import shutil
import time
from build_support import host_system, ROOT, bundle_directory, copy_static, download_asset, host_arch, sha256, write_json
from build_inputs import SNAPSHOT, resource_release
from meow_build import stage_desktop_core


def prepare(system, arch, proxy='', *, only_meow=False):
    if system not in ('windows', 'linux', 'macos') or arch not in ('x64', 'arm64'):
        raise ValueError('Supported targets: windows/linux/macos, x64/arm64')
    bundle = bundle_directory(system, arch)
    resources = bundle/'resources'
    resources.mkdir(parents=True, exist_ok=True)
    stage_desktop_core(resources, system, arch, proxy)
    if only_meow:
        return resources
    release = resource_release('geo', resources/'geodata.json', proxy)
    records = []
    for remote, local in {'geoip.dat':'GeoIP.dat', 'geosite.dat':'GeoSite.dat', 'country.mmdb':'Country.mmdb', 'GeoLite2-ASN.mmdb':'ASN.mmdb'}.items():
        entry = next((a for a in release['assets'] if a['name'] == remote), None)
        if entry is None:
            raise ValueError('Geo release missing '+remote)
        # Reuse a verified database already prepared for a different platform or resolved snapshot.
        if not (resources/local).is_file():
            snapshot_dir = Path(os.environ.get('BUILD_INPUTS_DIR', SNAPSHOT))
            candidates = [
                snapshot_dir/'resources'/local,
                ROOT/'bundle/resources'/local,
                *list((ROOT/'bundle').glob(f'*/resources/{local}')),
            ]
            for cached in candidates:
                if cached.is_file() and sha256(cached) == entry.get('digest','')[7:].lower():
                    shutil.copy2(cached, resources/local)
                    break
        download_asset(entry, resources/local, proxy)
        records.append({'name':local,'source':entry['browser_download_url'],'sha256':entry['digest'][7:].lower(),'size':entry['size']})
    write_json(resources/'geodata.json', {'version':release['tag_name']+' | '+release['published_at'], 'updated':int(time.time()), 'files':records, 'release': release})
    copy_static(bundle)
    print('Verified core, four Geo databases and native detector notices prepared:', resources)
    return resources


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--system', choices=('windows','linux','macos'), default=host_system())
    parser.add_argument('--arch', choices=('x64','arm64'), default=host_arch())
    parser.add_argument('--proxy', default='')
    parser.add_argument('--only-meow', action='store_true')
    args = parser.parse_args()
    prepare(args.system, args.arch, args.proxy, only_meow=args.only_meow)


if __name__ == '__main__':
    main()
