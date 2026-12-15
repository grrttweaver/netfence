"""The parts of a Mac build that cargo does not do. Called by build.sh.

bundle.py sdk <symbols.txt> <folder>           describe the system libraries to the linker
bundle.py app <folder> <version> <program>...  make Netfence.app from a program per processor
bundle.py zip <app> <file>                     pack it, keeping the program executable
"""
import pathlib
import plistlib
import shutil
import subprocess
import sys
import zipfile

HERE = pathlib.Path(__file__).parent
OLDEST_MACOS = "11.0"


def sdk(symbols, folder):
    libraries = {}
    for line in pathlib.Path(symbols).read_text().splitlines():
        if line.startswith("["):
            names = libraries.setdefault(line.strip("[]"), [])
        elif line and not line.startswith("#"):
            names.append(line)
    folder = pathlib.Path(folder)
    shutil.rmtree(folder, ignore_errors=True)
    for library, names in libraries.items():
        name = pathlib.PurePosixPath(library).name.split(".")[0]
        if "/Frameworks/" in library:
            files = [f"System/Library/Frameworks/{name}.framework/{name}.tbd"]
        elif name == "libSystem":
            files = [f"usr/lib/{n}.tbd" for n in ("libSystem", "libc", "libm", "libdispatch")]
        else:
            files = [f"usr/lib/{name}.tbd"]
        listed = ", ".join(f"'{n}'" for n in names)
        exports = f"exports:\n  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ {listed} ]\n" if names else ""
        for file in files:
            path = folder / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\n"
                f"install-name: '{library}'\n{exports}...\n"
            )


def app(folder, version, *programs):
    bundle = pathlib.Path(folder) / "Netfence.app"
    shutil.rmtree(bundle, ignore_errors=True)
    for part in ("MacOS", "Resources"):
        (bundle / "Contents" / part).mkdir(parents=True)
    program = bundle / "Contents/MacOS/netfence-gui"
    subprocess.run(["rcodesign", "macho-universal-create", "--output", program, *programs], check=True)
    program.chmod(0o755)
    shutil.copyfile(HERE / "icon.icns", bundle / "Contents/Resources/icon.icns")
    info = {
        "CFBundleName": "Netfence",
        "CFBundleDisplayName": "Netfence",
        "CFBundleIdentifier": "app.netfence.gui",
        "CFBundleExecutable": "netfence-gui",
        "CFBundleIconFile": "icon",
        "CFBundlePackageType": "APPL",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": OLDEST_MACOS,
        "LSApplicationCategoryType": "public.app-category.developer-tools",
        "NSHighResolutionCapable": True,
        # macOS asks before an app may reach machines on the same network, and shows this text.
        "NSLocalNetworkUsageDescription": "Netfence connects to your servers over SSH.",
    }
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    # Without a certificate. It only lets the program start: Macs with Apple processors refuse unsigned ones.
    subprocess.run(["rcodesign", "sign", bundle], check=True)


def pack(bundle, file):
    bundle = pathlib.Path(bundle)
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(bundle.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(bundle.parent))


if __name__ == "__main__":
    {"sdk": sdk, "app": app, "zip": pack}[sys.argv[1]](*sys.argv[2:])
