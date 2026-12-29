"""Build a self-contained Roblox APK patched for unrooted Qyvex injection.

Merges the x86_64 split libraries into the base APK, strips the required
ABI split declaration from the binary manifest, adds libQyvex.so as a
DT_NEEDED of libroblox.so without shifting any virtual address, and signs the
result.

The DT_NEEDED entry is injected in place: the unused libOpenMAXAL.so NEEDED
string (zero imported XA_ symbols) is overwritten with libQyvex.so inside
.dynstr. libroblox.so keeps the exact same size, section addresses, and
segment layout, so Qyvex's Roblox offsets stay valid. The native module is
repackaged as libQyvex.so with a matching DT_SONAME.
"""
import argparse
import glob
import os
import shutil
import struct
import subprocess
import sys
import zipfile

DT_NEEDED = 1
REPLACED_LIBRARY = b"libOpenMAXAL.so"
INJECTED_LIBRARY = b"libQyvex.so"
NATIVE_SOURCE_NAME = b"libQyvexAndroid.so"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def patch_manifest_remove_attr(data: bytes, attr_name: str) -> bytes:
    data = bytearray(data)
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValueError("not an Android binary XML")

    def parse_pool(pos: int):
        typ, hs, _ = struct.unpack_from("<HHI", data, pos)
        if typ != 0x0001:
            raise ValueError("string pool not found")
        cnt, _, flags, strstart, _ = struct.unpack_from("<IIIII", data, pos + 8)
        offs = struct.unpack_from("<%dI" % cnt, data, pos + hs)
        utf8 = bool(flags & 0x100)
        base = pos + strstart
        out = []
        for off in offs:
            q = base + off
            if utf8:
                b = data[q]
                q += 1
                if b & 0x80:
                    q += 1
                b2 = data[q]
                q += 1
                if b2 & 0x80:
                    b2 = ((b2 & 0x7F) << 8) | data[q]
                    q += 1
                out.append(data[q:q + b2].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, q)[0]
                q += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, q)[0]
                    q += 2
                out.append(data[q:q + n * 2].decode("utf-16-le", "replace"))
        return out

    strings = parse_pool(8)
    pos = 8
    while pos < len(data):
        typ, _, sz = struct.unpack_from("<HHI", data, pos)
        if typ == 0x0102:
            _, name_idx = struct.unpack_from("<II", data, pos + 16)
            if strings[name_idx] == "manifest":
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
                for i in range(attr_count):
                    ap = pos + 16 + attr_start + i * attr_size
                    an = struct.unpack_from("<I", data, ap + 4)[0]
                    if strings[an] == attr_name:
                        del data[ap:ap + attr_size]
                        struct.pack_into("<H", data, pos + 28, attr_count - 1)
                        struct.pack_into("<I", data, pos + 4, sz - attr_size)
                        struct.pack_into("<I", data, 4, len(data))
                        return bytes(data)
        if sz == 0:
            break
        pos += sz
    raise ValueError("attribute %s not found" % attr_name)


def _sections(out: bytearray):
    e_shoff = struct.unpack_from("<Q", out, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", out, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", out, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", out, 0x3E)[0]
    shstr = struct.unpack_from("<Q", out, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    shstr_size = struct.unpack_from("<Q", out, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
    raw = bytes(out[shstr:shstr + shstr_size])
    sections = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", out, off)[0]
        end = raw.find(b"\0", name_off)
        name = raw[name_off:end].decode("latin1")
        sections[name] = struct.unpack_from("<IIQQQQ", out, off)
    return sections


def patch_libroblox_so(data: bytes) -> bytes:
    out = bytearray(data)
    if bytes(out[:4]) != b"\x7fELF" or out[4] != 2 or out[5] != 1:
        raise ValueError("expected ELF64 little-endian shared library")

    sections = _sections(out)
    dynstr_off, dynstr_size = sections[".dynstr"][4], sections[".dynstr"][5]
    dyn_off, dyn_size = sections[".dynamic"][4], sections[".dynamic"][5]

    def read_dynstr(offset: int) -> bytes:
        if offset < 0 or offset >= dynstr_size:
            raise ValueError("string offset out of range: 0x%x" % offset)
        end = out.find(b"\0", dynstr_off + offset, dynstr_off + dynstr_size)
        return bytes(out[dynstr_off + offset:end])

    slot = None
    old_value = None
    for i in range(dyn_size // 16):
        tag, val = struct.unpack_from("<QQ", out, dyn_off + i * 16)
        if tag == DT_NEEDED and read_dynstr(val) == REPLACED_LIBRARY:
            slot = dyn_off + i * 16
            old_value = val
            break
    if slot is None:
        raise ValueError("%s DT_NEEDED slot not found" % REPLACED_LIBRARY.decode())
    if bytes(out).find(INJECTED_LIBRARY + b"\0") != -1:
        raise ValueError("libQyvex.so already present")

    # Overwrite the unused NEEDED string with a shorter one; leftover bytes are
    # zeroed and the DT_NEEDED offset itself does not change.
    old_len = len(REPLACED_LIBRARY) + 1
    new_bytes = INJECTED_LIBRARY + b"\0"
    if len(new_bytes) > old_len:
        raise ValueError("replacement NEEDED name does not fit in the old slot")
    str_pos = dynstr_off + old_value
    out[str_pos:str_pos + old_len] = new_bytes + b"\0" * (old_len - len(new_bytes))
    return bytes(out)


def patch_native_soname(data: bytes) -> bytes:
    out = bytearray(data)
    old = NATIVE_SOURCE_NAME + b"\0"
    new = INJECTED_LIBRARY + b"\0"
    count = out.count(old)
    if count != 1:
        raise ValueError("expected exactly one %s string in native module, found %d" % (
            NATIVE_SOURCE_NAME.decode(), count))
    pos = out.find(old)
    if len(new) > len(old):
        raise ValueError("new SONAME does not fit")
    out[pos:pos + len(old)] = new + b"\0" * (len(old) - len(new))
    return bytes(out)


def build_java_dex(java_src: str, android_jar: str, build_tools: str, jdk: str, work: str):
    classes_dir = os.path.join(work, "java_classes")
    dex_dir = os.path.join(work, "java_dex")
    for d in (classes_dir, dex_dir):
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(d)

    sources = sorted(glob.glob(os.path.join(java_src, "com", "qyvex", "*.java")))
    if not sources:
        raise RuntimeError("no Java sources found under %s" % java_src)

    env = os.environ.copy()
    env["JAVA_HOME"] = jdk
    env["PATH"] = os.path.join(jdk, "bin") + os.pathsep + build_tools + os.pathsep + env.get("PATH", "")

    javac = os.path.join(jdk, "bin", "javac.exe")
    subprocess.run(
        [javac, "-source", "8", "-target", "8", "-encoding", "UTF-8",
         "-classpath", android_jar, "-d", classes_dir] + sources,
        check=True, env=env,
    )
    class_files = sorted(glob.glob(os.path.join(classes_dir, "com", "qyvex", "*.class")))
    if not class_files:
        raise RuntimeError("javac produced no class files")

    d8 = os.path.join(build_tools, "d8.bat")
    subprocess.run(
        [d8, "--lib", android_jar, "--min-api", "24", "--output", dex_dir] + class_files,
        check=True, env=env,
    )
    dex_files = sorted(glob.glob(os.path.join(dex_dir, "*.dex")))
    if len(dex_files) != 1:
        raise RuntimeError("expected one dex from d8, got %d" % len(dex_files))
    with open(dex_files[0], "rb") as f:
        return f.read()


def build_stub(stub_source: str, ndk: str, work: str, abi: str) -> bytes:
    triple = "aarch64-linux-android" if abi == "arm64-v8a" else "x86_64-linux-android"
    clang = os.path.join(
        ndk, "toolchains", "llvm", "prebuilt", "windows-x86_64", "bin",
        triple + "24-clang.cmd",
    )
    out = os.path.join(work, "libQyvexAndroid.so")
    subprocess.run(
        [clang, "-shared", "-fPIC", "-O2", "-Wl,-soname,libQyvexAndroid.so",
         "-o", out, stub_source, "-ldl"],
        check=True,
    )
    with open(out, "rb") as f:
        return f.read()


def collect_assets(assets_dir: str):
    assets = {}
    for root, _dirs, files in os.walk(assets_dir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, assets_dir).replace(os.sep, "/")
            with open(full, "rb") as f:
                assets["assets/" + rel] = f.read()
    if "assets/index.html" not in assets:
        raise RuntimeError("assets/index.html missing under %s" % assets_dir)
    return assets


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="Roblox base APK")
    ap.add_argument("--split", required=True, help="Roblox split APK for the target ABI")
    ap.add_argument("--native", required=True, help="built libQyvexAndroid.so")
    ap.add_argument("--libcpp", required=True, help="libc++_shared.so for the target ABI")
    ap.add_argument("--abi", default="x86_64", choices=["x86_64", "arm64-v8a"], help="target ABI")
    ap.add_argument("--keystore", required=True)
    ap.add_argument("--ks-pass", default="qyvex123456")
    ap.add_argument("--key-alias", default="qyvex")
    ap.add_argument("--build-tools", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--java-src", default=os.path.join(REPO_ROOT, "QyvexJava", "Qyvex", "app", "src", "main", "java"))
    ap.add_argument("--assets", default=os.path.join(REPO_ROOT, "QyvexJava", "Qyvex", "app", "src", "main", "assets"))
    ap.add_argument("--stub-source", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "qyvex_stub.c"))
    ap.add_argument("--android-jar", default=r"C:\Android\sdk\platforms\android-33\android.jar")
    ap.add_argument("--jdk", default=os.environ.get("JAVA_HOME", r"C:\Android\jdk\jdk-17.0.21.1+2"))
    ap.add_argument("--ndk", default=r"C:\Android\sdk\ndk\27.2.12479018")
    args = ap.parse_args()

    os.makedirs(args.work, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)

    with zipfile.ZipFile(args.base) as z:
        manifest = patch_manifest_remove_attr(z.read("AndroidManifest.xml"), "requiredSplitTypes")

    abi_prefix = "lib/%s/" % args.abi
    native_package_path = abi_prefix + "libQyvex.so"
    stub_package_path = abi_prefix + "libQyvexAndroid.so"
    with zipfile.ZipFile(args.split) as z:
        original_so = z.read(abi_prefix + "libroblox.so")
    patched_so = patch_libroblox_so(original_so)
    patched_path = os.path.join(args.work, "libroblox.so")
    with open(patched_path, "wb") as f:
        f.write(patched_so)
    print("patched libroblox.so in place: %.1f MB" % (len(patched_so) / 1e6))

    libs = {}
    with zipfile.ZipFile(args.split) as z:
        for info in z.infolist():
            if not info.filename.startswith(abi_prefix):
                continue
            if info.filename == abi_prefix + "libroblox.so":
                continue
            libs[info.filename] = z.read(info)
    with open(args.native, "rb") as f:
        libs[native_package_path] = patch_native_soname(f.read())
    with open(args.libcpp, "rb") as f:
        libs[abi_prefix + "libc++_shared.so"] = f.read()
    libs[abi_prefix + "libroblox.so"] = patched_so

    dex_bytes = build_java_dex(args.java_src, args.android_jar, args.build_tools, args.jdk, args.work)
    print("built Qyvex DEX: %.1f KB" % (len(dex_bytes) / 1024.0))
    stub_bytes = build_stub(args.stub_source, args.ndk, args.work, args.abi)
    print("built libQyvexAndroid.so stub: %.1f KB" % (len(stub_bytes) / 1024.0))
    libs[stub_package_path] = stub_bytes
    assets = collect_assets(args.assets)
    print("packaged %d asset(s), index.html %.1f KB" % (len(assets), len(assets["assets/index.html"]) / 1024.0))

    with zipfile.ZipFile(args.base) as z:
        existing = set(z.namelist())
    dex_name = "classes4.dex"
    n = 4
    while dex_name in existing:
        n += 1
        dex_name = "classes%d.dex" % n

    unsigned = os.path.join(args.work, "roblox_unsigned.apk")
    with zipfile.ZipFile(args.base) as zin, zipfile.ZipFile(unsigned, "w", allowZip64=True) as zout:
        for info in zin.infolist():
            name = info.filename
            if name.startswith("META-INF/") and (
                name.endswith(".SF") or name.endswith(".RSA") or name.endswith(".DSA") or name == "META-INF/MANIFEST.MF"
            ):
                continue
            if name in libs or name.startswith(abi_prefix) or name in assets or name == dex_name:
                continue
            data = manifest if name == "AndroidManifest.xml" else zin.read(info)
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = zipfile.ZIP_DEFLATED if name == "AndroidManifest.xml" else info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data, compress_type=zi.compress_type)
        for name, data in sorted(assets.items()):
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100644 << 16
            zi.create_system = 3
            zout.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
        zi = zipfile.ZipInfo(dex_name, date_time=(2026, 12, 29, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_STORED
        zi.external_attr = 0o100644 << 16
        zi.create_system = 3
        zout.writestr(zi, dex_bytes, compress_type=zipfile.ZIP_STORED)
        for name, data in sorted(libs.items()):
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100755 << 16
            zi.create_system = 3
            zout.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    print("unsigned APK: %.1f MB" % (os.path.getsize(unsigned) / 1e6))

    aligned = os.path.join(args.work, "roblox_aligned.apk")
    subprocess.run([os.path.join(args.build_tools, "zipalign.exe"), "-f", "-p", "4", unsigned, aligned], check=True)
    env = os.environ.copy()
    jdk = env.get("JAVA_HOME", r"C:\Android\jdk\jdk-17.0.21.1+2")
    env["JAVA_HOME"] = jdk
    env["PATH"] = os.path.join(jdk, "bin") + os.pathsep + args.build_tools + os.pathsep + env.get("PATH", "")
    subprocess.run(
        [
            os.path.join(args.build_tools, "apksigner.bat"), "sign",
            "--ks", args.keystore,
            "--ks-pass", "pass:" + args.ks_pass,
            "--key-pass", "pass:" + args.ks_pass,
            "--ks-key-alias", args.key_alias,
            "--out", args.output, aligned,
        ],
        check=True, env=env,
    )
    print("signed APK: %s (%.1f MB)" % (args.output, os.path.getsize(args.output) / 1e6))
    return 0


if __name__ == "__main__":
    sys.exit(main())
