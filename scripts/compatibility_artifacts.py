"""Local, controlled builds for compatibility qualification."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import sys
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("core", "web", "network", "edge", "application", "full")
REFERENCE_VERSION = "1.30.8"
REFERENCE_SHA256 = "f867314ada32e717b949930859656c48a72dc6657aec598db58af2f98a40e1c1"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def object_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_command(command, cwd=ROOT, env=None):
    return subprocess.check_output(command, cwd=cwd, env=env, timeout=30).decode().strip()


def git(*args):
    return read_command(["git", *args])


def commit_identity(revision):
    if not re.fullmatch("[0-9a-f]{40}", revision) or git("rev-parse", "--verify", revision + "^{commit}") != revision:
        raise ValueError("qualifying builds require a full Cauce commit ID")
    lock = subprocess.check_output(["git", "show", revision + ":Cargo.lock"], cwd=ROOT)
    archive = subprocess.check_output(["git", "archive", "--format=tar", revision], cwd=ROOT)
    return {
        "revision": revision, "tree": git("rev-parse", revision + "^{tree}"),
        "source_archive_sha256": hashlib.sha256(archive).hexdigest(),
        "cargo_lock_sha256": hashlib.sha256(lock).hexdigest(),
    }, archive


def verify_export(revision, directory):
    tree = subprocess.check_output(["git", "ls-tree", "-rz", "--full-tree", revision], cwd=ROOT)
    expected = set()
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        attributes, name = entry.split(b"\t", 1)
        mode, kind, blob = attributes.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("unsupported source-tree entry in qualifying build")
        relative = Path(os.fsdecode(name))
        expected.add(relative)
        file = directory / relative
        data = file.read_bytes()
        found = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()
        if found.encode() != blob or bool(file.stat().st_mode & 0o100) != (mode == b"100755"):
            raise ValueError(f"exported source differs from committed tree: {relative}")
    if expected != {path.relative_to(directory) for path in directory.rglob("*") if path.is_file()}:
        raise ValueError("exported build contains an unexpected source file")


def harness_identity(revision, files):
    identities = {}
    for path in files:
        committed = subprocess.check_output(["git", "show", revision + ":" + path], cwd=ROOT)
        expected = hashlib.sha256(committed).hexdigest()
        if digest(ROOT / path) != expected:
            raise ValueError(f"stale or modified proof input: {path}")
        identities[path] = expected
    return identities


def verify_artifact(path, record, revision=None):
    if record.get("schema_version") != 1:
        raise ValueError("unsupported artifact manifest")
    if record.get("executable_sha256") != digest(path):
        raise ValueError("artifact executable digest mismatch")
    if record.get("runtime") == "cauce":
        declared = record["source"]["revision"]
        if revision is not None and revision != declared:
            raise ValueError("artifact source revision mismatch")
        identity, _ = commit_identity(declared)
        if record["source"] != identity or record.get("profile") not in PROFILES:
            raise ValueError("Cauce source or profile identity mismatch")
    elif record.get("runtime") == "nginx":
        if record.get("source") != {"version": REFERENCE_VERSION, "sha256": REFERENCE_SHA256}:
            raise ValueError("reference source identity mismatch")
        if any(digest(Path(path)) != sha for path, sha in (record.get("dependency_inputs") or record.get("pcre_build_inputs", {})).items()):
            raise ValueError("reference build dependency changed")
    else:
        raise ValueError("unknown artifact runtime")
    if not record.get("compiler") or not record.get("commands") or not record.get("platform"):
        raise ValueError("artifact build identity incomplete")


def work_directory(path):
    path = Path(path).resolve()
    if ROOT / "work" not in path.parents:
        raise ValueError("artifact state must be under Cauce work/")
    return path


def build_environment(folder, tool_paths):
    folder.mkdir()
    for name in ("tmp", "home"):
        (folder / name).mkdir()
    return {
        "PATH": os.pathsep.join(dict.fromkeys([*(str(Path(p).parent) for p in tool_paths),
                                             "/usr/bin", "/bin", "/usr/sbin", "/sbin"])),
        "HOME": str(folder / "home"), "TMPDIR": str(folder / "tmp"),
        "LC_ALL": "C",
    }


def tool_identity(command, flags, env):
    return {"sha256": digest(Path(command)), "version": read_command([command, *flags], env=env)}


def run_build(command, cwd, env, log):
    with log.open("ab") as output:
        result = subprocess.run(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT, timeout=1800)
    if result.returncode:
        raise RuntimeError(f"build failed, see {log}")


def extract(raw, destination):
    # Data filter handles traversal and unsafe links even if archive policy changes.
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        archive.extractall(destination, filter="data")


def qualify_builds(args, folder):
    if git("rev-parse", "--show-toplevel") != str(ROOT) or Path.cwd().resolve() != ROOT:
        raise ValueError("run qualifying builds from the physical Cauce root")
    current = git("rev-parse", "HEAD")
    if args.source != current or git("status", "--porcelain"):
        raise ValueError("qualification requires a clean checkout of the requested source and harness revision")
    source, archive = commit_identity(args.source)
    cargo, rustc = (str(path.resolve(strict=True)) for path in (args.cargo, args.rustc))
    cc, make = (str(Path(shutil.which(name) or name).resolve(strict=True)) for name in ("cc", "make"))
    cache = work_directory(args.cargo_home)
    cache.mkdir(parents=True, exist_ok=True)
    if any((cache / name).exists() for name in ("config", "config.toml")):
        raise ValueError("qualification Cargo cache must have no configuration overrides")
    extract(archive, folder / "cauce-source")
    cauce_source = folder / "cauce-source"
    verify_export(args.source, cauce_source)
    if digest(cauce_source / "Cargo.lock") != source["cargo_lock_sha256"]:
        raise ValueError("exported Cargo.lock differs from committed lock")
    env = build_environment(folder / "build-env", (cargo, rustc, cc, make))
    build_env = {**env, "CARGO_HOME": str(cache), "CARGO_TARGET_DIR": str(folder / "target"),
                 "RUSTC": rustc, "CC": cc, "PCRE2_SYS_STATIC": "1"}
    cargo_args = [cargo, "build", "--locked", "--offline", "--release", "--no-default-features",
                  "--features", args.profile, "--bin", "cauce", "--jobs", str(args.jobs)]
    run_build(cargo_args, cauce_source, build_env, folder / "cauce-build.log")
    cauce = folder / "target/release/cauce"
    platform = read_command(["uname", "-sm"], env=env)
    cauce_record = {
        "schema_version": 1, "runtime": "cauce", "source": source, "platform": platform,
        "profile": args.profile, "commands": [cargo_args], "environment": build_env,
        "compiler": tool_identity(rustc, ["-vV"], env),
        "cargo": tool_identity(cargo, ["-vV"], env),
        "native_compiler": tool_identity(cc, ["--version"], env), "executable_sha256": digest(cauce),
    }
    (folder / "cauce-artifact.json").write_text(json.dumps(cauce_record, indent=2) + "\n")

    nginx, nginx_record = build_reference(args, folder, env)
    return {"nginx": (nginx, nginx_record), "cauce": (cauce, cauce_record)}


def build_reference(args, folder, env=None):
    if git("rev-parse", "--show-toplevel") != str(ROOT) or Path.cwd().resolve() != ROOT:
        raise ValueError("run reference builds from the physical Cauce root")
    reference = args.tarball.read_bytes()
    if hashlib.sha256(reference).hexdigest() != REFERENCE_SHA256:
        raise ValueError("pinned NGINX source SHA-256 mismatch")
    cc, make = (str(Path(shutil.which(name) or name).resolve(strict=True)) for name in ("cc", "make"))
    if env is None:
        env = build_environment(folder / "reference-env", (cc, make))
    platform = read_command(["uname", "-sm"], env=env)
    extract(reference, folder / "nginx-source")
    nginx_source = folder / "nginx-source" / ("nginx-" + REFERENCE_VERSION)
    configure = ["sh", "./configure", "--with-cc=" + cc,
                 "--with-http_auth_request_module", "--with-http_realip_module",
                 "--with-http_stub_status_module"]
    includes, libraries, dependency_files = [], [], set()
    variant = getattr(args, "reference_variant", "minimal")
    if variant != "minimal":
        configure.extend(["--with-http_ssl_module", "--with-http_v2_module",
                          "--with-http_dav_module", "--with-http_random_index_module",
                          "--with-http_slice_module", "--with-http_sub_module",
                          "--with-http_addition_module", "--with-http_gzip_static_module",
                          "--with-http_gunzip_module", "--with-http_flv_module",
                          "--with-http_mp4_module", "--with-http_secure_link_module",
                          "--with-stream", "--with-stream_ssl_module", "--with-stream_realip_module",
                          "--with-stream_ssl_preread_module", "--with-mail", "--with-mail_ssl_module"])
    if getattr(args, "additional_platform_modules", False):
        configure.extend(["--with-poll_module", "--with-select_module",
                          "--with-threads", "--with-http_degradation_module"])
        if sys.platform.startswith("linux"):
            configure.append("--with-file-aio")
    for dependency, option, headers, files in (
        ("pcre", None, ("pcre2.h",), ("libpcre2-8",)),
        ("openssl", None, ("openssl/opensslv.h",), ("libssl", "libcrypto")),
        ("xslt", "--with-http_xslt_module", ("libxslt/xslt.h", "libxml2/libxml/parser.h"), ("libxml2", "libxslt", "libexslt")),
        ("gd", "--with-http_image_filter_module", ("gd.h",), ("libgd",)),
        ("geoip", "--with-http_geoip_module", ("GeoIP.h",), ("libGeoIP",)),
    ):
        prefix = getattr(args, dependency + "_prefix", None)
        if not prefix:
            continue
        prefix = prefix.resolve(strict=True)
        includes += [f"-I{prefix / 'include'}"]
        libraries += [f"-L{prefix / 'lib'}"]
        if dependency == "xslt":
            includes += [f"-I{prefix / 'include/libxml2'}"]
        if option:
            configure.append(option)
            if dependency == "geoip" and variant == "extended":
                configure.append("--with-stream_geoip_module")
        dependency_files.update(path for header in headers if (path := prefix / "include" / header).is_file())
        dependency_files.update(path for name in files for path in (prefix / "lib").glob(name + ".*") if path.is_file())
    if getattr(args, "system_xslt", False):
        configure.append("--with-http_xslt_module")
        if sys.platform == "darwin":
            sdk = Path(read_command(["xcrun", "--show-sdk-path"], env=env))
            includes += [f"-I{sdk / 'usr/include/libxml2'}"]
            dependency_files.update(sdk.glob("usr/lib/lib*x[ms][lt]*.tbd"))
    if getattr(args, "http3", False):
        configure.append("--with-http_v3_module")
    if getattr(args, "perl", False):
        configure.append("--with-http_perl_module")
    if includes:
        configure.append("--with-cc-opt=" + " ".join(shlex.quote(path) for path in includes))
    if libraries:
        configure.append("--with-ld-opt=" + " ".join(shlex.quote(path) for path in libraries))
    make_args = [make, f"-j{args.jobs}"]
    run_build(configure, nginx_source, env, folder / "nginx-build.log")
    run_build(make_args, nginx_source, env, folder / "nginx-build.log")
    nginx = nginx_source / "objs/nginx"
    version = subprocess.run([nginx, "-V"], capture_output=True, text=True, check=True, env=env, timeout=5)
    nginx_record = {
        "schema_version": 1, "runtime": "nginx", "platform": platform,
        "source": {"version": REFERENCE_VERSION, "sha256": REFERENCE_SHA256},
        "commands": [configure, make_args], "environment": env,
        "compiler": tool_identity(cc, ["--version"], env),
        "make": tool_identity(make, ["--version"], env),
        "executable_sha256": digest(nginx), "build_identity": (version.stdout + version.stderr).strip(),
    }
    nginx_record["variant"] = variant
    nginx_record["dependency_inputs"] = {str(path.resolve()): digest(path) for path in sorted(dependency_files)}
    nginx_record["modules"] = sorted(set(re.findall(
        r"(?m)^extern ngx_module_t\s+(ngx_\w+_module);$", (nginx_source / "objs/ngx_modules.c").read_text())))
    linked = ["otool", "-L", nginx] if sys.platform == "darwin" else ["ldd", nginx]
    nginx_record["linkage"] = read_command(linked, env=env)
    (folder / "nginx-artifact.json").write_text(json.dumps(nginx_record, indent=2) + "\n")
    return nginx, nginx_record
