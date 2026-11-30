//! Build the audited PCRE2 interpreter from pinned upstream sources.
use std::{env, fs, path::PathBuf};

fn main() {
    let source = PathBuf::from("native/pcre2");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    for (name, generated) in [
        ("pcre2.h.generic", "pcre2.h"),
        ("config.h.generic", "config.h"),
        ("pcre2_chartables.c.dist", "pcre2_chartables.c"),
    ] {
        fs::copy(source.join(name), output.join(generated)).expect("copy pinned PCRE2 input");
    }
    let mut files: Vec<_> = fs::read_dir(&source)
        .expect("read PCRE2 source")
        .map(|entry| entry.expect("PCRE2 source entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "c"))
        .collect();
    files.sort();
    println!("cargo:rerun-if-changed=native/pcre2");
    println!("cargo:rerun-if-changed=native/pcre2_bridge.c");
    cc::Build::new()
        .include(&source)
        .include(&output)
        .define("HAVE_CONFIG_H", Some("1"))
        .define("PCRE2_STATIC", Some("1"))
        .define("PCRE2_CODE_UNIT_WIDTH", Some("8"))
        .define("SUPPORT_PCRE2_8", Some("1"))
        .define("SUPPORT_UNICODE", Some("1"))
        .flag_if_supported("-std=c99")
        .warnings(false)
        .files(files)
        .file(output.join("pcre2_chartables.c"))
        .file("native/pcre2_bridge.c")
        .compile("cauce_pcre2");
}
