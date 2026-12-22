//! Generates the Curve448 sources of libdecaf from its templates and compiles them.

use std::{
    env,
    fs::File,
    path::PathBuf,
    process::{self, Command, Stdio},
};

/// The public headers of libdecaf, as (scope, item, output, template) of `template.py`.
///
/// `decaf.h` includes the headers of both curves, so the Curve25519 ones are generated too.
const HEADERS: [(&str, &str, &str, &str); 5] = [
    ("global", "global", "decaf.h", "public_include/decaf.tmpl.h"),
    (
        "curve",
        "curve25519",
        "decaf/point_255.h",
        "per_curve/point.tmpl.h",
    ),
    (
        "curve",
        "curve25519",
        "decaf/ed255.h",
        "per_curve/eddsa.tmpl.h",
    ),
    (
        "curve",
        "ed448goldilocks",
        "decaf/point_448.h",
        "per_curve/point.tmpl.h",
    ),
    (
        "curve",
        "ed448goldilocks",
        "decaf/ed448.h",
        "per_curve/eddsa.tmpl.h",
    ),
];

/// The sources of the field and the curve, in the same form.
const SOURCES: [(&str, &str, &str, &str); 7] = [
    (
        "field",
        "p448",
        "p448/f_field.h",
        "per_field/f_field.tmpl.h",
    ),
    (
        "field",
        "p448",
        "p448/f_generic.c",
        "per_field/f_generic.tmpl.c",
    ),
    (
        "curve",
        "ed448goldilocks",
        "ed448goldilocks/scalar.c",
        "per_curve/scalar.tmpl.c",
    ),
    (
        "curve",
        "ed448goldilocks",
        "ed448goldilocks/decaf.c",
        "per_curve/decaf.tmpl.c",
    ),
    (
        "curve",
        "ed448goldilocks",
        "ed448goldilocks/elligator.c",
        "per_curve/elligator.tmpl.c",
    ),
    (
        "curve",
        "ed448goldilocks",
        "ed448goldilocks/eddsa.c",
        "per_curve/eddsa.tmpl.c",
    ),
    (
        "curve",
        "ed448goldilocks",
        "ed448goldilocks/decaf_gen_tables.c",
        "per_curve/decaf_gen_tables.tmpl.c",
    ),
];

fn main() {
    let manifest_dir = PathBuf::from(var("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(var("OUT_DIR"));
    let libdecaf = manifest_dir.join("../thirdparty/libdecaf/src");
    let generator = libdecaf.join("generator/template.py");
    if !generator.is_file() {
        fail(
            "the libdecaf submodule is not checked out. Run \
             `git submodule update --init --checkout thirdparty/libdecaf`.",
        );
    }
    println!("cargo::rerun-if-changed={}", libdecaf.display());
    println!("cargo::rerun-if-changed=src/shim.c");
    println!("cargo::rerun-if-env-changed=PYTHON3");

    let include = out_dir.join("include");
    let generated = out_dir.join("c");
    let python = env::var_os("PYTHON3").unwrap_or_else(|| "python3".into());
    for (base, files) in [(&include, &HEADERS[..]), (&generated, &SOURCES[..])] {
        for (scope, item, output, template) in files {
            let mut command = Command::new(&python);
            command
                .arg(&generator)
                .arg(format!("--per={scope}"))
                .arg(format!("--item={item}"))
                .arg(format!("--guard={output}"))
                .arg("-o")
                .arg(base.join(output))
                .arg(libdecaf.join(template));
            run(
                &mut command,
                "python3, which fills the templates of libdecaf,",
            );
        }
    }

    let arch = match (
        var("CARGO_CFG_TARGET_ARCH").as_str(),
        var("CARGO_CFG_TARGET_POINTER_WIDTH").as_str(),
    ) {
        ("x86_64", _) => "arch_x86_64",
        (_, "64") => "arch_ref64",
        _ => "arch_32",
    };
    let includes = [
        include,
        libdecaf.join("public_include"),
        libdecaf.join("include"),
        libdecaf.join("include").join(arch),
        libdecaf.join("p448"),
        libdecaf.join("p448").join(arch),
        generated.join("p448"),
    ];
    let field = [
        libdecaf.join("p448").join(arch).join("f_impl.c"),
        libdecaf.join("p448/f_arithmetic.c"),
        generated.join("p448/f_generic.c"),
    ];
    let curve = [
        generated.join("ed448goldilocks/decaf.c"),
        generated.join("ed448goldilocks/scalar.c"),
        libdecaf.join("utils.c"),
    ];

    // libdecaf computes its tables with a program built from its own curve code.
    let mut build = cc::Build::new();
    build
        .includes(&includes)
        .std("c99")
        .warnings(false)
        .flag_if_supported("-fvisibility=hidden");
    // libdecaf picks scalar limbs of 32 bits where `uint_fast32_t` has 32 bits, as on macOS.
    // This asks for the limbs that `src/libdecaf.rs` declares and that cx448 has.
    if arch != "arch_32" {
        build.define("DECAF_WORD_BITS", "64");
    }
    let table_generator = out_dir.join("decaf_gen_tables");
    let mut command = build.get_compiler().to_command();
    command
        .arg(generated.join("ed448goldilocks/decaf_gen_tables.c"))
        .args(&field)
        .args(&curve)
        .arg("-o")
        .arg(&table_generator);
    run(&mut command, "a C compiler");
    let tables = generated.join("ed448goldilocks/decaf_tables.c");
    let file = File::create(&tables)
        .unwrap_or_else(|error| fail(&format!("{}: {error}", tables.display())));
    // The table generator never frees its tables, and a leak detector would fail it for that.
    run(
        Command::new(&table_generator)
            .env("ASAN_OPTIONS", "detect_leaks=0")
            .stdout(Stdio::from(file)),
        "the table generator of libdecaf",
    );

    // The instrumentation lets libFuzzer see the coverage of libdecaf as well. Only clang has it.
    if env::var_os("CARGO_CFG_FUZZING").is_some() && build.get_compiler().is_like_clang() {
        build.flag("-fsanitize=fuzzer-no-link");
    }
    build
        .files(&field)
        .files(&curve)
        .file(&tables)
        .file(generated.join("ed448goldilocks/elligator.c"))
        .file(generated.join("ed448goldilocks/eddsa.c"))
        .file(libdecaf.join("shake.c"))
        .file("src/shim.c")
        .compile("decaf448");
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| fail(&format!("{name} is not set")))
}

fn run(command: &mut Command, tool: &str) {
    match command.status() {
        Ok(status) if status.success() => {}
        Ok(status) => fail(&format!("{command:?} failed with {status}")),
        Err(error) => fail(&format!(
            "the build of libdecaf needs {tool} and could not start {command:?}: {error}"
        )),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    process::exit(1);
}
