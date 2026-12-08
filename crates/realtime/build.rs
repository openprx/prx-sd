#![allow(clippy::expect_used)] // Build scripts must panic on failure

fn main() {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        linux_ebpf_build();
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn linux_ebpf_build() {
    use std::path::PathBuf;

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));

    // (source, skeleton file). `taint` and `probe` use BPF atomics with fetch
    // (`__sync_fetch_and_or`, compare-and-swap), which need the v3 ISA
    // (kernel 5.12; the B0 baseline is 5.14).
    let skeletons: [(&str, &str, &[&str]); 3] = [
        ("src/bpf/prxsd.bpf.c", "prxsd.skel.rs", &[]),
        ("src/bpf/taint.bpf.c", "taint.skel.rs", &["-mcpu=v3"]),
        ("src/bpf/probe.bpf.c", "probe.skel.rs", &["-mcpu=v3"]),
    ];

    for (source, skel, args) in skeletons {
        let src = PathBuf::from(source);
        if !src.exists() {
            panic!("BPF source not found: {}", src.display());
        }
        libbpf_cargo::SkeletonBuilder::new()
            .source(&src)
            .clang_args(args.iter().copied())
            .build_and_generate(out_dir.join(skel))
            .expect("failed to build and generate BPF skeleton");
        println!("cargo:rerun-if-changed={source}");
    }

    println!("cargo:rerun-if-changed=src/bpf/prxsd.h");
    println!("cargo:rerun-if-changed=src/bpf/taint.h");
    println!("cargo:rerun-if-changed=src/bpf/vmlinux.h");
}
