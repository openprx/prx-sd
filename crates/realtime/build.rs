// A failed BPF build stops the crate build through the error returned from
// `main`, which cargo prints with the build script's output.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
type BuildResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn main() -> BuildResult {
    linux_ebpf_build()
}

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
fn main() {}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn linux_ebpf_build() -> BuildResult {
    use std::path::PathBuf;

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").map_err(|e| format!("OUT_DIR not set: {e}"))?);

    // (source, skeleton file). `taint` and `probe` use BPF atomics with fetch
    // (`__sync_fetch_and_or`, compare-and-swap), which need the v3 ISA
    // (kernel 5.12; the B0 baseline is 5.14).
    let skeletons: [(&str, &str, &[&str]); 4] = [
        ("src/bpf/prxsd.bpf.c", "prxsd.skel.rs", &[]),
        ("src/bpf/taint.bpf.c", "taint.skel.rs", &["-mcpu=v3"]),
        ("src/bpf/probe.bpf.c", "probe.skel.rs", &["-mcpu=v3"]),
        // B0-L2S self-protection: shares the taint maps through their pins.
        ("src/bpf/selfprot.bpf.c", "selfprot.skel.rs", &["-mcpu=v3"]),
        // B0-L4 tree stop: its own unit on the taint unit's pinned maps.
        ("src/bpf/stop.bpf.c", "stop.skel.rs", &["-mcpu=v3"]),
        // B0-L7N network layer: atomics with fetch on map values, as taint.
        ("src/bpf/net.bpf.c", "net.skel.rs", &["-mcpu=v3"]),
    ];

    for (source, skel, args) in skeletons {
        let src = PathBuf::from(source);
        if !src.exists() {
            return Err(format!("BPF source not found: {}", src.display()).into());
        }
        libbpf_cargo::SkeletonBuilder::new()
            .source(&src)
            .clang_args(args.iter().copied())
            .build_and_generate(out_dir.join(skel))
            .map_err(|e| format!("failed to build and generate BPF skeleton for {source}: {e:#}"))?;
        println!("cargo:rerun-if-changed={source}");
    }

    println!("cargo:rerun-if-changed=src/bpf/prxsd.h");
    println!("cargo:rerun-if-changed=src/bpf/taint.h");
    // B0-L2M: the memory layer's unit, included by taint.bpf.c.
    println!("cargo:rerun-if-changed=src/bpf/memory.h");
    println!("cargo:rerun-if-changed=src/bpf/memory.bpf.c");
    println!("cargo:rerun-if-changed=src/bpf/entry.h");
    println!("cargo:rerun-if-changed=src/bpf/entry.bpf.h");
    println!("cargo:rerun-if-changed=src/bpf/selfprot.h");
    println!("cargo:rerun-if-changed=src/bpf/stop.h");
    println!("cargo:rerun-if-changed=src/bpf/net.h");
    println!("cargo:rerun-if-changed=src/bpf/vmlinux.h");
    Ok(())
}
