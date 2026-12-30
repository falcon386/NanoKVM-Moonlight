use std::path::Path;

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    let enet_dir = Path::new("csrc/enet");
    let rs_dir = Path::new("csrc/rs");

    // Compile Moonlight-compatible ENet (C)
    let mut enet = cc::Build::new();
    enet.include(enet_dir.join("include"))
        .file(enet_dir.join("callbacks.c"))
        .file(enet_dir.join("compress.c"))
        .file(enet_dir.join("host.c"))
        .file(enet_dir.join("list.c"))
        .file(enet_dir.join("packet.c"))
        .file(enet_dir.join("peer.c"))
        .file(enet_dir.join("protocol.c"))
        .file(enet_dir.join("unix.c"))
        .file("csrc/enet_shim.c")
        .warnings(false)
        .define("HAS_FCNTL", "1")
        .define("HAS_POLL", "1")
        .define("HAS_GETADDRINFO", "1")
        .define("HAS_GETNAMEINFO", "1")
        .define("HAS_GETHOSTBYNAME_R", "1")
        .define("HAS_GETHOSTBYADDR_R", "1")
        .define("HAS_INET_PTON", "1")
        .define("HAS_INET_NTOP", "1")
        .define("HAS_MSGHDR_FLAGS", "1")
        .define("HAS_SOCKLEN_T", "1");

    if target.contains("riscv64") {
        enet.flag_if_supported("-O2")
            .flag_if_supported("-ffunction-sections")
            .flag_if_supported("-fdata-sections");
    }

    enet.compile("ml_enet");

    // Compile nanors Reed-Solomon FEC (portable C fallback, works on riscv64/aarch64/x86_64)
    let mut rs = cc::Build::new();
    rs.include(rs_dir)
        .include(rs_dir.join("deps/obl"))
        .file(rs_dir.join("rs.c"))
        .file(rs_dir.join("deps/obl/oblas_common.c"))
        .file(rs_dir.join("deps/obl/oblas_lite.c"))
        .warnings(false)
        .flag_if_supported("-O2");

    rs.compile("ml_rs");

    println!("cargo:rerun-if-changed=csrc/enet");
    println!("cargo:rerun-if-changed=csrc/rs");
}
