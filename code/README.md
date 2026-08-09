# Code companions - eBPF with Rust

Every code block in the book, one directory per chapter. The layout follows
the Aya convention of Chapter 3: a workspace with a `kernel` crate (compiled
to `bpfel-unknown-none`) and a `userspace` crate (ordinary Rust), plus a
`common` crate holding the shared `#[repr(C)]` contract.

## Layout

```
code/
├── README.md
├── ch01_packet_path/        # portable: header-walk demo (no kernel needed)
├── ch02_ebpf_vm/            # portable: the verifier's checks, in Rust shapes
├── ch03_aya_toolchain/      # the two-crate workspace (tracepoint + map)
├── ch04_bpf_maps/           # ARRAY / PERCPU_ARRAY / RINGBUF in one XDP demo
├── ch05_xdp/                # XDP: parse - look up - redirect
├── ch06_tc_hooks/           # tc ingress classifier on an skb
├── ch07_tcp_receive_path/   # tracepoint: count TCP retransmits
├── ch08_sockmap/            # SK_MSG redirect between sockets
├── ch09_cgroup_hooks/       # cgroup egress filter per pod
├── ch13_performance/        # the reproducible benchmark skeleton
├── ch14_testing_debugging/  # parse tests + layout contract tests + CI shape
├── ch15_security/           # tracepoint-based runtime security probe
└── ch16_capstone/           # the capstone: XDP LB + sockmap mesh + flow ring
```

## Building

```bash
# kernel side (requires Linux, bpf-linker, rustup target bpfel-unknown-none)
cd code/ch05_xdp/kernel
cargo build --release --target bpfel-unknown-none

# userspace side (plain Rust; running needs Linux + the loader capabilities)
cd ../userspace
cargo build --release
```

## Verifying

- The portable demos (`ch01`, `ch02`) compile and run anywhere:
  `rustc parse_frame.rs && ./parse_frame`.
- The parse-logic tests (`ch14`) run on the host: `cargo test`.
- Loading and running the kernel programs requires Linux 5.15+ with
  `CONFIG_BPF`, `CONFIG_BPF_SYSCALL` and `CONFIG_DEBUG_INFO_BTF=y`, plus
  the privileges of Chapter 15 (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`).
