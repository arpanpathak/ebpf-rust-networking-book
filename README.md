# eBPF with Rust: Kernel-Native Networking, Cilium & Kubernetes

> A comprehensive, no-fluff guide to writing **kernel networking software
> with eBPF in Rust** from first principles: the Linux packet path and the
> TCP/IP stack, the eBPF virtual machine, verifier and maps, the XDP and tc
> data planes, sockmap and cgroup hooks, Kubernetes networking with Cilium -
> all wrapped around a complete **service-mesh data path** capstone, tuned
> for software engineers working at the networking level.

<div align="center">

[![Rust](https://img.shields.io/badge/Rust-1.80+-DEA584?logo=rust&logoColor=black&style=for-the-badge)](https://www.rust-lang.org/)
[![Aya](https://img.shields.io/badge/Aya-0.13-82aaff?style=for-the-badge)](https://aya-rs.dev/)
[![Linux](https://img.shields.io/badge/Linux-5.15%2B-FCC624?logo=linux&logoColor=black&style=for-the-badge)](https://www.kernel.org/)

[![Cilium](https://img.shields.io/badge/Cilium-1.15%2B-20b8cd?logo=cilium&logoColor=white&style=for-the-badge)](https://cilium.io/)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.28%2B-326CE5?logo=kubernetes&logoColor=white&style=for-the-badge)](https://kubernetes.io/)
[![mdBook](https://img.shields.io/badge/mdBook-v0.5.x-3B7DD8?logo=rust&logoColor=white)](https://rust-lang.github.io/mdBook/)
[![GitHub Pages](https://img.shields.io/github/deployments/arpanpathak/ebpf-rust-networking-book/github-pages?label=GitHub%20Pages&logo=githubpages&logoColor=white)](https://arpanpathak.github.io/ebpf-rust-networking-book/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)

</div>

## Read the book

**https://arpanpathak.github.io/ebpf-rust-networking-book/**

## What is inside

- **Part I - Foundations** (Chapters 1-3): the Linux packet path from the
  NIC to your socket, the eBPF virtual machine - verifier, JIT, BTF - and
  the Aya toolchain that brings eBPF to Rust.
- **Part II - eBPF Programs, Maps & the Data Path** (Chapters 4-6): the map
  contract between kernel and userspace, XDP at line rate, and the traffic
  control hooks on the other side of the stack.
- **Part III - Protocols, Sockets & the Kernel Data Plane** (Chapters 7-9):
  TCP/IP and the receive path with GRO/GSO and RSS, sockmap and SK_MSG
  socket redirect, and cgroup hooks for filtering and resource control.
- **Part IV - Kubernetes Networking & Cilium** (Chapters 10-12): the
  Kubernetes networking model, CNI and kube-proxy; Cilium's eBPF data plane
  that replaces iptables and iptables-based proxies; and the service mesh,
  network policies, mTLS and Hubble observability on top.
- **Part V - Production Systems Engineering** (Chapters 13-15): performance
  engineering for packet-rate software, testing and debugging against the
  verifier, and the security model - and attack surface - of eBPF itself.
- **Part VI - The Capstone** (Chapter 16): a complete **service-mesh data
  path in Rust** - XDP load balancing, sockmap socket redirect, and a
  Hubble-style observability ring buffer - run against a real `kind`
  cluster with Cilium.

Plus a foreword, an epilogue, and three appendices (Aya & eBPF API
reference, networking & kernel notation, recommended reading & tools).

## Highlights

- Every concept explained from first principles; every eBPF hook, helper,
  map type and Aya API defined before use.
- Every code block fully commented, verifier-conscious, and built in the
  shape the kernel accepts - the same discipline expected in a kernel or
  cloud-networking code review.
- A complete capstone: an XDP load balancer, sockmap socket redirection and
  a ring-buffer observability pipeline in one Rust workspace, deployed to a
  real cluster.
- 2D SVG diagrams for every chapter in the Night Owl palette: the packet
  path, the verifier pipeline, map layouts, XDP and tc hook positions,
  sockmap redirects, Kubernetes service routing, the Cilium data plane, and
  the capstone architecture.
- A Night Owl inspired dark theme (bluish-black, easy on the eyes) with full
  support for printing.

## Repository layout

```
ebpf-rust-networking-book/
├── LICENSE                      # MIT license
├── CODE_OF_CONDUCT.md           # Contributor Covenant 2.1
├── CONTRIBUTING.md              # How to contribute (read this first)
├── SECURITY.md                  # How to report vulnerabilities
├── CODING_STANDARDS.md          # The book's constitution
├── .github/workflows/
│   └── deploy-pages.yml         # GitHub Actions -> GitHub Pages
├── book/
│   ├── book.toml                # mdBook configuration
│   ├── custom.css               # Night Owl dark theme
│   └── src/                     # Markdown source of the book
└── code/                        # Buildable companions, one per chapter
```

## Building locally

Requires [mdBook](https://rust-lang.github.io/mdBook/) v0.5.x:

```bash
mdbook build book       # compile to book/book/
mdbook serve book       # live preview at http://localhost:3000
```

The Rust companions need the Aya toolchain: `bpf-linker` for the kernel-side
programs and a plain Rust toolchain for the userspace side. Loading and
running the eBPF programs requires Linux 5.15+ with `CONFIG_BPF`,
`CONFIG_BPF_SYSCALL` and `CONFIG_DEBUG_INFO_BTF=y`; the capstone needs a
`kind` cluster or any small Kubernetes distribution.

## Contributing

Corrections, clarifications and missing concepts are all welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) first. If you find a bug in a
program, a packet-path claim, or a number, open an issue - the book is a
living document.

## License

MIT. See [LICENSE](LICENSE) for details.
