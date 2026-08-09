# Summary

[Foreword](foreword.md)

---

# Part I  -  Foundations: The Kernel, the Packet, and the Toolchain

- [Chapter 1: The Linux Networking Stack from First Principles](chapters/part1_foundations/ch01_packet_path.md)
- [Chapter 2: The eBPF Virtual Machine  -  Verifier, JIT & the Safety Model](chapters/part1_foundations/ch02_ebpf_vm.md)
- [Chapter 3: Aya  -  eBPF Development in Rust](chapters/part1_foundations/ch03_aya_toolchain.md)

# Part II  -  eBPF Programs, Maps & the Data Path

- [Chapter 4: BPF Maps  -  The Kernel/Userspace Contract](chapters/part2_programs_maps/ch04_bpf_maps.md)
- [Chapter 5: XDP  -  eBPF at Line Rate](chapters/part2_programs_maps/ch05_xdp.md)
- [Chapter 6: Traffic Control & the Socket Filter Hooks](chapters/part2_programs_maps/ch06_tc_hooks.md)

# Part III  -  Protocols, Sockets & the Kernel Data Plane

- [Chapter 7: TCP/IP, Sockets & the Receive Path](chapters/part3_protocols_sockets/ch07_tcp_receive_path.md)
- [Chapter 8: Sockmap & SK_MSG  -  eBPF in the Socket Layer](chapters/part3_protocols_sockets/ch08_sockmap.md)
- [Chapter 9: cgroup eBPF  -  Socket Filtering & Resource Control](chapters/part3_protocols_sockets/ch09_cgroup_hooks.md)

# Part IV  -  Kubernetes Networking & Cilium

- [Chapter 10: The Kubernetes Networking Model  -  CNI, kube-proxy & Services](chapters/part4_kubernetes/ch10_k8s_networking.md)
- [Chapter 11: Cilium  -  The eBPF Data Plane for Kubernetes](chapters/part4_kubernetes/ch11_cilium.md)
- [Chapter 12: Cilium Service Mesh, Security & Hubble](chapters/part4_kubernetes/ch12_cilium_mesh_security.md)

# Part V  -  Production Systems Engineering

- [Chapter 13: Performance Engineering for eBPF](chapters/part5_production/ch13_performance.md)
- [Chapter 14: Testing, Debugging & Shipping eBPF in Rust](chapters/part5_production/ch14_testing_debugging.md)
- [Chapter 15: Security  -  The eBPF Attack Surface](chapters/part5_production/ch15_security.md)

# Part VI  -  The Capstone

- [Chapter 16: Capstone  -  A Service-Mesh Data Path in Rust with eBPF](chapters/part6_capstone/ch16_capstone.md)

---

[Epilogue  -  The Road Ahead](epilogue.md)
[Appendix A  -  Aya & eBPF API Reference](appendix_a_ebpf_api_reference.md)
[Appendix B  -  Networking & Kernel Notation](appendix_b_networking_notation.md)
[Appendix C  -  Recommended Reading & Tools](appendix_c_reading.md)
