# CODING_STANDARDS.md

This project has a constitution. It applies to every line of code in this book.

1. **Every primitive is explained.** No code block appears without a preceding
   explanation of every eBPF hook, helper, map type and Aya API it uses.
2. **No magic numbers.** Any value other than `0`, `1`, `-1` or a power of two
   required by a kernel or protocol constant is declared as a named constant.
3. **Every line of code is commented.** A reviewer must be able to verify the
   packet parsing, the map access and the error handling from the comments
   alone.
4. **No silent error handling.** Every Aya call and every map operation that
   can fail is checked, and the failure is logged or propagated.
5. **Boundary conditions are explicit.** Packet access is bounds-checked
   against `data_end`; map keys are checked before use; code whose invariants
   guarantee in-bounds access proves it in the comments.
6. **Verifier consciousness is assumed.** Programs are written in the shape
   the verifier accepts: bounded loops, no pointer arithmetic on packet
   pointers after helper calls that may reallocate, no unbounded recursion.
7. **No assumptions about the reader.** The book never refers to a kernel or
   library API without first defining the primitive it is built upon.
8. **Benchmarks are reproducible.** Any performance claim is accompanied by
   the kernel version, the NIC, the CPU, the compiler version, the flags, and
   the measurement method.
9. **Safety is the default.** Rust's safety is used, not fought: `aya-bpf`
   types for packet access, checked conversions, `Result` propagation, and
   no `unsafe` without a comment explaining exactly which invariant the
   verifier or the type system cannot prove.
10. **The code is the truth.** Every snippet in the book lives in `code/`,
    builds standalone, and is verified before the book is published.

These rules are not here to annoy you. Every violation listed above has been,
at some point, a verifier rejection, a silent packet drop, a kernel oops, or
a failed systems interview.
