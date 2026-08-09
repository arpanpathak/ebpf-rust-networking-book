# Security Policy

This repository hosts a book: Markdown sources, CSS, and a CI workflow. It
does not ship executable eBPF programs that are loaded into kernels, and the
code snippets are teaching material, not production libraries. Nonetheless,
we take security reports seriously - especially because this book teaches
kernel-level networking, where mistakes have real consequences.

## Reporting a vulnerability

Do **not** open a public issue for security problems. Instead, report them
privately by email to the repository owner (see the git author information in
the repository) with the subject line `[ebpf-rust-networking-book] security report`.

Please include:

1. A description of the issue and its impact.
2. The affected file and section (for content) or workflow (for CI).
3. A minimal reproduction, if applicable.

## What is in scope

- Malicious or broken instructions in the book's code snippets that could
  cause data loss, system damage, or kernel instability if followed
  literally (e.g. a snippet that would crash a loaded eBPF program or
  mis-handle packet memory).
- Compromised dependencies in the GitHub Actions workflow
  (`actions/checkout`, `actions/configure-pages`, etc.).
- Phishing or malicious links in the book or README.

## What is out of scope

- General eBPF programming mistakes (the book exists to teach these; report
  them as normal issues instead).
- Vulnerabilities in the Linux kernel's BPF subsystem, Aya, Cilium, or
  related projects; report those to the respective projects.

## Response

We will acknowledge receipt within 7 days and aim to resolve or triage the
issue within 30 days. As this is a volunteer project, response times may
vary.
