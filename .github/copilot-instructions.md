# Copilot Instructions for eBPF Systems Programming & Gthulhu Scheduler Project

## Project Overview

This repository contains technical articles and documentation about eBPF (extended Berkeley Packet Filter) systems programming, with a focus on the **Gthulhu project** - a Linux scheduler extension built on eBPF's sched_ext framework. The content covers advanced Linux kernel development, network optimization, and cloud-native scheduler customization.

## Core Architecture & Technologies

### Key Components
- **eBPF Programs**: Written in C with CO-RE (Compile Once, Run Everywhere) support
- **User-space Agents**: Primarily Go-based applications using libbpfgo
- **Kernel Integration**: Linux sched_ext framework (kernel v6.12+) for custom schedulers
- **Cloud-Native**: Kubernetes integration for distributed scheduler management

### Critical Dependencies
- Linux kernel v6.12+ with `CONFIG_SCHED_CLASS_EXT=y` and BTF support
- LLVM/Clang 17+ for eBPF compilation
- libbpf and libbpfgo libraries
- scx_goland_core framework for Go-based scheduler development

## Development Patterns

### eBPF Program Structure
When working with eBPF programs, follow these patterns:
```c
#include "vmlinux.h"
#include <bpf_helpers.h>
#include <bpf_tracing.h>

// Use BPF_STRUCT_OPS for scheduler extensions
SEC("struct_ops/enqueue")
void BPF_STRUCT_OPS(scheduler_enqueue, struct task_struct *p, u64 enq_flags)
{
    // sched_ext specific logic
}
```

### Go Integration
Use libbpfgo for userspace agents with skeleton files:
```go
// Load eBPF object and attach programs
bpfModule, err := bpf.NewModuleFromFile("program.o")
prog.AttachStructOps() // For sched_ext programs
```

### Build Process
- Generate BTF with `pahole --btf_encode`
- Use `bpftool gen skeleton` for C header generation
- Cross-compile with appropriate kernel headers

## Network & Performance Focus

### GTP5G Integration
The project heavily integrates with gtp5g kernel module for 5G networking:
- Trace downlink/uplink flows using fentry/fexit eBPF programs
- Monitor specific functions like `gtp5g_xmit_skb_ipv4`
- Optimize CPU affinity for IRQ handling

### Scheduler Optimization
- Virtual runtime (vruntime) based scheduling
- Dispatch queues (DSQ) for priority management
- CPU topology aware task placement
- Latency-sensitive task prioritization

## Testing & Debugging

### Kernel Debugging
- Use `decode_stacktrace.sh` for panic analysis
- Trace kernel functions with available_filter_functions
- Monitor eBPF output via `/sys/kernel/debug/tracing/trace_pipe`

### Testing Environment
- Use virtme-ng for kernel testing
- Docker compose for network topology simulation
- Kubernetes for cloud-native deployment testing

## Key Files & Patterns

### Essential Directories
- `source/`: Technical articles in Markdown format
- Look for `*.bpf.c` files for eBPF programs
- `Makefile` typically contains build targets for both eBPF and userspace components

### Common Operations
- Always check kernel version compatibility (v6.12+ for sched_ext)
- Verify BTF availability: `/sys/kernel/btf/vmlinux`
- Use `bpftool` for program inspection and BTF dumping
- Monitor scheduler behavior with Perfetto traces

## Code Style & Conventions

### eBPF Code
- Use SEC() annotations for program sections
- Follow kernel coding style for BPF programs
- Always include proper license declarations
- Use CO-RE macros like `BPF_CORE_READ` for portability

### Go Code
- Follow standard Go conventions
- Use proper error handling for BPF operations
- Implement graceful shutdown for long-running schedulers
- Handle BPF map operations with proper synchronization

### Documentation
- Technical articles use academic/research paper style
- Include performance measurements and comparisons
- Reference specific kernel versions and commit hashes
- Provide reproducible testing procedures

## Performance Considerations

- **Scheduler Latency**: Aim for microsecond-level task switching
- **Memory Management**: Avoid page faults in userspace schedulers
- **CPU Affinity**: Consider NUMA topology and IRQ binding
- **Ring Buffers**: Use appropriate buffer sizes for high-throughput scenarios

This project represents cutting-edge systems programming combining eBPF, Linux kernel development, and cloud-native architectures for real-world 5G networking optimization.
