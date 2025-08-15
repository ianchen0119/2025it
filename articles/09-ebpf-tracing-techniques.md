# 第9篇：全面掌握 eBPF 追蹤技術

> **系列文章**：30 篇文帶你用 eBPF 與 Golang 打造 Linux Scheduler  
> **作者**：Ian Chen  
> **日期**：2025年8月17日

## 前言

eBPF 的追蹤功能是其最強大的特性之一，能夠讓我們深入系統內核，監控和分析系統行為。今天我們將全面學習 eBPF 的各種追蹤機制，包括 kprobe、uprobe、tracepoint、fentry/fexit 等技術。

通過本篇文章，您將學會：
- 各種追蹤技術的原理和應用場景
- 如何選擇適合的追蹤方式
- 實戰開發系統追蹤工具
- 追蹤技術的效能最佳化

## eBPF 追蹤技術概覽

### 追蹤技術分類

```
eBPF 追蹤技術
├── 核心空間追蹤
│   ├── kprobe/kretprobe     - 動態核心函數追蹤
│   ├── tracepoint           - 靜態追蹤點
│   ├── fentry/fexit         - 高效能函數入口/出口追蹤
│   ├── raw_tracepoint       - 原始追蹤點
│   └── perf_event           - 效能事件追蹤
├── 使用者空間追蹤
│   ├── uprobe/uretprobe     - 使用者程式函數追蹤
│   └── USDT                 - 使用者定義靜態追蹤點
└── 網路追蹤
    ├── socket filter        - Socket 過濾追蹤
    ├── TC (Traffic Control) - 流量控制追蹤
    └── XDP                  - 數據包處理追蹤
```

### 追蹤技術比較

| 技術 | 穩定性 | 效能 | 靈活性 | 使用場景 |
|------|--------|------|--------|----------|
| tracepoint | 高 | 高 | 中 | 穩定的系統監控 |
| kprobe | 中 | 中 | 高 | 動態函數分析 |
| fentry/fexit | 高 | 最高 | 高 | 高效能追蹤 |
| uprobe | 中 | 低 | 高 | 應用程式分析 |

## Kprobe/Kretprobe 深度剖析

### 基本原理

kprobe 通過在目標函數入口插入斷點，當函數被調用時觸發 eBPF 程式：

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// 追蹤系統調用統計
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, u64);
} syscall_count SEC(".maps");

// 函數執行時間統計
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, u64);
} function_time SEC(".maps");

// 追蹤 sys_openat
SEC("kprobe/do_sys_openat2")
int kprobe_openat_entry(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 ts = bpf_ktime_get_ns();
    
    // 記錄函數進入時間
    bpf_map_update_elem(&function_time, &pid, &ts, BPF_ANY);
    
    // 取得檔案路徑參數
    int dfd = (int)PT_REGS_PARM1(ctx);
    struct filename *filename = (struct filename *)PT_REGS_PARM2(ctx);
    
    if (filename) {
        char path[256];
        BPF_CORE_READ_STR(path, sizeof(path), filename, name);
        bpf_printk("PID %d opening: %s", pid, path);
    }
    
    return 0;
}

// 追蹤 sys_openat 返回
SEC("kretprobe/do_sys_openat2")
int kretprobe_openat_exit(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 *start_ts = bpf_map_lookup_elem(&function_time, &pid);
    
    if (start_ts) {
        u64 end_ts = bpf_ktime_get_ns();
        u64 duration = end_ts - *start_ts;
        
        bpf_printk("PID %d openat duration: %llu ns", pid, duration);
        
        // 清理時間記錄
        bpf_map_delete_elem(&function_time, &pid);
        
        // 更新系統調用計數
        u64 *count = bpf_map_lookup_elem(&syscall_count, &pid);
        if (count) {
            (*count)++;
        } else {
            u64 initial = 1;
            bpf_map_update_elem(&syscall_count, &pid, &initial, BPF_ANY);
        }
    }
    
    // 取得返回值
    long ret = PT_REGS_RC(ctx);
    if (ret < 0) {
        bpf_printk("PID %d openat failed: %ld", pid, ret);
    }
    
    return 0;
}
```

### 進階 kprobe 技巧

```c
// 條件追蹤：只追蹤特定程序
SEC("kprobe/vfs_read")
int kprobe_vfs_read(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // 只追蹤特定 PID
    if (pid != TARGET_PID) {
        return 0;
    }
    
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    size_t count = (size_t)PT_REGS_PARM3(ctx);
    
    // 取得檔案資訊
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (dentry) {
        char filename[64];
        BPF_CORE_READ_STR(filename, sizeof(filename), dentry, d_name.name);
        bpf_printk("Reading %zu bytes from %s", count, filename);
    }
    
    return 0;
}

// 參數過濾：只追蹤特定檔案類型
SEC("kprobe/vfs_open")
int kprobe_vfs_open(struct pt_regs *ctx)
{
    struct path *path = (struct path *)PT_REGS_PARM1(ctx);
    struct dentry *dentry = BPF_CORE_READ(path, dentry);
    
    if (dentry) {
        char filename[64];
        BPF_CORE_READ_STR(filename, sizeof(filename), dentry, d_name.name);
        
        // 只追蹤 .log 檔案
        int len = bpf_probe_read_str(filename, sizeof(filename), 
                                     BPF_CORE_READ(dentry, d_name.name));
        if (len > 4 && 
            filename[len-4] == '.' && 
            filename[len-3] == 'l' && 
            filename[len-2] == 'o' && 
            filename[len-1] == 'g') {
            bpf_printk("Opening log file: %s", filename);
        }
    }
    
    return 0;
}
```

## Tracepoint 靜態追蹤

### Tracepoint 基礎

Tracepoint 是核心中預定義的靜態追蹤點，效能高且穩定：

```c
// 追蹤程序排程事件
SEC("tp/sched/sched_switch")
int trace_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    // 取得切換資訊
    u32 prev_pid = ctx->prev_pid;
    u32 next_pid = ctx->next_pid;
    
    char prev_comm[16], next_comm[16];
    __builtin_memcpy(prev_comm, ctx->prev_comm, sizeof(prev_comm));
    __builtin_memcpy(next_comm, ctx->next_comm, sizeof(next_comm));
    
    bpf_printk("CPU switch: %s(%d) -> %s(%d)", 
               prev_comm, prev_pid, next_comm, next_pid);
    
    return 0;
}

// 追蹤記憶體分配
SEC("tp/kmem/kmalloc")
int trace_kmalloc(struct trace_event_raw_kmalloc *ctx)
{
    size_t bytes_req = ctx->bytes_req;
    size_t bytes_alloc = ctx->bytes_alloc;
    void *ptr = ctx->ptr;
    
    if (bytes_req > 4096) { // 只追蹤大分配
        bpf_printk("Large kmalloc: req=%zu alloc=%zu ptr=%p", 
                   bytes_req, bytes_alloc, ptr);
    }
    
    return 0;
}

// 追蹤網路接收
SEC("tp/net/netif_receive_skb")
int trace_netif_receive_skb(struct trace_event_raw_netif_receive_skb *ctx)
{
    char name[16];
    __builtin_memcpy(name, ctx->name, sizeof(name));
    
    bpf_printk("Network RX on %s: len=%d", name, ctx->len);
    
    return 0;
}
```

### 系統調用追蹤

```c
// 通用系統調用進入追蹤
SEC("tp/raw_syscalls/sys_enter")
int trace_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    u64 syscall_id = ctx->id;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // 只追蹤特定系統調用
    switch (syscall_id) {
        case 2:   // open
        case 257: // openat
        case 3:   // close
        case 0:   // read
        case 1:   // write
            bpf_printk("PID %d syscall %lld", pid, syscall_id);
            break;
        default:
            return 0;
    }
    
    return 0;
}

// 系統調用退出追蹤
SEC("tp/raw_syscalls/sys_exit")
int trace_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    long ret = ctx->ret;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (ret < 0) {
        bpf_printk("PID %d syscall failed: %ld", pid, ret);
    }
    
    return 0;
}
```

## Fentry/Fexit 高效能追蹤

### 基本使用

fentry/fexit 是最新的追蹤技術，提供最佳效能：

```c
// 函數入口追蹤
SEC("fentry/do_unlinkat")
int BPF_PROG(fentry_unlinkat, int dfd, struct filename *name)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    char filename[64];
    BPF_CORE_READ_STR(filename, sizeof(filename), name, name);
    
    bpf_printk("PID %d unlinking: %s", pid, filename);
    
    return 0;
}

// 函數退出追蹤
SEC("fexit/do_unlinkat")
int BPF_PROG(fexit_unlinkat, int dfd, struct filename *name, long ret)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (ret == 0) {
        char filename[64];
        BPF_CORE_READ_STR(filename, sizeof(filename), name, name);
        bpf_printk("PID %d successfully unlinked: %s", pid, filename);
    } else {
        bpf_printk("PID %d unlink failed: %ld", pid, ret);
    }
    
    return 0;
}
```

### 複雜參數處理

```c
// 追蹤複雜結構體參數
SEC("fentry/tcp_sendmsg")
int BPF_PROG(fentry_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    // 取得 socket 資訊
    u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    
    if (family == AF_INET) {
        u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        
        bpf_printk("TCP send: %pI4:%d -> %pI4:%d, size=%zu", 
                   &saddr, sport, &daddr, dport, size);
    }
    
    return 0;
}

// 追蹤網路接收
SEC("fentry/tcp_recvmsg")
int BPF_PROG(fentry_tcp_recvmsg, struct sock *sk, struct msghdr *msg, 
             size_t len, int flags, int *addr_len)
{
    u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    
    bpf_printk("TCP recv: port %d<-%d, len=%zu", sport, dport, len);
    
    return 0;
}
```

## Uprobe 使用者空間追蹤

### 基本 Uprobe

```c
// 追蹤 libc 函數
SEC("uprobe/libc.so.6:malloc")
int uprobe_malloc(struct pt_regs *ctx)
{
    size_t size = (size_t)PT_REGS_PARM1(ctx);
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (size > 1024) { // 只追蹤大分配
        bpf_printk("PID %d malloc large: %zu bytes", pid, size);
    }
    
    return 0;
}

SEC("uretprobe/libc.so.6:malloc")
int uretprobe_malloc(struct pt_regs *ctx)
{
    void *ptr = (void *)PT_REGS_RC(ctx);
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    bpf_printk("PID %d malloc returned: %p", pid, ptr);
    
    return 0;
}

// 追蹤 free
SEC("uprobe/libc.so.6:free")
int uprobe_free(struct pt_regs *ctx)
{
    void *ptr = (void *)PT_REGS_PARM1(ctx);
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (ptr) {
        bpf_printk("PID %d freeing: %p", pid, ptr);
    }
    
    return 0;
}
```

### 追蹤 Go 程式

```c
// 追蹤 Go runtime
SEC("uprobe//usr/bin/myapp:runtime.mallocgc")
int uprobe_go_malloc(struct pt_regs *ctx)
{
    u64 size = (u64)PT_REGS_PARM1(ctx);
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    bpf_printk("Go PID %d mallocgc: %llu bytes", pid, size);
    
    return 0;
}

// 追蹤 Go GC
SEC("uprobe//usr/bin/myapp:runtime.gcStart")
int uprobe_go_gc_start(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 ts = bpf_ktime_get_ns();
    
    bpf_printk("Go PID %d GC start at %llu", pid, ts);
    
    return 0;
}
```

## 實戰專案：系統行為分析器

### 專案架構

建立 `system_tracer.h`：

```c
#ifndef __SYSTEM_TRACER_H__
#define __SYSTEM_TRACER_H__

#include <linux/types.h>

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 256

// 事件類型
enum event_type {
    EVENT_SYSCALL_ENTER = 1,
    EVENT_SYSCALL_EXIT,
    EVENT_FILE_OPEN,
    EVENT_FILE_READ,
    EVENT_FILE_WRITE,
    EVENT_NETWORK_SEND,
    EVENT_NETWORK_RECV,
    EVENT_PROCESS_FORK,
    EVENT_PROCESS_EXIT,
    EVENT_MEMORY_ALLOC,
    EVENT_MEMORY_FREE,
};

// 通用事件結構
struct event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 event_type;
    char comm[TASK_COMM_LEN];
    union {
        struct {
            __u64 syscall_id;
            __s64 ret_value;
        } syscall;
        
        struct {
            char filename[MAX_FILENAME_LEN];
            __u32 flags;
            __u16 mode;
        } file_op;
        
        struct {
            __u32 src_ip;
            __u32 dst_ip;
            __u16 src_port;
            __u16 dst_port;
            __u32 bytes;
        } network;
        
        struct {
            __u32 child_pid;
        } process;
        
        struct {
            __u64 size;
            __u64 ptr;
        } memory;
    } data;
} __attribute__((packed));

// 統計資訊
struct trace_stats {
    __u64 total_events;
    __u64 syscall_events;
    __u64 file_events;
    __u64 network_events;
    __u64 process_events;
    __u64 memory_events;
    __u64 dropped_events;
} __attribute__((packed));

#endif /* __SYSTEM_TRACER_H__ */
```

### eBPF 程式實作

建立 `system_tracer.bpf.c`：

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "system_tracer.h"

// Ring Buffer for events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB
} events SEC(".maps");

// Statistics
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct trace_stats);
} stats_map SEC(".maps");

// Configuration
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config_map SEC(".maps");

// 填充基本事件資訊
static __always_inline void fill_event_basic(struct event *e, __u32 event_type)
{
    e->timestamp = bpf_ktime_get_ns();
    e->event_type = event_type;
    
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = pid_tgid & 0xFFFFFFFF;
    
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    
    bpf_get_current_comm(e->comm, sizeof(e->comm));
}

// 更新統計
static __always_inline void update_stats(__u32 event_type)
{
    __u32 key = 0;
    struct trace_stats *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (!stats) {
        return;
    }
    
    __sync_fetch_and_add(&stats->total_events, 1);
    
    switch (event_type) {
        case EVENT_SYSCALL_ENTER:
        case EVENT_SYSCALL_EXIT:
            __sync_fetch_and_add(&stats->syscall_events, 1);
            break;
        case EVENT_FILE_OPEN:
        case EVENT_FILE_READ:
        case EVENT_FILE_WRITE:
            __sync_fetch_and_add(&stats->file_events, 1);
            break;
        case EVENT_NETWORK_SEND:
        case EVENT_NETWORK_RECV:
            __sync_fetch_and_add(&stats->network_events, 1);
            break;
        case EVENT_PROCESS_FORK:
        case EVENT_PROCESS_EXIT:
            __sync_fetch_and_add(&stats->process_events, 1);
            break;
        case EVENT_MEMORY_ALLOC:
        case EVENT_MEMORY_FREE:
            __sync_fetch_and_add(&stats->memory_events, 1);
            break;
    }
}

// 檢查是否應該追蹤該 PID
static __always_inline bool should_trace_pid(__u32 pid)
{
    __u32 key = 0;
    __u32 *target_pid = bpf_map_lookup_elem(&config_map, &key);
    
    // 如果沒有設定目標 PID，則追蹤所有
    if (!target_pid || *target_pid == 0) {
        return true;
    }
    
    return pid == *target_pid;
}

// 系統調用進入追蹤
SEC("tp/raw_syscalls/sys_enter")
int trace_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (!should_trace_pid(pid)) {
        return 0;
    }
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        update_stats(EVENT_SYSCALL_ENTER);
        return 0;
    }
    
    fill_event_basic(e, EVENT_SYSCALL_ENTER);
    e->data.syscall.syscall_id = ctx->id;
    e->data.syscall.ret_value = 0;
    
    bpf_ringbuf_submit(e, 0);
    update_stats(EVENT_SYSCALL_ENTER);
    
    return 0;
}

// 系統調用退出追蹤
SEC("tp/raw_syscalls/sys_exit")
int trace_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (!should_trace_pid(pid)) {
        return 0;
    }
    
    // 只記錄錯誤的系統調用
    if (ctx->ret >= 0) {
        return 0;
    }
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    fill_event_basic(e, EVENT_SYSCALL_EXIT);
    e->data.syscall.syscall_id = 0; // 無法取得 syscall id
    e->data.syscall.ret_value = ctx->ret;
    
    bpf_ringbuf_submit(e, 0);
    update_stats(EVENT_SYSCALL_EXIT);
    
    return 0;
}

// 檔案開啟追蹤
SEC("kprobe/do_sys_openat2")
int kprobe_openat(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (!should_trace_pid(pid)) {
        return 0;
    }
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    fill_event_basic(e, EVENT_FILE_OPEN);
    
    // 取得檔案名稱參數
    struct filename *filename = (struct filename *)PT_REGS_PARM2(ctx);
    if (filename) {
        BPF_CORE_READ_STR(e->data.file_op.filename, 
                         sizeof(e->data.file_op.filename),
                         filename, name);
    }
    
    // 取得 flags 參數
    e->data.file_op.flags = (int)PT_REGS_PARM3(ctx);
    
    bpf_ringbuf_submit(e, 0);
    update_stats(EVENT_FILE_OPEN);
    
    return 0;
}

// 網路傳送追蹤
SEC("fentry/tcp_sendmsg")
int BPF_PROG(fentry_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (!should_trace_pid(pid)) {
        return 0;
    }
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    fill_event_basic(e, EVENT_NETWORK_SEND);
    
    // 取得網路資訊
    u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family == AF_INET) {
        e->data.network.src_ip = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        e->data.network.dst_ip = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        e->data.network.src_port = BPF_CORE_READ(sk, __sk_common.skc_num);
        e->data.network.dst_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
        e->data.network.bytes = size;
    }
    
    bpf_ringbuf_submit(e, 0);
    update_stats(EVENT_NETWORK_SEND);
    
    return 0;
}

// 程序 fork 追蹤
SEC("tp/sched/sched_process_fork")
int trace_process_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    __u32 pid = ctx->parent_pid;
    
    if (!should_trace_pid(pid)) {
        return 0;
    }
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    fill_event_basic(e, EVENT_PROCESS_FORK);
    e->data.process.child_pid = ctx->child_pid;
    
    bpf_ringbuf_submit(e, 0);
    update_stats(EVENT_PROCESS_FORK);
    
    return 0;
}

// 記憶體分配追蹤
SEC("tp/kmem/kmalloc")
int trace_kmalloc(struct trace_event_raw_kmalloc *ctx)
{
    // 只追蹤大分配
    if (ctx->bytes_req < 4096) {
        return 0;
    }
    
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (!should_trace_pid(pid)) {
        return 0;
    }
    
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    fill_event_basic(e, EVENT_MEMORY_ALLOC);
    e->data.memory.size = ctx->bytes_req;
    e->data.memory.ptr = (__u64)ctx->ptr;
    
    bpf_ringbuf_submit(e, 0);
    update_stats(EVENT_MEMORY_ALLOC);
    
    return 0;
}

char _license[] SEC("license") = "GPL";
```

### Go 分析器實作

建立 `main.go`：

```go
package main

import (
    "bytes"
    "encoding/binary"
    "fmt"
    "log"
    "net"
    "os"
    "os/signal"
    "syscall"
    "time"
    "unsafe"

    "github.com/aquasecurity/libbpfgo"
)

// 事件類型
const (
    EventSyscallEnter = 1
    EventSyscallExit  = 2
    EventFileOpen     = 3
    EventFileRead     = 4
    EventFileWrite    = 5
    EventNetworkSend  = 6
    EventNetworkRecv  = 7
    EventProcessFork  = 8
    EventProcessExit  = 9
    EventMemoryAlloc  = 10
    EventMemoryFree   = 11
)

// 對應 C 結構體
type Event struct {
    Timestamp uint64
    PID       uint32
    TID       uint32
    UID       uint32
    EventType uint32
    Comm      [16]byte
    Data      [256]byte // Union data
}

type SyscallData struct {
    SyscallID uint64
    RetValue  int64
}

type FileOpData struct {
    Filename [256]byte
    Flags    uint32
    Mode     uint16
    _        [2]byte // padding
}

type NetworkData struct {
    SrcIP   uint32
    DstIP   uint32
    SrcPort uint16
    DstPort uint16
    Bytes   uint32
}

type ProcessData struct {
    ChildPID uint32
}

type MemoryData struct {
    Size uint64
    Ptr  uint64
}

type TraceStats struct {
    TotalEvents   uint64
    SyscallEvents uint64
    FileEvents    uint64
    NetworkEvents uint64
    ProcessEvents uint64
    MemoryEvents  uint64
    DroppedEvents uint64
}

type SystemTracer struct {
    module *libbpfgo.Module
    rb     *libbpfgo.RingBuffer
    stats  map[string]uint64
}

func NewSystemTracer(objPath string) (*SystemTracer, error) {
    module, err := libbpfgo.NewModuleFromFile(objPath)
    if err != nil {
        return nil, fmt.Errorf("failed to load BPF object: %v", err)
    }

    if err := module.BPFLoadObject(); err != nil {
        return nil, fmt.Errorf("failed to load BPF object: %v", err)
    }

    // 附加追蹤程式
    programs := map[string]string{
        "trace_sys_enter":     "tp/raw_syscalls/sys_enter",
        "trace_sys_exit":      "tp/raw_syscalls/sys_exit",
        "kprobe_openat":       "kprobe/do_sys_openat2",
        "fentry_tcp_sendmsg":  "fentry/tcp_sendmsg",
        "trace_process_fork":  "tp/sched/sched_process_fork",
        "trace_kmalloc":       "tp/kmem/kmalloc",
    }

    for progName, attachPoint := range programs {
        prog, err := module.GetProgram(progName)
        if err != nil {
            log.Printf("Warning: failed to get program %s: %v", progName, err)
            continue
        }

        var link *libbpfgo.BPFLink
        if len(attachPoint) > 3 && attachPoint[:3] == "tp/" {
            parts := strings.Split(attachPoint[3:], "/")
            if len(parts) == 2 {
                link, err = prog.AttachTracepoint(parts[0], parts[1])
            }
        } else if len(attachPoint) > 7 && attachPoint[:7] == "kprobe/" {
            link, err = prog.AttachKprobe(attachPoint[7:])
        } else if len(attachPoint) > 7 && attachPoint[:7] == "fentry/" {
            link, err = prog.AttachGeneric()
        }

        if err != nil {
            log.Printf("Warning: failed to attach %s: %v", progName, err)
        } else if link != nil {
            log.Printf("Attached %s to %s", progName, attachPoint)
        }
    }

    return &SystemTracer{
        module: module,
        stats:  make(map[string]uint64),
    }, nil
}

func (st *SystemTracer) SetTargetPID(pid uint32) error {
    configMap, err := st.module.GetMap("config_map")
    if err != nil {
        return fmt.Errorf("failed to get config map: %v", err)
    }

    key := uint32(0)
    return configMap.Update(unsafe.Pointer(&key), unsafe.Pointer(&pid))
}

func (st *SystemTracer) StartTracing() error {
    var err error
    st.rb, err = st.module.InitRingBuf("events", st.handleEvent)
    if err != nil {
        return fmt.Errorf("failed to init ring buffer: %v", err)
    }

    st.rb.Start()
    return nil
}

func (st *SystemTracer) handleEvent(data []byte) {
    event := (*Event)(unsafe.Pointer(&data[0]))
    
    comm := nullTerminatedString(event.Comm[:])
    timestamp := time.Unix(0, int64(event.Timestamp))
    
    st.stats["total"]++
    
    eventTypeStr := map[uint32]string{
        EventSyscallEnter: "SYSCALL_ENTER",
        EventSyscallExit:  "SYSCALL_EXIT",
        EventFileOpen:     "FILE_OPEN",
        EventFileRead:     "FILE_READ",
        EventFileWrite:    "FILE_WRITE",
        EventNetworkSend:  "NETWORK_SEND",
        EventNetworkRecv:  "NETWORK_RECV",
        EventProcessFork:  "PROCESS_FORK",
        EventProcessExit:  "PROCESS_EXIT",
        EventMemoryAlloc:  "MEMORY_ALLOC",
        EventMemoryFree:   "MEMORY_FREE",
    }[event.EventType]
    
    st.stats[eventTypeStr]++
    
    fmt.Printf("[%s] %s PID=%d TID=%d UID=%d Comm=%s",
        timestamp.Format("15:04:05.000000"),
        eventTypeStr,
        event.PID,
        event.TID,
        event.UID,
        comm)
    
    // 解析特定事件數據
    switch event.EventType {
    case EventSyscallEnter:
        syscallData := (*SyscallData)(unsafe.Pointer(&event.Data[0]))
        fmt.Printf(" SyscallID=%d", syscallData.SyscallID)
        
    case EventSyscallExit:
        syscallData := (*SyscallData)(unsafe.Pointer(&event.Data[0]))
        fmt.Printf(" RetValue=%d", syscallData.RetValue)
        
    case EventFileOpen:
        fileData := (*FileOpData)(unsafe.Pointer(&event.Data[0]))
        filename := nullTerminatedString(fileData.Filename[:])
        fmt.Printf(" File=%s Flags=0x%x", filename, fileData.Flags)
        
    case EventNetworkSend:
        netData := (*NetworkData)(unsafe.Pointer(&event.Data[0]))
        srcIP := make(net.IP, 4)
        dstIP := make(net.IP, 4)
        binary.LittleEndian.PutUint32(srcIP, netData.SrcIP)
        binary.LittleEndian.PutUint32(dstIP, netData.DstIP)
        fmt.Printf(" %s:%d -> %s:%d Bytes=%d",
            srcIP, netData.SrcPort,
            dstIP, netData.DstPort,
            netData.Bytes)
            
    case EventProcessFork:
        procData := (*ProcessData)(unsafe.Pointer(&event.Data[0]))
        fmt.Printf(" ChildPID=%d", procData.ChildPID)
        
    case EventMemoryAlloc:
        memData := (*MemoryData)(unsafe.Pointer(&event.Data[0]))
        fmt.Printf(" Size=%d Ptr=0x%x", memData.Size, memData.Ptr)
    }
    
    fmt.Println()
}

func (st *SystemTracer) GetStats() (*TraceStats, error) {
    statsMap, err := st.module.GetMap("stats_map")
    if err != nil {
        return nil, fmt.Errorf("failed to get stats map: %v", err)
    }

    key := uint32(0)
    value, err := statsMap.GetValue(unsafe.Pointer(&key))
    if err != nil {
        return nil, fmt.Errorf("failed to get stats: %v", err)
    }

    // 處理 Per-CPU 統計
    stats := &TraceStats{}
    cpuCount := len(value) / int(unsafe.Sizeof(*stats))
    
    for i := 0; i < cpuCount; i++ {
        offset := i * int(unsafe.Sizeof(*stats))
        cpuStats := (*TraceStats)(unsafe.Pointer(&value[offset]))
        
        stats.TotalEvents += cpuStats.TotalEvents
        stats.SyscallEvents += cpuStats.SyscallEvents
        stats.FileEvents += cpuStats.FileEvents
        stats.NetworkEvents += cpuStats.NetworkEvents
        stats.ProcessEvents += cpuStats.ProcessEvents
        stats.MemoryEvents += cpuStats.MemoryEvents
        stats.DroppedEvents += cpuStats.DroppedEvents
    }

    return stats, nil
}

func (st *SystemTracer) PrintStats() {
    fmt.Println("\n=== System Tracer Statistics ===")
    
    // Ring Buffer 統計
    fmt.Printf("Ring Buffer Events: %d\n", st.stats["total"])
    for eventType, count := range st.stats {
        if eventType != "total" {
            fmt.Printf("  %s: %d\n", eventType, count)
        }
    }
    
    // eBPF Map 統計
    if stats, err := st.GetStats(); err == nil {
        fmt.Printf("\neBPF Map Statistics:\n")
        fmt.Printf("  Total Events: %d\n", stats.TotalEvents)
        fmt.Printf("  Syscall Events: %d\n", stats.SyscallEvents)
        fmt.Printf("  File Events: %d\n", stats.FileEvents)
        fmt.Printf("  Network Events: %d\n", stats.NetworkEvents)
        fmt.Printf("  Process Events: %d\n", stats.ProcessEvents)
        fmt.Printf("  Memory Events: %d\n", stats.MemoryEvents)
        fmt.Printf("  Dropped Events: %d\n", stats.DroppedEvents)
    }
}

func (st *SystemTracer) Close() {
    if st.rb != nil {
        st.rb.Stop()
        st.rb.Close()
    }
    if st.module != nil {
        st.module.Close()
    }
}

func nullTerminatedString(b []byte) string {
    if i := bytes.IndexByte(b, 0); i >= 0 {
        return string(b[:i])
    }
    return string(b)
}

func main() {
    if len(os.Args) < 2 {
        fmt.Printf("Usage: %s [PID]\n", os.Args[0])
        fmt.Printf("  PID: Target process ID (0 for all processes)\n")
        os.Exit(1)
    }

    var targetPID uint32
    if len(os.Args) > 1 {
        if _, err := fmt.Sscanf(os.Args[1], "%d", &targetPID); err != nil {
            log.Fatalf("Invalid PID: %v", err)
        }
    }

    tracer, err := NewSystemTracer("system_tracer.bpf.o")
    if err != nil {
        log.Fatalf("Failed to create tracer: %v", err)
    }
    defer tracer.Close()

    if err := tracer.SetTargetPID(targetPID); err != nil {
        log.Fatalf("Failed to set target PID: %v", err)
    }

    if err := tracer.StartTracing(); err != nil {
        log.Fatalf("Failed to start tracing: %v", err)
    }

    if targetPID == 0 {
        fmt.Println("System Tracer started (tracing all processes)")
    } else {
        fmt.Printf("System Tracer started (tracing PID %d)\n", targetPID)
    }
    fmt.Println("Press Ctrl+C to stop...")

    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

    ticker := time.NewTicker(30 * time.Second)
    defer ticker.Stop()

    for {
        select {
        case <-ticker.C:
            tracer.PrintStats()
        case <-sigChan:
            fmt.Println("\nShutting down...")
            tracer.PrintStats()
            return
        }
    }
}
```

## 效能最佳化技巧

### 1. 事件過濾

```c
// 在 eBPF 中早期過濾
SEC("tp/raw_syscalls/sys_enter")
int trace_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    // 只追蹤特定系統調用
    if (ctx->id != 2 && ctx->id != 257) { // open, openat
        return 0;
    }
    
    // 只追蹤特定程序
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid < 1000) { // 跳過系統程序
        return 0;
    }
    
    // 處理事件...
    return 0;
}
```

### 2. 批次處理

```c
#define BATCH_SIZE 64

struct event_batch {
    u32 count;
    struct event events[BATCH_SIZE];
};

static struct event_batch batch = {};

static __always_inline void add_to_batch(struct event *e)
{
    if (batch.count < BATCH_SIZE) {
        __builtin_memcpy(&batch.events[batch.count], e, sizeof(*e));
        batch.count++;
        
        if (batch.count == BATCH_SIZE) {
            bpf_ringbuf_output(&events, &batch, sizeof(batch), 0);
            batch.count = 0;
        }
    }
}
```

### 3. 記憶體最佳化

```c
// 使用 per-CPU maps 避免鎖定
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, u64);
} per_cpu_stats SEC(".maps");

// 使用 stack 而非 heap
static __always_inline void process_event(void)
{
    struct event event = {}; // stack allocation
    fill_event_basic(&event, EVENT_TYPE);
    // 處理事件...
}
```

## 除錯與問題排查

### 1. 檢查追蹤點可用性

```bash
# 檢查 tracepoint 可用性
ls /sys/kernel/debug/tracing/events/sched/

# 檢查 kprobe 可用性
grep "do_sys_openat2" /proc/kallsyms

# 檢查 fentry 支援
bpftool feature | grep fentry
```

### 2. 追蹤程式除錯

```c
// 使用 bpf_printk 除錯
SEC("kprobe/do_sys_openat2")
int debug_kprobe(struct pt_regs *ctx)
{
    bpf_printk("kprobe triggered: PID=%d", bpf_get_current_pid_tgid() >> 32);
    return 0;
}
```

```bash
# 檢視 debug 輸出
cat /sys/kernel/debug/tracing/trace_pipe
```

### 3. 效能分析

```bash
# 檢查 eBPF 程式統計
bpftool prog show
bpftool prog dump xlated id <ID>

# 檢查 Map 使用情況
bpftool map show
bpftool map dump id <ID>
```

## 總結

通過本篇文章，我們全面學習了 eBPF 追蹤技術：

1. **掌握了各種追蹤機制**：kprobe、tracepoint、fentry/fexit、uprobe
2. **理解了技術選擇原則**：穩定性、效能、靈活性的權衡
3. **實作了完整的追蹤系統**：多類型事件統一處理
4. **學會了效能最佳化**：事件過濾、批次處理、記憶體最佳化
5. **掌握了除錯技巧**：問題診斷和效能分析

這些追蹤技術是 eBPF 應用的核心，為後續學習調度器開發奠定了堅實基礎。

## 思考題

1. 如何實現動態開啟/關閉特定類型的追蹤？
2. 如何處理高頻事件導致的效能問題？
3. 如何實現跨程序的呼叫鏈追蹤？

## 參考資源

- [eBPF Tracing Documentation](https://docs.kernel.org/trace/index.html)
- [BPF Performance Tools](http://www.brendangregg.com/bpf-performance-tools-book.html)
- [Linux Tracing Systems](https://jvns.ca/blog/2017/07/05/linux-tracing-systems/)

---

**下一篇預告**：在下一篇文章中，我們將深入學習 eBPF 在 5G 網路中的應用，探索如何使用 eBPF 最佳化 GTP-U 隧道處理和流量管理。
