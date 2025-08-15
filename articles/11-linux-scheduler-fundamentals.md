# 第11篇：Linux 調度器基礎：從 CFS 到 sched_ext

> **系列文章**：30 篇文帶你用 eBPF 與 Golang 打造 Linux Scheduler  
> **作者**：Ian Chen  
> **日期**：2025年8月19日

## 前言

在前面的文章中，我們深入學習了 eBPF 的各種技術，現在是時候將這些技術應用到我們的終極目標：打造一個基於 eBPF 的 Linux 調度器。但在開始之前，我們需要深入理解 Linux 調度器的基本原理和現有實作。

今天我們將學習：
- Linux 調度器的演進歷史
- CFS (Completely Fair Scheduler) 的核心原理
- sched_ext 框架的設計理念
- 調度器的效能指標與評估方法
- 為自定義調度器開發做準備

## Linux 調度器演進史

### 調度器發展時間軸

```
1991    Linux 0.01    - 簡單的 Round Robin 調度器
  ↓
1995    Linux 1.2     - 增加優先級支援
  ↓
2001    Linux 2.4     - O(n) 調度器，支援 SMP
  ↓
2003    Linux 2.6     - O(1) 調度器，改善即時效能
  ↓
2007    Linux 2.6.23  - CFS (Completely Fair Scheduler)
  ↓
2016    Linux 4.6     - 增加調度域和負載平衡最佳化
  ↓
2024    Linux 6.12    - sched_ext 框架引入
```

### 調度器設計挑戰

現代 Linux 調度器需要平衡多個目標：

1. **公平性 (Fairness)**：確保所有程序得到公平的 CPU 時間
2. **效能 (Performance)**：最小化調度開銷
3. **即時性 (Real-time)**：支援即時工作負載
4. **可擴展性 (Scalability)**：在多核心系統上表現良好
5. **回應性 (Responsiveness)**：快速響應互動式工作負載

## CFS 調度器深度剖析

### CFS 核心概念

CFS 是目前 Linux 的預設調度器，基於以下核心概念：

#### 1. Virtual Runtime (vruntime)

```c
// CFS 中的 virtual runtime 計算
struct sched_entity {
    struct load_weight      load;
    struct rb_node          run_node;
    u64                     vruntime;    // 虛擬執行時間
    u64                     prev_sum_exec_runtime;
    u64                     sum_exec_runtime;
    // ...
};

// vruntime 更新公式
static void update_curr(struct cfs_rq *cfs_rq)
{
    struct sched_entity *curr = cfs_rq->curr;
    u64 now = rq_clock_task(rq_of(cfs_rq));
    u64 delta_exec;

    delta_exec = now - curr->exec_start;
    curr->exec_start = now;

    curr->sum_exec_runtime += delta_exec;
    
    // 根據權重調整 vruntime
    curr->vruntime += calc_delta_fair(delta_exec, curr);
}
```

#### 2. Red-Black Tree

CFS 使用紅黑樹管理可執行的任務：

```c
// 紅黑樹節點插入
static void __enqueue_entity(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
    struct rb_node **link = &cfs_rq->tasks_timeline.rb_root.rb_node;
    struct rb_node *parent = NULL;
    struct sched_entity *entry;
    bool leftmost = true;

    while (*link) {
        parent = *link;
        entry = rb_entry(parent, struct sched_entity, run_node);

        if (entity_before(se, entry)) {
            link = &parent->rb_left;
        } else {
            link = &parent->rb_right;
            leftmost = false;
        }
    }

    rb_link_node(&se->run_node, parent, link);
    rb_insert_color_cached(&se->run_node, &cfs_rq->tasks_timeline, leftmost);
}
```

#### 3. 負載權重計算

```c
// 根據 nice 值計算權重
const int sched_prio_to_weight[40] = {
 /* -20 */     88761,     71755,     56483,     46273,     36291,
 /* -15 */     29154,     23254,     18705,     14949,     11916,
 /* -10 */      9548,      7620,      6100,      4904,      3906,
 /*  -5 */      3121,      2501,      1991,      1586,      1277,
 /*   0 */      1024,       820,       655,       526,       423,
 /*   5 */       335,       272,       215,       172,       137,
 /*  10 */       110,        87,        70,        56,        45,
 /*  15 */        36,        29,        23,        18,        15,
};

// nice 值轉換為權重
static void set_load_weight(struct task_struct *p, bool update_load)
{
    int prio = p->static_prio - MAX_RT_PRIO;
    struct load_weight *load = &p->se.load;

    load->weight = scale_load(sched_prio_to_weight[prio]);
    load->inv_weight = sched_prio_to_wmult[prio];
}
```

### CFS 調度流程

```c
// CFS 調度器主要入口點
static struct task_struct *pick_next_task_fair(struct rq *rq)
{
    struct cfs_rq *cfs_rq = &rq->cfs;
    struct sched_entity *se;

    if (!cfs_rq->nr_running)
        return NULL;

    // 選擇 vruntime 最小的任務
    se = pick_next_entity(cfs_rq);
    if (!se)
        return NULL;

    return task_of(se);
}

// 選擇下一個要執行的實體
static struct sched_entity *pick_next_entity(struct cfs_rq *cfs_rq)
{
    struct sched_entity *left = __pick_first_entity(cfs_rq);
    struct sched_entity *curr = cfs_rq->curr;

    // 如果當前任務還能繼續執行，檢查是否需要搶佔
    if (curr) {
        if (curr->on_rq)
            return curr;
    }

    // 返回最左邊的節點（vruntime 最小）
    return left;
}
```

## sched_ext 框架簡介

### sched_ext 設計理念

sched_ext 是 Linux 6.12 引入的新框架，允許使用 eBPF 實作自定義調度器：

```c
// sched_ext 操作介面
struct sched_ext_ops {
    /**
     * select_cpu - 為任務選擇 CPU
     */
    s32 (*select_cpu)(struct task_struct *p, s32 prev_cpu, u64 wake_flags);

    /**
     * enqueue - 將任務加入調度佇列
     */
    void (*enqueue)(struct task_struct *p, u64 enq_flags);

    /**
     * dispatch - 從 DSQ 分派任務到 CPU
     */
    void (*dispatch)(s32 cpu, struct task_struct *prev);

    /**
     * runnable - 任務變為可執行狀態
     */
    void (*runnable)(struct task_struct *p, u64 enq_flags);

    /**
     * running - 任務開始執行
     */
    void (*running)(struct task_struct *p);

    /**
     * stopping - 任務停止執行
     */
    void (*stopping)(struct task_struct *p, bool runnable);

    /**
     * quiescent - CPU 進入空閒狀態
     */
    void (*quiescent)(s32 cpu, u64 deq_flags);

    char name[16];
};
```

### Dispatch Queue (DSQ) 概念

sched_ext 引入了 Dispatch Queue 的概念：

```c
// DSQ 類型
enum scx_dsq_id {
    SCX_DSQ_INVALID         = 0,
    SCX_DSQ_GLOBAL          = 1,        // 全域 DSQ
    SCX_DSQ_LOCAL           = 2,        // 本地 DSQ
    SCX_DSQ_LOCAL_ON        = 0x100000000ULL, // 特定 CPU 的本地 DSQ
};

// 分派任務到 DSQ
void scx_bpf_dispatch(struct task_struct *p, u64 dsq_id, u64 slice, u64 enq_flags);
```

### 基本 sched_ext 調度器範例

```c
// 簡單的 FIFO 調度器
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

// 選擇 CPU
s32 BPF_STRUCT_OPS(fifo_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
    // 使用預設的 CPU 選擇邏輯
    return prev_cpu;
}

// 將任務加入佇列
void BPF_STRUCT_OPS(fifo_enqueue, struct task_struct *p, u64 enq_flags)
{
    // 分派到全域 FIFO 佇列
    scx_bpf_dispatch(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
}

// 調度器操作結構
SEC(".struct_ops.link")
struct sched_ext_ops fifo_ops = {
    .select_cpu     = (void *)fifo_select_cpu,
    .enqueue        = (void *)fifo_enqueue,
    .name           = "fifo",
};
```

## 調度器效能分析

### 關鍵效能指標

```c
// 調度器統計資訊
struct sched_statistics {
    // 調度延遲
    u64 wait_start;
    u64 wait_max;
    u64 wait_count;
    u64 wait_sum;

    // 執行時間
    u64 exec_start;
    u64 exec_max;
    u64 exec_count;
    u64 exec_sum;

    // 上下文切換
    u64 nr_migrations;
    u64 nr_failed_migrations;
    u64 nr_wakeups;
    u64 nr_wakeups_sync;
    u64 nr_wakeups_migrate;
    u64 nr_wakeups_local;
    u64 nr_wakeups_remote;
    u64 nr_wakeups_affine;
    u64 nr_wakeups_passive;
};
```

### 延遲測量工具

建立 `sched_latency.bpf.c`：

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// 調度延遲統計
struct latency_stats {
    u64 min_latency;
    u64 max_latency;
    u64 avg_latency;
    u64 total_latency;
    u64 count;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);              // PID
    __type(value, u64);            // 喚醒時間戳
} wakeup_time SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct latency_stats);
} latency_stats_map SEC(".maps");

// 任務喚醒事件
SEC("tp/sched/sched_wakeup")
int trace_wakeup(struct trace_event_raw_sched_wakeup *ctx)
{
    u32 pid = ctx->pid;
    u64 timestamp = bpf_ktime_get_ns();
    
    bpf_map_update_elem(&wakeup_time, &pid, &timestamp, BPF_ANY);
    
    return 0;
}

// 任務切換事件
SEC("tp/sched/sched_switch")
int trace_switch(struct trace_event_raw_sched_switch *ctx)
{
    u32 next_pid = ctx->next_pid;
    u64 now = bpf_ktime_get_ns();
    
    // 查找喚醒時間
    u64 *wakeup_ts = bpf_map_lookup_elem(&wakeup_time, &next_pid);
    if (!wakeup_ts) {
        return 0;
    }
    
    // 計算調度延遲
    u64 latency = now - *wakeup_ts;
    
    // 更新統計
    u32 key = 0;
    struct latency_stats *stats = bpf_map_lookup_elem(&latency_stats_map, &key);
    if (stats) {
        if (stats->count == 0 || latency < stats->min_latency) {
            stats->min_latency = latency;
        }
        if (latency > stats->max_latency) {
            stats->max_latency = latency;
        }
        
        stats->total_latency += latency;
        stats->count++;
        stats->avg_latency = stats->total_latency / stats->count;
    }
    
    // 清理喚醒時間記錄
    bpf_map_delete_elem(&wakeup_time, &next_pid);
    
    bpf_printk("Scheduling latency for PID %d: %llu ns", next_pid, latency);
    
    return 0;
}

char _license[] SEC("license") = "GPL";
```

### 吞吐量測量

建立 `sched_throughput.bpf.c`：

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// CPU 使用率統計
struct cpu_stats {
    u64 busy_time;      // CPU 忙碌時間
    u64 idle_time;      // CPU 空閒時間
    u64 last_timestamp; // 上次更新時間戳
    u32 last_state;     // 上次狀態 (0: idle, 1: busy)
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct cpu_stats);
} cpu_usage_map SEC(".maps");

// 上下文切換計數
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} context_switch_count SEC(".maps");

SEC("tp/sched/sched_switch")
int trace_context_switch(struct trace_event_raw_sched_switch *ctx)
{
    u32 prev_state = ctx->prev_state;
    u64 now = bpf_ktime_get_ns();
    
    // 更新上下文切換計數
    u32 key = 0;
    u64 *count = bpf_map_lookup_elem(&context_switch_count, &key);
    if (count) {
        (*count)++;
    }
    
    // 更新 CPU 使用率統計
    struct cpu_stats *stats = bpf_map_lookup_elem(&cpu_usage_map, &key);
    if (stats) {
        u64 time_diff = now - stats->last_timestamp;
        
        if (stats->last_state == 1) { // 之前是忙碌狀態
            stats->busy_time += time_diff;
        } else { // 之前是空閒狀態
            stats->idle_time += time_diff;
        }
        
        // 更新狀態
        stats->last_timestamp = now;
        stats->last_state = (ctx->next_pid == 0) ? 0 : 1; // idle task PID = 0
    }
    
    return 0;
}

char _license[] SEC("license") = "GPL";
```

## 實戰分析：比較不同調度器

### 調度器比較框架

建立 `sched_analyzer.go`：

```go
package main

import (
    "fmt"
    "log"
    "time"
    "unsafe"
    
    "github.com/aquasecurity/libbpfgo"
)

type LatencyStats struct {
    MinLatency   uint64
    MaxLatency   uint64
    AvgLatency   uint64
    TotalLatency uint64
    Count        uint64
}

type CPUStats struct {
    BusyTime      uint64
    IdleTime      uint64
    LastTimestamp uint64
    LastState     uint32
}

type SchedulerAnalyzer struct {
    latencyModule    *libbpfgo.Module
    throughputModule *libbpfgo.Module
}

func NewSchedulerAnalyzer() (*SchedulerAnalyzer, error) {
    latencyModule, err := libbpfgo.NewModuleFromFile("sched_latency.bpf.o")
    if err != nil {
        return nil, fmt.Errorf("failed to load latency module: %v", err)
    }

    if err := latencyModule.BPFLoadObject(); err != nil {
        return nil, fmt.Errorf("failed to load latency object: %v", err)
    }

    throughputModule, err := libbpfgo.NewModuleFromFile("sched_throughput.bpf.o")
    if err != nil {
        return nil, fmt.Errorf("failed to load throughput module: %v", err)
    }

    if err := throughputModule.BPFLoadObject(); err != nil {
        return nil, fmt.Errorf("failed to load throughput object: %v", err)
    }

    return &SchedulerAnalyzer{
        latencyModule:    latencyModule,
        throughputModule: throughputModule,
    }, nil
}

func (sa *SchedulerAnalyzer) AttachPrograms() error {
    // 附加延遲測量程式
    wakeupProg, err := sa.latencyModule.GetProgram("trace_wakeup")
    if err != nil {
        return fmt.Errorf("failed to get wakeup program: %v", err)
    }

    switchProg, err := sa.latencyModule.GetProgram("trace_switch")
    if err != nil {
        return fmt.Errorf("failed to get switch program: %v", err)
    }

    if _, err := wakeupProg.AttachTracepoint("sched", "sched_wakeup"); err != nil {
        return fmt.Errorf("failed to attach wakeup tracepoint: %v", err)
    }

    if _, err := switchProg.AttachTracepoint("sched", "sched_switch"); err != nil {
        return fmt.Errorf("failed to attach switch tracepoint: %v", err)
    }

    // 附加吞吐量測量程式
    throughputProg, err := sa.throughputModule.GetProgram("trace_context_switch")
    if err != nil {
        return fmt.Errorf("failed to get throughput program: %v", err)
    }

    if _, err := throughputProg.AttachTracepoint("sched", "sched_switch"); err != nil {
        return fmt.Errorf("failed to attach throughput tracepoint: %v", err)
    }

    return nil
}

func (sa *SchedulerAnalyzer) GetLatencyStats() (*LatencyStats, error) {
    statsMap, err := sa.latencyModule.GetMap("latency_stats_map")
    if err != nil {
        return nil, fmt.Errorf("failed to get latency stats map: %v", err)
    }

    key := uint32(0)
    value, err := statsMap.GetValue(unsafe.Pointer(&key))
    if err != nil {
        return nil, fmt.Errorf("failed to get latency stats: %v", err)
    }

    // 處理 Per-CPU 統計
    stats := &LatencyStats{}
    cpuCount := len(value) / int(unsafe.Sizeof(*stats))
    
    for i := 0; i < cpuCount; i++ {
        offset := i * int(unsafe.Sizeof(*stats))
        cpuStats := (*LatencyStats)(unsafe.Pointer(&value[offset]))
        
        if cpuStats.Count > 0 {
            if stats.Count == 0 || cpuStats.MinLatency < stats.MinLatency {
                stats.MinLatency = cpuStats.MinLatency
            }
            if cpuStats.MaxLatency > stats.MaxLatency {
                stats.MaxLatency = cpuStats.MaxLatency
            }
            
            stats.TotalLatency += cpuStats.TotalLatency
            stats.Count += cpuStats.Count
        }
    }

    if stats.Count > 0 {
        stats.AvgLatency = stats.TotalLatency / stats.Count
    }

    return stats, nil
}

func (sa *SchedulerAnalyzer) GetThroughputStats() (uint64, float64, error) {
    // 取得上下文切換計數
    csMap, err := sa.throughputModule.GetMap("context_switch_count")
    if err != nil {
        return 0, 0, fmt.Errorf("failed to get context switch map: %v", err)
    }

    key := uint32(0)
    csValue, err := csMap.GetValue(unsafe.Pointer(&key))
    if err != nil {
        return 0, 0, fmt.Errorf("failed to get context switch count: %v", err)
    }

    // 計算總的上下文切換次數
    var totalCS uint64
    cpuCount := len(csValue) / 8
    for i := 0; i < cpuCount; i++ {
        offset := i * 8
        cs := *(*uint64)(unsafe.Pointer(&csValue[offset]))
        totalCS += cs
    }

    // 取得 CPU 使用率
    cpuMap, err := sa.throughputModule.GetMap("cpu_usage_map")
    if err != nil {
        return totalCS, 0, fmt.Errorf("failed to get CPU usage map: %v", err)
    }

    cpuValue, err := cpuMap.GetValue(unsafe.Pointer(&key))
    if err != nil {
        return totalCS, 0, fmt.Errorf("failed to get CPU usage: %v", err)
    }

    // 計算平均 CPU 使用率
    var totalBusy, totalIdle uint64
    cpuStatsCount := len(cpuValue) / int(unsafe.Sizeof(CPUStats{}))
    
    for i := 0; i < cpuStatsCount; i++ {
        offset := i * int(unsafe.Sizeof(CPUStats{}))
        cpuStats := (*CPUStats)(unsafe.Pointer(&cpuValue[offset]))
        totalBusy += cpuStats.BusyTime
        totalIdle += cpuStats.IdleTime
    }

    var cpuUsage float64
    if totalBusy+totalIdle > 0 {
        cpuUsage = float64(totalBusy) / float64(totalBusy+totalIdle) * 100
    }

    return totalCS, cpuUsage, nil
}

func (sa *SchedulerAnalyzer) PrintReport() {
    fmt.Println("\n=== Scheduler Performance Report ===")
    
    // 延遲統計
    latencyStats, err := sa.GetLatencyStats()
    if err != nil {
        log.Printf("Failed to get latency stats: %v", err)
    } else {
        fmt.Printf("\nLatency Statistics:\n")
        fmt.Printf("  Min Latency: %d ns (%.2f μs)\n", 
                   latencyStats.MinLatency, float64(latencyStats.MinLatency)/1000)
        fmt.Printf("  Max Latency: %d ns (%.2f μs)\n", 
                   latencyStats.MaxLatency, float64(latencyStats.MaxLatency)/1000)
        fmt.Printf("  Avg Latency: %d ns (%.2f μs)\n", 
                   latencyStats.AvgLatency, float64(latencyStats.AvgLatency)/1000)
        fmt.Printf("  Total Measurements: %d\n", latencyStats.Count)
    }
    
    // 吞吐量統計
    contextSwitches, cpuUsage, err := sa.GetThroughputStats()
    if err != nil {
        log.Printf("Failed to get throughput stats: %v", err)
    } else {
        fmt.Printf("\nThroughput Statistics:\n")
        fmt.Printf("  Context Switches: %d\n", contextSwitches)
        fmt.Printf("  CPU Usage: %.2f%%\n", cpuUsage)
        fmt.Printf("  Context Switches/sec: %.2f\n", float64(contextSwitches)/60) // 假設運行 60 秒
    }
}

func (sa *SchedulerAnalyzer) Close() {
    if sa.latencyModule != nil {
        sa.latencyModule.Close()
    }
    if sa.throughputModule != nil {
        sa.throughputModule.Close()
    }
}

func main() {
    analyzer, err := NewSchedulerAnalyzer()
    if err != nil {
        log.Fatalf("Failed to create analyzer: %v", err)
    }
    defer analyzer.Close()

    if err := analyzer.AttachPrograms(); err != nil {
        log.Fatalf("Failed to attach programs: %v", err)
    }

    fmt.Println("Scheduler analyzer started. Collecting data for 60 seconds...")
    
    // 收集 60 秒的數據
    time.Sleep(60 * time.Second)
    
    analyzer.PrintReport()
}
```

## 調度器設計最佳實踐

### 1. 時間複雜度考量

```c
// 好的設計：O(log n) 時間複雜度
static struct task_struct *pick_next_task_rbtree(struct rq *rq)
{
    struct rb_node *left = rb_first(&rq->cfs.tasks_timeline.rb_root);
    if (!left)
        return NULL;
    
    return rb_entry(left, struct sched_entity, run_node)->my_q->tg->se[cpu];
}

// 避免：O(n) 時間複雜度
static struct task_struct *pick_next_task_linear(struct rq *rq)
{
    struct task_struct *best = NULL;
    struct task_struct *p;
    
    // 線性搜尋 - 在高負載時效能很差
    list_for_each_entry(p, &rq->tasks, se.group_node) {
        if (!best || p->se.vruntime < best->se.vruntime)
            best = p;
    }
    
    return best;
}
```

### 2. Cache 友好的設計

```c
// 將經常存取的資料放在同一個 cache line
struct sched_entity {
    struct load_weight      load;           // 8 bytes
    unsigned long           runnable_weight; // 8 bytes
    struct rb_node          run_node;       // 24 bytes
    struct list_head        group_node;     // 16 bytes
    unsigned int            on_rq;          // 4 bytes
    u64                     exec_start;     // 8 bytes - 共 68 bytes，約 1 cache line
    
    // 較少存取的資料放在後面
    u64                     sum_exec_runtime;
    u64                     prev_sum_exec_runtime;
    u64                     vruntime;
    // ...
};
```

### 3. SMP 可擴展性

```c
// 使用 Per-CPU 資料結構避免 cache line bouncing
DEFINE_PER_CPU_SHARED_ALIGNED(struct rq, runqueues);

// 最小化跨 CPU 操作
static void migrate_task(struct task_struct *p, int dest_cpu)
{
    struct rq *src_rq = task_rq(p);
    struct rq *dest_rq = cpu_rq(dest_cpu);
    
    // 只在必要時才進行跨 CPU 遷移
    if (src_rq == dest_rq)
        return;
        
    // 雙重鎖定避免死鎖
    double_rq_lock(src_rq, dest_rq);
    // 執行遷移...
    double_rq_unlock(src_rq, dest_rq);
}
```

## 為 sched_ext 開發做準備

### 開發環境設定

```bash
#!/bin/bash
# sched_ext 開發環境設定腳本

# 檢查核心版本
KERNEL_VERSION=$(uname -r | cut -d. -f1-2)
REQUIRED_VERSION="6.12"

if ! version_ge $KERNEL_VERSION $REQUIRED_VERSION; then
    echo "Error: sched_ext requires kernel $REQUIRED_VERSION or later"
    echo "Current kernel: $(uname -r)"
    exit 1
fi

# 檢查 sched_ext 支援
if ! grep -q "CONFIG_SCHED_CLASS_EXT=y" /boot/config-$(uname -r); then
    echo "Error: sched_ext not enabled in kernel config"
    echo "Please enable CONFIG_SCHED_CLASS_EXT=y"
    exit 1
fi

# 安裝開發工具
sudo apt-get update
sudo apt-get install -y \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-$(uname -r) \
    linux-tools-$(uname -r) \
    bpftool

echo "sched_ext development environment ready!"
```

### 基本調度器模板

```c
// sched_ext 調度器模板
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

// 調度器統計
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} stats SEC(".maps");

s32 BPF_STRUCT_OPS(template_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
    // CPU 選擇邏輯
    return prev_cpu;
}

void BPF_STRUCT_OPS(template_enqueue, struct task_struct *p, u64 enq_flags)
{
    // 任務入隊邏輯
    scx_bpf_dispatch(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(template_dispatch, s32 cpu, struct task_struct *prev)
{
    // 分派邏輯
    scx_bpf_consume(SCX_DSQ_GLOBAL);
}

void BPF_STRUCT_OPS(template_running, struct task_struct *p)
{
    // 任務開始執行
    u32 key = 0;
    u64 *count = bpf_map_lookup_elem(&stats, &key);
    if (count)
        (*count)++;
}

void BPF_STRUCT_OPS(template_stopping, struct task_struct *p, bool runnable)
{
    // 任務停止執行
}

SEC(".struct_ops.link")
struct sched_ext_ops template_ops = {
    .select_cpu     = (void *)template_select_cpu,
    .enqueue        = (void *)template_enqueue,
    .dispatch       = (void *)template_dispatch,
    .running        = (void *)template_running,
    .stopping       = (void *)template_stopping,
    .name           = "template",
};
```

## 總結

通過本篇文章，我們深入學習了 Linux 調度器的基礎知識：

1. **了解了調度器演進歷史**：從簡單的 Round Robin 到現代的 CFS
2. **掌握了 CFS 核心原理**：vruntime、紅黑樹、負載權重
3. **認識了 sched_ext 框架**：eBPF 調度器的新時代
4. **學會了效能分析方法**：延遲測量、吞吐量分析、比較框架
5. **準備了開發環境**：為下一步自定義調度器開發做好準備

這些基礎知識將為我們後續開發 Gthulhu 調度器提供堅實的理論基礎。

## 思考題

1. 如何在 sched_ext 中實現 CFS 類似的公平性保證？
2. 如何設計一個適合 5G 網路工作負載的調度器？
3. 如何在自定義調度器中平衡延遲和吞吐量？

## 參考資源

- [Linux Kernel Scheduler Documentation](https://www.kernel.org/doc/html/latest/scheduler/)
- [sched_ext Framework](https://github.com/sched-ext/scx)
- [CFS Design Document](https://www.kernel.org/doc/Documentation/scheduler/sched-design-CFS.txt)

---

**下一篇預告**：在下一篇文章中，我們將開始實作第一個 sched_ext 調度器，學習如何使用 eBPF 實現基本的調度邏輯，並逐步建構我們的 Gthulhu 調度器原型。
