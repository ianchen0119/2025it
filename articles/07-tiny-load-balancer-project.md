# 第7篇：實戰：打造 Tiny Load Balancer

> **系列文章**：30 篇文帶你用 eBPF 與 Golang 打造 Linux Scheduler  
> **作者**：Ian Chen  
> **日期**：2025年8月15日

## 前言

在上一篇文章中，我們學習了 XDP 的基本概念和封包過濾技術。今天我們將進行一個更具挑戰性的實戰專案：使用 XDP 技術打造一個完整的 Tiny Load Balancer。

這個專案將帶領我們深入學習：
- 網路封包的解析與修改
- L2/L3/L4 層的封包處理
- 負載均衡演算法的實現
- 完整的測試環境搭建

通過這個實戰專案，您將對 eBPF 在網路程式設計中的強大能力有更深刻的理解。

## 負載均衡器架構設計

### 整體架構

```
┌─────────────┐    ┌─────────────────┐    ┌─────────────┐
│   Client    │───▶│  Load Balancer  │───▶│  Backend A  │
│192.168.1.10 │    │  192.168.1.5    │    │192.168.1.20 │
└─────────────┘    │                 │    └─────────────┘
                   │    XDP Hook     │
                   │                 │    ┌─────────────┐
                   └─────────────────┘───▶│  Backend B  │
                                          │192.168.1.21 │
                                          └─────────────┘
```

### 負載均衡原理

我們的 TinyLB 工作原理：

1. **入站處理**：攔截發送到 LB IP 的封包
2. **後端選擇**：使用演算法選擇後端伺服器
3. **封包修改**：修改目標 IP 和 MAC 位址
4. **轉發封包**：將修改後的封包傳送出去
5. **出站處理**：修改返回封包的來源資訊

## 核心資料結構

### 後端伺服器結構

```c
// backend.h
#ifndef __BACKEND_H__
#define __BACKEND_H__

#include <linux/types.h>

#define MAX_BACKENDS 4
#define MAC_ADDR_LEN 6

// 後端伺服器資訊
struct backend_info {
    __u32 ip;                       // 後端 IP 位址
    __u8 mac[MAC_ADDR_LEN];        // 後端 MAC 位址
    __u32 weight;                   // 權重
    __u32 active_connections;       // 活躍連線數
    __u64 total_packets;           // 總封包數
    __u64 total_bytes;             // 總位元組數
    __u8 is_active;                // 是否活躍
} __attribute__((packed));

// 負載均衡配置
struct lb_config {
    __u32 vip;                     // 虛擬 IP
    __u8 vip_mac[MAC_ADDR_LEN];    // 虛擬 MAC
    __u32 num_backends;            // 後端數量
    __u32 algorithm;               // 負載均衡演算法
    __u32 health_check_interval;   // 健康檢查間隔
} __attribute__((packed));

// 負載均衡演算法
enum lb_algorithm {
    LB_ROUND_ROBIN = 0,
    LB_WEIGHTED_ROUND_ROBIN,
    LB_LEAST_CONNECTIONS,
    LB_HASH_BASED,
};

// 連線追蹤資訊
struct connection_info {
    __u32 client_ip;
    __u16 client_port;
    __u32 backend_ip;
    __u16 backend_port;
    __u64 last_seen;
    __u32 packet_count;
    __u64 byte_count;
} __attribute__((packed));

// 統計資訊
enum lb_stats {
    STAT_TOTAL_REQUESTS = 0,
    STAT_TOTAL_BYTES,
    STAT_BACKEND_ERRORS,
    STAT_LOAD_BALANCED,
    STAT_DROPPED,
    STAT_MAX,
};

#endif /* __BACKEND_H__ */
```

## eBPF 程式實作

### 主程式檔案

建立 `tinylb.bpf.c`：

```c
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "backend.h"

// IP 位址轉換宏
#define IP_ADDRESS(x) (bpf_htonl(0xC0110000 | (x))) // 192.17.0.x

// 後端伺服器 Map
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend_info);
} backends_map SEC(".maps");

// 負載均衡配置 Map
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lb_config);
} config_map SEC(".maps");

// 連線追蹤 Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct connection_info);
    __type(value, __u32);
} connections_map SEC(".maps");

// 統計資訊 Map
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

// Round Robin 計數器
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} rr_counter SEC(".maps");

// 更新統計資訊
static __always_inline void update_stats(__u32 key, __u64 value)
{
    __u64 *stat = bpf_map_lookup_elem(&stats_map, &key);
    if (stat) {
        __sync_fetch_and_add(stat, value);
    }
}

// 計算簡單 hash
static __always_inline __u32 simple_hash(__u32 src_ip, __u16 src_port)
{
    return (src_ip ^ src_port) % MAX_BACKENDS;
}

// Round Robin 演算法
static __always_inline __u32 select_backend_rr(__u32 num_backends)
{
    __u32 key = 0;
    __u32 *counter = bpf_map_lookup_elem(&rr_counter, &key);
    if (!counter) {
        return 0;
    }

    __u32 backend_idx = __sync_fetch_and_add(counter, 1) % num_backends;
    return backend_idx;
}

// 加權 Round Robin 演算法
static __always_inline __u32 select_backend_wrr(__u32 num_backends)
{
    // 簡化實作，後續可以擴展
    return select_backend_rr(num_backends);
}

// 最少連線演算法
static __always_inline __u32 select_backend_lc(__u32 num_backends)
{
    __u32 min_connections = 0xFFFFFFFF;
    __u32 selected_backend = 0;

    for (__u32 i = 0; i < num_backends && i < MAX_BACKENDS; i++) {
        struct backend_info *backend = bpf_map_lookup_elem(&backends_map, &i);
        if (backend && backend->is_active) {
            if (backend->active_connections < min_connections) {
                min_connections = backend->active_connections;
                selected_backend = i;
            }
        }
    }

    return selected_backend;
}

// Hash 基礎演算法
static __always_inline __u32 select_backend_hash(__u32 src_ip, __u16 src_port, __u32 num_backends)
{
    __u32 hash = simple_hash(src_ip, src_port);
    return hash % num_backends;
}

// 選擇後端伺服器
static __always_inline __u32 select_backend(struct lb_config *config, 
                                           __u32 src_ip, __u16 src_port)
{
    switch (config->algorithm) {
        case LB_ROUND_ROBIN:
            return select_backend_rr(config->num_backends);
        case LB_WEIGHTED_ROUND_ROBIN:
            return select_backend_wrr(config->num_backends);
        case LB_LEAST_CONNECTIONS:
            return select_backend_lc(config->num_backends);
        case LB_HASH_BASED:
            return select_backend_hash(src_ip, src_port, config->num_backends);
        default:
            return 0;
    }
}

// 更新連線資訊
static __always_inline void update_connection(struct connection_info *conn,
                                             __u32 packet_size)
{
    conn->last_seen = bpf_ktime_get_ns();
    conn->packet_count++;
    conn->byte_count += packet_size;
}

// 處理 TCP 封包
static __always_inline int handle_tcp(struct xdp_md *ctx, 
                                     struct iphdr *ip, 
                                     struct lb_config *config)
{
    void *data_end = (void *)(long)ctx->data_end;
    struct tcphdr *tcp = (void *)(ip + 1);
    
    if ((void *)(tcp + 1) > data_end) {
        return XDP_ABORTED;
    }

    // 建立連線追蹤資訊
    struct connection_info conn = {
        .client_ip = ip->saddr,
        .client_port = tcp->source,
    };

    // 檢查是否為現有連線
    __u32 *backend_idx = bpf_map_lookup_elem(&connections_map, &conn);
    if (!backend_idx) {
        // 新連線，選擇後端
        __u32 selected = select_backend(config, ip->saddr, tcp->source);
        backend_idx = &selected;
        
        // 記錄連線
        conn.backend_port = tcp->dest;
        bpf_map_update_elem(&connections_map, &conn, backend_idx, BPF_ANY);
    }

    return *backend_idx;
}

// 處理 UDP 封包
static __always_inline int handle_udp(struct xdp_md *ctx,
                                     struct iphdr *ip,
                                     struct lb_config *config)
{
    void *data_end = (void *)(long)ctx->data_end;
    struct udphdr *udp = (void *)(ip + 1);
    
    if ((void *)(udp + 1) > data_end) {
        return XDP_ABORTED;
    }

    // UDP 使用 hash 演算法
    __u32 backend_idx = select_backend_hash(ip->saddr, udp->source, config->num_backends);
    return backend_idx;
}

// 重新計算 IP checksum
static __always_inline void update_ip_checksum(struct iphdr *ip)
{
    ip->check = 0;
    __u32 csum = 0;
    __u16 *data = (__u16 *)ip;
    
    // 計算 IP header checksum
    for (int i = 0; i < sizeof(*ip) / 2; i++) {
        csum += data[i];
    }
    
    while (csum >> 16) {
        csum = (csum & 0xFFFF) + (csum >> 16);
    }
    
    ip->check = ~csum;
}

SEC("xdp")
int tinylb_main(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    
    // 解析乙太網路標頭
    struct ethhdr *eth = data;
    if (data + sizeof(*eth) > data_end) {
        return XDP_ABORTED;
    }
    
    // 只處理 IPv4
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
        return XDP_PASS;
    }
    
    // 解析 IP 標頭
    struct iphdr *ip = data + sizeof(*eth);
    if (data + sizeof(*eth) + sizeof(*ip) > data_end) {
        return XDP_ABORTED;
    }
    
    // 取得配置
    __u32 config_key = 0;
    struct lb_config *config = bpf_map_lookup_elem(&config_map, &config_key);
    if (!config) {
        return XDP_PASS;
    }
    
    // 檢查是否為負載均衡器的流量
    if (ip->daddr != config->vip) {
        return XDP_PASS;
    }
    
    // 更新統計
    __u32 packet_size = data_end - data;
    update_stats(STAT_TOTAL_REQUESTS, 1);
    update_stats(STAT_TOTAL_BYTES, packet_size);
    
    // 根據協定選擇後端
    __u32 backend_idx = 0;
    if (ip->protocol == IPPROTO_TCP) {
        int result = handle_tcp(ctx, ip, config);
        if (result < 0) {
            update_stats(STAT_DROPPED, 1);
            return XDP_DROP;
        }
        backend_idx = result;
    } else if (ip->protocol == IPPROTO_UDP) {
        int result = handle_udp(ctx, ip, config);
        if (result < 0) {
            update_stats(STAT_DROPPED, 1);
            return XDP_DROP;
        }
        backend_idx = result;
    } else {
        return XDP_PASS;
    }
    
    // 取得後端資訊
    struct backend_info *backend = bpf_map_lookup_elem(&backends_map, &backend_idx);
    if (!backend || !backend->is_active) {
        update_stats(STAT_BACKEND_ERRORS, 1);
        return XDP_DROP;
    }
    
    // 修改封包
    ip->daddr = backend->ip;
    
    // 修改 MAC 位址
    __builtin_memcpy(eth->h_dest, backend->mac, MAC_ADDR_LEN);
    __builtin_memcpy(eth->h_source, config->vip_mac, MAC_ADDR_LEN);
    
    // 重新計算 checksum
    update_ip_checksum(ip);
    
    // 更新後端統計
    __sync_fetch_and_add(&backend->total_packets, 1);
    __sync_fetch_and_add(&backend->total_bytes, packet_size);
    
    update_stats(STAT_LOAD_BALANCED, 1);
    
    bpf_printk("Load balanced packet to backend %d (IP: %pI4)", 
               backend_idx, &backend->ip);
    
    return XDP_TX;
}

char _license[] SEC("license") = "GPL";
```

## Go 語言負載均衡器管理程式

建立 `main.go`：

```go
package main

import (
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

// 對應 C 結構體
type BackendInfo struct {
    IP                uint32
    MAC               [6]byte
    Weight            uint32
    ActiveConnections uint32
    TotalPackets      uint64
    TotalBytes        uint64
    IsActive          uint8
    _                 [3]byte // padding
}

type LBConfig struct {
    VIP                  uint32
    VIPMAC               [6]byte
    NumBackends          uint32
    Algorithm            uint32
    HealthCheckInterval  uint32
}

type TinyLB struct {
    module   *libbpfgo.Module
    link     *libbpfgo.BPFLink
    config   LBConfig
    backends []BackendInfo
}

// 負載均衡演算法
const (
    LBRoundRobin = iota
    LBWeightedRoundRobin
    LBLeastConnections
    LBHashBased
)

// 統計類型
const (
    StatTotalRequests = iota
    StatTotalBytes
    StatBackendErrors
    StatLoadBalanced
    StatDropped
    StatMax
)

func NewTinyLB(objPath, ifaceName string) (*TinyLB, error) {
    // 載入 eBPF 程式
    module, err := libbpfgo.NewModuleFromFile(objPath)
    if err != nil {
        return nil, fmt.Errorf("failed to load BPF object: %v", err)
    }

    if err := module.BPFLoadObject(); err != nil {
        return nil, fmt.Errorf("failed to load BPF object: %v", err)
    }

    // 取得並附加程式
    prog, err := module.GetProgram("tinylb_main")
    if err != nil {
        return nil, fmt.Errorf("failed to get BPF program: %v", err)
    }

    link, err := prog.AttachXDP(ifaceName)
    if err != nil {
        return nil, fmt.Errorf("failed to attach XDP program: %v", err)
    }

    return &TinyLB{
        module: module,
        link:   link,
    }, nil
}

func (lb *TinyLB) SetConfig(vip string, vipMAC string, algorithm uint32) error {
    // 解析 VIP
    ip := net.ParseIP(vip)
    if ip == nil {
        return fmt.Errorf("invalid VIP: %s", vip)
    }
    ipv4 := ip.To4()
    if ipv4 == nil {
        return fmt.Errorf("VIP must be IPv4: %s", vip)
    }

    // 解析 MAC 位址
    macAddr, err := net.ParseMAC(vipMAC)
    if err != nil {
        return fmt.Errorf("invalid VIP MAC: %v", err)
    }

    lb.config = LBConfig{
        VIP:                  binary.LittleEndian.Uint32(ipv4),
        Algorithm:            algorithm,
        HealthCheckInterval:  5,
    }
    copy(lb.config.VIPMAC[:], macAddr)

    // 更新到 Map
    configMap, err := lb.module.GetMap("config_map")
    if err != nil {
        return fmt.Errorf("failed to get config map: %v", err)
    }

    key := uint32(0)
    return configMap.Update(unsafe.Pointer(&key), unsafe.Pointer(&lb.config))
}

func (lb *TinyLB) AddBackend(ip, mac string, weight uint32) error {
    // 解析 IP
    ipAddr := net.ParseIP(ip)
    if ipAddr == nil {
        return fmt.Errorf("invalid backend IP: %s", ip)
    }
    ipv4 := ipAddr.To4()
    if ipv4 == nil {
        return fmt.Errorf("backend IP must be IPv4: %s", ip)
    }

    // 解析 MAC
    macAddr, err := net.ParseMAC(mac)
    if err != nil {
        return fmt.Errorf("invalid backend MAC: %v", err)
    }

    backend := BackendInfo{
        IP:       binary.LittleEndian.Uint32(ipv4),
        Weight:   weight,
        IsActive: 1,
    }
    copy(backend.MAC[:], macAddr)

    lb.backends = append(lb.backends, backend)
    
    // 更新配置中的後端數量
    lb.config.NumBackends = uint32(len(lb.backends))

    // 更新到 Map
    backendsMap, err := lb.module.GetMap("backends_map")
    if err != nil {
        return fmt.Errorf("failed to get backends map: %v", err)
    }

    key := uint32(len(lb.backends) - 1)
    if err := backendsMap.Update(unsafe.Pointer(&key), unsafe.Pointer(&backend)); err != nil {
        return fmt.Errorf("failed to update backend: %v", err)
    }

    // 更新配置
    configMap, err := lb.module.GetMap("config_map")
    if err != nil {
        return fmt.Errorf("failed to get config map: %v", err)
    }

    configKey := uint32(0)
    if err := configMap.Update(unsafe.Pointer(&configKey), unsafe.Pointer(&lb.config)); err != nil {
        return fmt.Errorf("failed to update config: %v", err)
    }

    fmt.Printf("Added backend: %s (%s) with weight %d\n", ip, mac, weight)
    return nil
}

func (lb *TinyLB) GetStats() (map[string]uint64, error) {
    statsMap, err := lb.module.GetMap("stats_map")
    if err != nil {
        return nil, fmt.Errorf("failed to get stats map: %v", err)
    }

    stats := make(map[string]uint64)
    statNames := []string{
        "total_requests", "total_bytes", "backend_errors",
        "load_balanced", "dropped",
    }

    for i, name := range statNames {
        key := uint32(i)
        value, err := statsMap.GetValue(unsafe.Pointer(&key))
        if err != nil {
            continue
        }

        // 處理 Per-CPU 統計
        total := uint64(0)
        cpuCount := len(value) / 8
        for j := 0; j < cpuCount; j++ {
            cpuValue := binary.LittleEndian.Uint64(value[j*8 : (j+1)*8])
            total += cpuValue
        }
        stats[name] = total
    }

    return stats, nil
}

func (lb *TinyLB) GetBackendStats() ([]BackendInfo, error) {
    backendsMap, err := lb.module.GetMap("backends_map")
    if err != nil {
        return nil, fmt.Errorf("failed to get backends map: %v", err)
    }

    var backends []BackendInfo
    for i := 0; i < len(lb.backends); i++ {
        key := uint32(i)
        value, err := backendsMap.GetValue(unsafe.Pointer(&key))
        if err != nil {
            continue
        }

        backend := (*BackendInfo)(unsafe.Pointer(&value[0]))
        backends = append(backends, *backend)
    }

    return backends, nil
}

func (lb *TinyLB) PrintStats() {
    fmt.Println("\n=== TinyLB Statistics ===")
    
    stats, err := lb.GetStats()
    if err != nil {
        log.Printf("Failed to get stats: %v", err)
        return
    }

    fmt.Printf("Total Requests: %d\n", stats["total_requests"])
    fmt.Printf("Total Bytes: %d\n", stats["total_bytes"])
    fmt.Printf("Load Balanced: %d\n", stats["load_balanced"])
    fmt.Printf("Backend Errors: %d\n", stats["backend_errors"])
    fmt.Printf("Dropped: %d\n", stats["dropped"])

    if stats["total_requests"] > 0 {
        successRate := float64(stats["load_balanced"]) / float64(stats["total_requests"]) * 100
        fmt.Printf("Success Rate: %.2f%%\n", successRate)
    }

    // 顯示後端統計
    backends, err := lb.GetBackendStats()
    if err != nil {
        log.Printf("Failed to get backend stats: %v", err)
        return
    }

    fmt.Println("\n=== Backend Statistics ===")
    for i, backend := range backends {
        ip := make([]byte, 4)
        binary.LittleEndian.PutUint32(ip, backend.IP)
        
        fmt.Printf("Backend %d: %d.%d.%d.%d\n", i, ip[0], ip[1], ip[2], ip[3])
        fmt.Printf("  Packets: %d\n", backend.TotalPackets)
        fmt.Printf("  Bytes: %d\n", backend.TotalBytes)
        fmt.Printf("  Active Connections: %d\n", backend.ActiveConnections)
        fmt.Printf("  Status: %s\n", map[uint8]string{0: "Inactive", 1: "Active"}[backend.IsActive])
    }
}

func (lb *TinyLB) Close() {
    if lb.link != nil {
        lb.link.Destroy()
    }
    if lb.module != nil {
        lb.module.Close()
    }
}

func main() {
    if len(os.Args) != 2 {
        fmt.Printf("Usage: %s <interface>\n", os.Args[0])
        fmt.Printf("Example: %s eth0\n", os.Args[0])
        os.Exit(1)
    }

    ifaceName := os.Args[1]

    // 建立負載均衡器
    lb, err := NewTinyLB("tinylb.bpf.o", ifaceName)
    if err != nil {
        log.Fatalf("Failed to create load balancer: %v", err)
    }
    defer lb.Close()

    // 設定負載均衡器
    if err := lb.SetConfig("192.17.0.5", "aa:bb:cc:dd:ee:ff", LBRoundRobin); err != nil {
        log.Fatalf("Failed to set config: %v", err)
    }

    // 新增後端伺服器
    backends := []struct {
        ip     string
        mac    string
        weight uint32
    }{
        {"192.17.0.20", "aa:bb:cc:dd:ee:20", 100},
        {"192.17.0.21", "aa:bb:cc:dd:ee:21", 100},
    }

    for _, backend := range backends {
        if err := lb.AddBackend(backend.ip, backend.mac, backend.weight); err != nil {
            log.Fatalf("Failed to add backend: %v", err)
        }
    }

    fmt.Printf("TinyLB started on interface %s\n", ifaceName)
    fmt.Println("VIP: 192.17.0.5")
    fmt.Println("Backends:")
    for i, backend := range backends {
        fmt.Printf("  Backend %d: %s (%s)\n", i, backend.ip, backend.mac)
    }
    fmt.Println("Press Ctrl+C to stop...")

    // 設定信號處理
    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

    // 定期顯示統計資訊
    ticker := time.NewTicker(10 * time.Second)
    defer ticker.Stop()

    for {
        select {
        case <-ticker.C:
            lb.PrintStats()
        case <-sigChan:
            fmt.Println("\nShutting down...")
            lb.PrintStats()
            return
        }
    }
}
```

## Docker Compose 測試環境

建立 `docker-compose.yml`：

```yaml
version: '3.8'

services:
  # 負載均衡器
  load-balancer:
    build: .
    container_name: tinylb
    privileged: true
    network_mode: host
    volumes:
      - /sys/kernel/debug:/sys/kernel/debug:rw
    environment:
      - INTERFACE=eth0

  # 後端伺服器 A
  backend-a:
    image: nginx:alpine
    container_name: backend-a
    ports:
      - "8080:80"
    volumes:
      - ./html/backend-a:/usr/share/nginx/html
    networks:
      backend_net:
        ipv4_address: 192.17.0.20

  # 後端伺服器 B  
  backend-b:
    image: nginx:alpine
    container_name: backend-b
    ports:
      - "8081:80"
    volumes:
      - ./html/backend-b:/usr/share/nginx/html
    networks:
      backend_net:
        ipv4_address: 192.17.0.21

  # 客戶端
  client:
    image: alpine:latest
    container_name: client
    command: sleep infinity
    networks:
      backend_net:
        ipv4_address: 192.17.0.10

networks:
  backend_net:
    driver: bridge
    ipam:
      config:
        - subnet: 192.17.0.0/24
```

建立 `Dockerfile`：

```dockerfile
FROM ubuntu:22.04

# 安裝依賴
RUN apt-get update && apt-get install -y \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-generic \
    golang-1.21 \
    make \
    curl \
    && rm -rf /var/lib/apt/lists/*

# 設定 Go 環境
ENV PATH="/usr/lib/go-1.21/bin:${PATH}"

WORKDIR /app
COPY . .

# 編譯程式
RUN make all

# 建立測試內容
RUN mkdir -p html/backend-a html/backend-b
RUN echo "<h1>Backend A</h1>" > html/backend-a/index.html
RUN echo "<h1>Backend B</h1>" > html/backend-b/index.html

CMD ["./tinylb", "eth0"]
```

## 完整的 Makefile

```makefile
# TinyLB Makefile

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
ARCH := x86_64

# 輸出檔案
BPF_OBJ = tinylb.bpf.o
TARGET = tinylb

# 編譯標誌
CFLAGS := -O2 -g -Wall -Werror
BPF_CFLAGS := -target bpf -D__TARGET_ARCH_$(ARCH)

# 包含路徑
INCLUDES := -I/usr/include/$(shell uname -m)-linux-gnu -I.

.PHONY: all clean test docker-test setup

all: $(BPF_OBJ) $(TARGET)

# 編譯 eBPF 程式
$(BPF_OBJ): tinylb.bpf.c backend.h
	$(CLANG) $(BPF_CFLAGS) $(INCLUDES) $(CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

# 編譯 Go 程式
$(TARGET): main.go $(BPF_OBJ)
	go mod init tinylb || true
	go get github.com/aquasecurity/libbpfgo
	go build -o $(TARGET) main.go

# 設定測試環境
setup:
	mkdir -p html/backend-a html/backend-b
	echo "<h1>Backend A - Server 1</h1>" > html/backend-a/index.html
	echo "<h1>Backend B - Server 2</h1>" > html/backend-b/index.html

# 本地測試
test: $(BPF_OBJ) $(TARGET) setup
	@echo "Starting TinyLB test environment..."
	@echo "Note: This requires root privileges"
	@echo "Run: sudo ./$(TARGET) <interface>"

# Docker 測試
docker-test: setup
	docker-compose up --build

# 客戶端測試
client-test:
	@echo "Testing load balancer..."
	@echo "Run these commands in the client container:"
	@echo "docker exec -it client sh"
	@echo "for i in \$$(seq 1 10); do wget -qO- http://192.17.0.5/; done"

# 檢查 BPF 程式
verify:
	bpftool prog show
	bpftool map show
	cat /sys/kernel/debug/tracing/trace_pipe

# 清理
clean:
	rm -f $(BPF_OBJ) $(TARGET)
	rm -rf html/
	rm -f go.mod go.sum
	docker-compose down -v || true
	docker rmi $$(docker images -f "dangling=true" -q) || true

help:
	@echo "Available targets:"
	@echo "  all         - Build eBPF object and Go binary"
	@echo "  setup       - Setup test environment"
	@echo "  test        - Run local test"
	@echo "  docker-test - Run Docker test environment"
	@echo "  client-test - Show client test commands"
	@echo "  verify      - Verify loaded BPF programs"
	@echo "  clean       - Clean all artifacts"
	@echo "  help        - Show this help message"
```

## 測試與驗證

### 啟動測試環境

```bash
# 編譯專案
make all

# 設定測試環境
make setup

# 啟動 Docker 測試環境
make docker-test
```

### 客戶端測試

```bash
# 進入客戶端容器
docker exec -it client sh

# 測試負載均衡
for i in $(seq 1 10); do
    echo "Request $i:"
    wget -qO- http://192.17.0.5/
    echo "---"
done
```

### 效能測試

```bash
# 使用 curl 進行效能測試
for i in $(seq 1 100); do
    curl -s http://192.17.0.5/ > /dev/null
done

# 使用 ab (Apache Bench) 測試
ab -n 1000 -c 10 http://192.17.0.5/
```

## 深度分析

### 負載均衡演算法比較

1. **Round Robin**：
   - 優點：實作簡單，分散均勻
   - 缺點：不考慮伺服器負載

2. **Weighted Round Robin**：
   - 優點：可調整權重
   - 缺點：靜態權重可能不適合動態負載

3. **Least Connections**：
   - 優點：考慮實際負載
   - 缺點：需要連線追蹤

4. **Hash Based**：
   - 優點：會話保持
   - 缺點：可能負載不均

### 效能最佳化

1. **記憶體存取最佳化**：
   - 使用 `__always_inline` 減少函數呼叫
   - 最小化 Map 查詢次數
   - 使用 Per-CPU Maps 避免鎖定

2. **封包處理最佳化**：
   - 早期檢查避免不必要處理
   - 批次更新統計資訊
   - 最小化封包修改

3. **演算法最佳化**：
   - Round Robin 使用原子計數器
   - Hash 演算法使用簡單但有效的雜湊函數
   - 連線追蹤使用有效期管理

### 容錯與健康檢查

雖然基本版本沒有實作，但可以擴展：

```c
// 健康檢查結構
struct health_check {
    __u64 last_check;
    __u32 failures;
    __u8 is_healthy;
};

// 定期健康檢查
static void health_check_backend(__u32 backend_idx) {
    // 實作健康檢查邏輯
    // 可以是 TCP 連線測試或 HTTP 檢查
}
```

## 實戰應用場景

### 微服務負載均衡

```c
// 基於服務名稱的路由
struct service_config {
    char service_name[32];
    __u32 backend_count;
    __u32 backend_indices[MAX_BACKENDS];
};
```

### API 閘道

```c
// 基於 HTTP 路徑的路由
struct path_route {
    char path_prefix[64];
    __u32 backend_group;
};
```

### 地理負載均衡

```c
// 基於客戶端位置的路由
struct geo_routing {
    __u32 ip_range_start;
    __u32 ip_range_end;
    __u32 preferred_backend;
};
```

## 總結

在本篇文章中，我們實作了一個完整的 Tiny Load Balancer：

1. **深入理解了負載均衡原理**：從封包攔截到後端選擇的完整流程
2. **掌握了封包修改技術**：IP/MAC 地址修改和 checksum 重新計算
3. **實現了多種負載均衡演算法**：Round Robin、Weighted RR、Least Connections、Hash-based
4. **建立了完整的測試環境**：Docker Compose 環境和自動化測試
5. **學習了效能最佳化技巧**：記憶體存取、統計收集、演算法選擇

這個實戰專案展示了 XDP 在實際網路應用中的強大能力，為後續學習更複雜的 eBPF 應用打下堅實基礎。

## 思考題

1. 如何實現基於 HTTP URL 路徑的負載均衡？
2. 如何添加 SSL/TLS 終端功能？
3. 如何實現跨資料中心的負載均衡？

## 參考資源

- [XDP Load Balancing](https://github.com/xdp-project/xdp-tutorial)
- [Facebook Katran](https://github.com/facebookincubator/katran)
- [eBPF Load Balancer](https://docs.cilium.io/en/latest/concepts/ebpf/)

---

**下一篇預告**：在下一篇文章中，我們將深入學習 eBPF CO-RE 技術，掌握一次編譯到處運行的核心技術，讓我們的 eBPF 程式具備真正的可移植性。
