# 第10篇：eBPF 在 5G 網路中的應用實戰

> **系列文章**：30 篇文帶你用 eBPF 與 Golang 打造 Linux Scheduler  
> **作者**：Ian Chen  
> **日期**：2025年8月18日

## 前言

5G 網路作為下一代無線通訊技術，對網路效能和延遲有著極高的要求。而 eBPF 技術憑藉其在核心空間的高效能處理能力，在 5G 網路最佳化中發揮著重要作用。今天我們將深入探討 eBPF 在 5G 網路中的實際應用。

本篇文章將涵蓋：
- 5G 網路架構與 GTP-U 協定分析
- 使用 eBPF 最佳化 GTP-U 隧道處理
- 5G 流量管理與 QoS 實現
- UPF (User Plane Function) 加速
- 實戰專案：5G 流量監控系統

## 5G 網路架構概述

### 5G 核心網路組件

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│    AMF      │    │    SMF      │    │    PCF      │
│ (Access and │    │ (Session    │    │ (Policy     │
│ Mobility    │    │ Management  │    │ Control     │
│ Management) │    │ Function)   │    │ Function)   │
└─────────────┘    └─────────────┘    └─────────────┘
       │                   │                   │
       │                   │                   │
┌─────────────────────────────────────────────────────┐
│                Control Plane                        │
└─────────────────────────────────────────────────────┘
       │                   │                   │
       │                   │                   │
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│    gNB      │────│    UPF      │────│   Data      │
│ (Next Gen   │    │ (User Plane │    │  Network    │
│  NodeB)     │    │  Function)  │    │             │
└─────────────┘    └─────────────┘    └─────────────┘
       │                   │
       │                   │
┌─────────────┐    ┌─────────────┐
│    UE       │    │    N3       │
│ (User       │    │  Interface  │
│ Equipment)  │    │ (GTP-U)     │
└─────────────┘    └─────────────┘
```

### GTP-U 協定結構

GTP-U (GPRS Tunnelling Protocol - User Plane) 是 5G 網路中用於使用者資料傳輸的關鍵協定：

```c
// GTP-U 標頭結構
struct gtpu_header {
    __u8 flags;          // Flags (version, PT, E, S, PN)
    __u8 message_type;   // Message type (255 for G-PDU)
    __be16 length;       // Length of payload
    __be32 teid;         // Tunnel Endpoint Identifier
    // Optional fields (sequence number, N-PDU number, next extension header)
} __attribute__((packed));

// GTP-U 標誌位定義
#define GTPU_VERSION_MASK   0xE0
#define GTPU_VERSION_1      0x20
#define GTPU_PT_BIT         0x10
#define GTPU_E_BIT          0x04  // Extension header present
#define GTPU_S_BIT          0x02  // Sequence number present
#define GTPU_PN_BIT         0x01  // N-PDU number present

// 訊息類型
#define GTPU_MSGTYPE_GPDU   255   // G-PDU (user data)
#define GTPU_MSGTYPE_ECHO_REQUEST  1
#define GTPU_MSGTYPE_ECHO_RESPONSE 2
```

## eBPF GTP-U 處理實作

### 核心資料結構

建立 `gtp5g_monitor.h`：

```c
#ifndef __GTP5G_MONITOR_H__
#define __GTP5G_MONITOR_H__

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>

#define MAX_TUNNELS 65536
#define MAX_SESSIONS 10240

// TEID (Tunnel Endpoint Identifier) 資訊
struct teid_info {
    __u32 teid;
    __u32 ue_ip;          // UE IP 地址
    __u32 gnb_ip;         // gNodeB IP 地址
    __u32 upf_ip;         // UPF IP 地址
    __u16 gnb_port;       // gNodeB Port
    __u16 upf_port;       // UPF Port
    __u64 rx_packets;     // 接收封包數
    __u64 tx_packets;     // 傳送封包數
    __u64 rx_bytes;       // 接收位元組數
    __u64 tx_bytes;       // 傳送位元組數
    __u64 last_seen;      // 最後活動時間
    __u8 qos_class;       // QoS 等級
    __u8 is_active;       // 是否活躍
} __attribute__((packed));

// PDU Session 資訊
struct pdu_session {
    __u32 session_id;
    __u32 ue_ip;
    __u32 dnn_length;     // Data Network Name length
    char dnn[64];         // Data Network Name
    __u8 session_type;    // IPv4, IPv6, IPv4v6
    __u8 ssc_mode;        // Service and Session Continuity mode
    __u32 ambr_ul;        // Aggregate Maximum Bit Rate uplink
    __u32 ambr_dl;        // Aggregate Maximum Bit Rate downlink
    __u64 created_time;
    __u64 last_activity;
} __attribute__((packed));

// QoS Flow 資訊
struct qos_flow {
    __u8 qfi;             // QoS Flow Identifier
    __u8 qos_class;       // 5QI (5G QoS Identifier)
    __u32 guaranteed_br;  // Guaranteed Bit Rate
    __u32 maximum_br;     // Maximum Bit Rate
    __u16 priority;       // Priority level
    __u16 packet_delay;   // Packet Delay Budget
    __u32 packet_error;   // Packet Error Rate
} __attribute__((packed));

// 流量統計
struct traffic_stats {
    __u64 total_packets;
    __u64 total_bytes;
    __u64 uplink_packets;
    __u64 uplink_bytes;
    __u64 downlink_packets;
    __u64 downlink_bytes;
    __u64 dropped_packets;
    __u64 error_packets;
} __attribute__((packed));

// 5G 事件類型
enum gtp5g_event_type {
    GTP5G_EVENT_TUNNEL_CREATE = 1,
    GTP5G_EVENT_TUNNEL_DELETE,
    GTP5G_EVENT_PACKET_RX,
    GTP5G_EVENT_PACKET_TX,
    GTP5G_EVENT_QOS_VIOLATION,
    GTP5G_EVENT_SESSION_TIMEOUT,
};

// 5G 監控事件
struct gtp5g_event {
    __u64 timestamp;
    __u32 event_type;
    __u32 teid;
    __u32 ue_ip;
    __u32 packet_size;
    __u8 qos_class;
    __u8 direction;       // 0: uplink, 1: downlink
    union {
        struct {
            __u32 delay_ms;
            __u32 jitter_ms;
        } qos_metrics;
        
        struct {
            __u32 error_code;
            char description[64];
        } error_info;
    } data;
} __attribute__((packed));

#endif /* __GTP5G_MONITOR_H__ */
```

### eBPF GTP-U 監控程式

建立 `gtp5g_monitor.bpf.c`：

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "gtp5g_monitor.h"

// GTP-U 隧道資訊 Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TUNNELS);
    __type(key, __u32);        // TEID
    __type(value, struct teid_info);
} teid_map SEC(".maps");

// PDU Session Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_SESSIONS);
    __type(key, __u32);        // Session ID
    __type(value, struct pdu_session);
} session_map SEC(".maps");

// QoS Flow Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_SESSIONS * 8); // 每個 session 最多 8 個 QoS flow
    __type(key, __u64);        // (session_id << 32) | qfi
    __type(value, struct qos_flow);
} qos_flow_map SEC(".maps");

// 流量統計 Map
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct traffic_stats);
} stats_map SEC(".maps");

// 事件 Ring Buffer
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// 更新流量統計
static __always_inline void update_traffic_stats(__u32 bytes, __u8 direction)
{
    __u32 key = 0;
    struct traffic_stats *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (!stats) {
        return;
    }
    
    __sync_fetch_and_add(&stats->total_packets, 1);
    __sync_fetch_and_add(&stats->total_bytes, bytes);
    
    if (direction == 0) { // uplink
        __sync_fetch_and_add(&stats->uplink_packets, 1);
        __sync_fetch_and_add(&stats->uplink_bytes, bytes);
    } else { // downlink
        __sync_fetch_and_add(&stats->downlink_packets, 1);
        __sync_fetch_and_add(&stats->downlink_bytes, bytes);
    }
}

// 發送監控事件
static __always_inline void send_event(__u32 event_type, __u32 teid, 
                                       __u32 ue_ip, __u32 packet_size,
                                       __u8 qos_class, __u8 direction)
{
    struct gtp5g_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return;
    }
    
    event->timestamp = bpf_ktime_get_ns();
    event->event_type = event_type;
    event->teid = teid;
    event->ue_ip = ue_ip;
    event->packet_size = packet_size;
    event->qos_class = qos_class;
    event->direction = direction;
    
    bpf_ringbuf_submit(event, 0);
}

// 解析 GTP-U 標頭
static __always_inline struct gtpu_header *parse_gtpu_header(void *data, void *data_end)
{
    struct ethhdr *eth = data;
    if (data + sizeof(*eth) > data_end) {
        return NULL;
    }
    
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
        return NULL;
    }
    
    struct iphdr *ip = data + sizeof(*eth);
    if (data + sizeof(*eth) + sizeof(*ip) > data_end) {
        return NULL;
    }
    
    if (ip->protocol != IPPROTO_UDP) {
        return NULL;
    }
    
    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > data_end) {
        return NULL;
    }
    
    // 檢查是否為 GTP-U 埠 (2152)
    if (bpf_ntohs(udp->dest) != 2152 && bpf_ntohs(udp->source) != 2152) {
        return NULL;
    }
    
    struct gtpu_header *gtpu = (void *)(udp + 1);
    if ((void *)(gtpu + 1) > data_end) {
        return NULL;
    }
    
    // 檢查 GTP-U 版本和訊息類型
    if ((gtpu->flags & GTPU_VERSION_MASK) != GTPU_VERSION_1) {
        return NULL;
    }
    
    if (gtpu->message_type != GTPU_MSGTYPE_GPDU) {
        return NULL;
    }
    
    return gtpu;
}

// TC 入口：處理上行流量 (UE -> gNB -> UPF)
SEC("tc")
int gtp5g_uplink_monitor(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    
    struct gtpu_header *gtpu = parse_gtpu_header(data, data_end);
    if (!gtpu) {
        return TC_ACT_OK;
    }
    
    __u32 teid = bpf_ntohl(gtpu->teid);
    __u32 packet_size = bpf_ntohs(gtpu->length);
    
    // 查找隧道資訊
    struct teid_info *tunnel = bpf_map_lookup_elem(&teid_map, &teid);
    if (!tunnel) {
        // 未知隧道，記錄並處理
        bpf_printk("Unknown TEID: %u", teid);
        return TC_ACT_OK;
    }
    
    // 更新隧道統計
    __sync_fetch_and_add(&tunnel->rx_packets, 1);
    __sync_fetch_and_add(&tunnel->rx_bytes, packet_size);
    tunnel->last_seen = bpf_ktime_get_ns();
    
    // 更新全域統計
    update_traffic_stats(packet_size, 0); // uplink
    
    // 發送監控事件
    send_event(GTP5G_EVENT_PACKET_RX, teid, tunnel->ue_ip, 
               packet_size, tunnel->qos_class, 0);
    
    return TC_ACT_OK;
}

// TC 出口：處理下行流量 (UPF -> gNB -> UE)
SEC("tc")
int gtp5g_downlink_monitor(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    
    struct gtpu_header *gtpu = parse_gtpu_header(data, data_end);
    if (!gtpu) {
        return TC_ACT_OK;
    }
    
    __u32 teid = bpf_ntohl(gtpu->teid);
    __u32 packet_size = bpf_ntohs(gtpu->length);
    
    struct teid_info *tunnel = bpf_map_lookup_elem(&teid_map, &teid);
    if (!tunnel) {
        return TC_ACT_OK;
    }
    
    // 更新隧道統計
    __sync_fetch_and_add(&tunnel->tx_packets, 1);
    __sync_fetch_and_add(&tunnel->tx_bytes, packet_size);
    tunnel->last_seen = bpf_ktime_get_ns();
    
    // 更新全域統計
    update_traffic_stats(packet_size, 1); // downlink
    
    // 發送監控事件
    send_event(GTP5G_EVENT_PACKET_TX, teid, tunnel->ue_ip, 
               packet_size, tunnel->qos_class, 1);
    
    return TC_ACT_OK;
}

// kprobe: 監控 gtp5g 核心模組
SEC("kprobe/gtp5g_xmit_skb_ipv4")
int kprobe_gtp5g_xmit(struct pt_regs *ctx)
{
    // 取得函數參數
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
    struct net_device *dev = (struct net_device *)PT_REGS_PARM2(ctx);
    
    if (!skb || !dev) {
        return 0;
    }
    
    // 取得封包長度
    __u32 len = BPF_CORE_READ(skb, len);
    
    // 取得網路設備名稱
    char dev_name[16];
    BPF_CORE_READ_STR(dev_name, sizeof(dev_name), dev, name);
    
    bpf_printk("gtp5g_xmit: dev=%s len=%u", dev_name, len);
    
    return 0;
}

// 追蹤 GTP-U 封包接收
SEC("kprobe/gtp5g_udp_encap_recv")
int kprobe_gtp5g_recv(struct pt_regs *ctx)
{
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM2(ctx);
    
    if (!sk || !skb) {
        return 0;
    }
    
    __u32 len = BPF_CORE_READ(skb, len);
    
    // 取得 socket 資訊
    __u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    
    bpf_printk("gtp5g_recv: port %u<-%u len=%u", sport, dport, len);
    
    return 0;
}

// 追蹤 PDU Session 建立
SEC("kprobe/gtp5g_pdu_session_add")
int kprobe_pdu_session_add(struct pt_regs *ctx)
{
    // 這裡會取得 PDU Session 建立的參數
    // 具體實作依賴於 gtp5g 核心模組的介面
    
    __u32 session_id = ((__u32)PT_REGS_PARM1(ctx)) & 0xFFFFFFFF;
    
    bpf_printk("PDU Session created: ID=%u", session_id);
    
    // 發送隧道建立事件
    send_event(GTP5G_EVENT_TUNNEL_CREATE, 0, 0, 0, 0, 0);
    
    return 0;
}

// fentry: 高效能 GTP-U 處理追蹤
SEC("fentry/gtp5g_handle_skb_ipv4")
int BPF_PROG(fentry_gtp5g_handle, struct sk_buff *skb, struct net_device *dev,
             struct gtp5g_pdr *pdr)
{
    if (!skb || !dev || !pdr) {
        return 0;
    }
    
    __u32 len = BPF_CORE_READ(skb, len);
    
    // 取得 PDR (Packet Detection Rule) 資訊
    __u32 pdr_id = BPF_CORE_READ(pdr, id);
    
    bpf_printk("GTP5G handle: PDR ID=%u len=%u", pdr_id, len);
    
    return 0;
}

char _license[] SEC("license") = "GPL";
```

## 5G QoS 管理實作

### QoS 控制程式

建立 `qos_control.bpf.c`：

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "gtp5g_monitor.h"

// QoS 策略 Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u8);         // 5QI
    __type(value, struct qos_flow);
} qos_policy_map SEC(".maps");

// 流量整形 Map (Token Bucket)
struct token_bucket {
    __u64 tokens;              // 當前 token 數量
    __u64 last_refill;         // 上次補充時間
    __u64 rate;                // 補充速率 (tokens/sec)
    __u64 burst;               // 突發容量
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TUNNELS);
    __type(key, __u32);        // TEID
    __type(value, struct token_bucket);
} rate_limit_map SEC(".maps");

// QoS 違規計數
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TUNNELS);
    __type(key, __u32);
    __type(value, __u64);
} qos_violation_map SEC(".maps");

// Token bucket 演算法
static __always_inline bool consume_tokens(struct token_bucket *bucket, 
                                          __u32 packet_size)
{
    __u64 now = bpf_ktime_get_ns();
    __u64 time_diff = now - bucket->last_refill;
    
    // 補充 tokens
    __u64 new_tokens = (time_diff * bucket->rate) / 1000000000ULL; // convert to seconds
    bucket->tokens += new_tokens;
    
    if (bucket->tokens > bucket->burst) {
        bucket->tokens = bucket->burst;
    }
    
    bucket->last_refill = now;
    
    // 檢查是否有足夠的 tokens
    if (bucket->tokens >= packet_size) {
        bucket->tokens -= packet_size;
        return true;
    }
    
    return false;
}

// 檢查 QoS 要求
static __always_inline bool check_qos_requirements(__u8 qos_class, 
                                                   __u32 packet_size,
                                                   __u64 timestamp)
{
    struct qos_flow *qos = bpf_map_lookup_elem(&qos_policy_map, &qos_class);
    if (!qos) {
        return true; // 沒有 QoS 策略，允許通過
    }
    
    // 檢查封包大小限制
    if (packet_size > qos->maximum_br / 8) { // Convert bps to Bps
        return false;
    }
    
    // 檢查延遲要求 (簡化實作)
    // 實際實作需要追蹤封包的端到端延遲
    
    return true;
}

// TC QoS 控制
SEC("tc")
int qos_control(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    
    struct gtpu_header *gtpu = parse_gtpu_header(data, data_end);
    if (!gtpu) {
        return TC_ACT_OK;
    }
    
    __u32 teid = bpf_ntohl(gtpu->teid);
    __u32 packet_size = bpf_ntohs(gtpu->length);
    
    // 查找隧道資訊
    struct teid_info *tunnel = bpf_map_lookup_elem(&teid_map, &teid);
    if (!tunnel) {
        return TC_ACT_OK;
    }
    
    // 檢查 QoS 要求
    if (!check_qos_requirements(tunnel->qos_class, packet_size, bpf_ktime_get_ns())) {
        // QoS 違規，丟棄封包
        __u64 *violations = bpf_map_lookup_elem(&qos_violation_map, &teid);
        if (violations) {
            (*violations)++;
        } else {
            __u64 initial = 1;
            bpf_map_update_elem(&qos_violation_map, &teid, &initial, BPF_ANY);
        }
        
        // 發送 QoS 違規事件
        send_event(GTP5G_EVENT_QOS_VIOLATION, teid, tunnel->ue_ip, 
                   packet_size, tunnel->qos_class, 0);
        
        return TC_ACT_SHOT; // 丟棄封包
    }
    
    // 執行流量整形
    struct token_bucket *bucket = bpf_map_lookup_elem(&rate_limit_map, &teid);
    if (bucket) {
        if (!consume_tokens(bucket, packet_size)) {
            // 超出流量限制，丟棄封包
            return TC_ACT_SHOT;
        }
    }
    
    return TC_ACT_OK;
}

// 初始化 QoS 策略
SEC("tc")
int init_qos_policies(struct __sk_buff *skb)
{
    // 預設 5QI 策略設定
    struct qos_flow policies[] = {
        // 5QI 1: Conversational Voice
        {
            .qfi = 1,
            .qos_class = 1,
            .guaranteed_br = 100 * 1000 * 1000, // 100 Mbps
            .maximum_br = 150 * 1000 * 1000,    // 150 Mbps
            .priority = 20,
            .packet_delay = 100,                 // 100ms
            .packet_error = 100,                 // 10^-2
        },
        // 5QI 2: Conversational Video
        {
            .qfi = 2,
            .qos_class = 2,
            .guaranteed_br = 1000 * 1000 * 1000, // 1 Gbps
            .maximum_br = 1500 * 1000 * 1000,    // 1.5 Gbps
            .priority = 40,
            .packet_delay = 150,                  // 150ms
            .packet_error = 100,                  // 10^-3
        },
        // 5QI 9: Non-Conversational Video
        {
            .qfi = 9,
            .qos_class = 9,
            .guaranteed_br = 500 * 1000 * 1000,  // 500 Mbps
            .maximum_br = 1000 * 1000 * 1000,    // 1 Gbps
            .priority = 80,
            .packet_delay = 300,                  // 300ms
            .packet_error = 1000,                 // 10^-6
        },
    };
    
    // 將策略載入到 map
    for (int i = 0; i < sizeof(policies) / sizeof(policies[0]); i++) {
        __u8 qos_class = policies[i].qos_class;
        bpf_map_update_elem(&qos_policy_map, &qos_class, &policies[i], BPF_ANY);
    }
    
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
```

## Go 5G 監控管理器

建立 `gtp5g_manager.go`：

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

// 5G 事件類型
const (
    GTP5GEventTunnelCreate = 1
    GTP5GEventTunnelDelete = 2
    GTP5GEventPacketRX     = 3
    GTP5GEventPacketTX     = 4
    GTP5GEventQoSViolation = 5
    GTP5GEventSessionTimeout = 6
)

// 對應 C 結構體
type TEIDInfo struct {
    TEID      uint32
    UEIP      uint32
    GNBIP     uint32
    UPFIP     uint32
    GNBPort   uint16
    UPFPort   uint16
    RXPackets uint64
    TXPackets uint64
    RXBytes   uint64
    TXBytes   uint64
    LastSeen  uint64
    QoSClass  uint8
    IsActive  uint8
}

type PDUSession struct {
    SessionID    uint32
    UEIP         uint32
    DNNLength    uint32
    DNN          [64]byte
    SessionType  uint8
    SSCMode      uint8
    AMBRUL       uint32
    AMBRDL       uint32
    CreatedTime  uint64
    LastActivity uint64
}

type QoSFlow struct {
    QFI          uint8
    QoSClass     uint8
    GuaranteedBR uint32
    MaximumBR    uint32
    Priority     uint16
    PacketDelay  uint16
    PacketError  uint32
}

type TrafficStats struct {
    TotalPackets    uint64
    TotalBytes      uint64
    UplinkPackets   uint64
    UplinkBytes     uint64
    DownlinkPackets uint64
    DownlinkBytes   uint64
    DroppedPackets  uint64
    ErrorPackets    uint64
}

type GTP5GEvent struct {
    Timestamp   uint64
    EventType   uint32
    TEID        uint32
    UEIP        uint32
    PacketSize  uint32
    QoSClass    uint8
    Direction   uint8
    Data        [128]byte // Union data
}

type GTP5GManager struct {
    module   *libbpfgo.Module
    rb       *libbpfgo.RingBuffer
    stats    map[string]uint64
    tunnels  map[uint32]*TEIDInfo
    sessions map[uint32]*PDUSession
}

func NewGTP5GManager(objPath string) (*GTP5GManager, error) {
    module, err := libbpfgo.NewModuleFromFile(objPath)
    if err != nil {
        return nil, fmt.Errorf("failed to load BPF object: %v", err)
    }

    if err := module.BPFLoadObject(); err != nil {
        return nil, fmt.Errorf("failed to load BPF object: %v", err)
    }

    return &GTP5GManager{
        module:   module,
        stats:    make(map[string]uint64),
        tunnels:  make(map[uint32]*TEIDInfo),
        sessions: make(map[uint32]*PDUSession),
    }, nil
}

func (gm *GTP5GManager) AttachToInterface(ifname string) error {
    // 附加 TC 程式到網路介面
    uplinkProg, err := gm.module.GetProgram("gtp5g_uplink_monitor")
    if err != nil {
        return fmt.Errorf("failed to get uplink program: %v", err)
    }

    downlinkProg, err := gm.module.GetProgram("gtp5g_downlink_monitor")
    if err != nil {
        return fmt.Errorf("failed to get downlink program: %v", err)
    }

    // 這裡需要使用 netlink 或 tc 命令來附加程式
    log.Printf("Attaching TC programs to interface %s", ifname)
    
    // 附加 kprobe 程式
    kprobeProgs := []string{
        "kprobe_gtp5g_xmit",
        "kprobe_gtp5g_recv",
        "kprobe_pdu_session_add",
    }

    for _, progName := range kprobeProgs {
        prog, err := gm.module.GetProgram(progName)
        if err != nil {
            log.Printf("Warning: failed to get program %s: %v", progName, err)
            continue
        }

        // 根據程式名稱確定要追蹤的函數
        var funcName string
        switch progName {
        case "kprobe_gtp5g_xmit":
            funcName = "gtp5g_xmit_skb_ipv4"
        case "kprobe_gtp5g_recv":
            funcName = "gtp5g_udp_encap_recv"
        case "kprobe_pdu_session_add":
            funcName = "gtp5g_pdu_session_add"
        }

        if _, err := prog.AttachKprobe(funcName); err != nil {
            log.Printf("Warning: failed to attach kprobe %s: %v", funcName, err)
        } else {
            log.Printf("Attached kprobe to %s", funcName)
        }
    }

    return nil
}

func (gm *GTP5GManager) StartMonitoring() error {
    var err error
    gm.rb, err = gm.module.InitRingBuf("events", gm.handleEvent)
    if err != nil {
        return fmt.Errorf("failed to init ring buffer: %v", err)
    }

    gm.rb.Start()
    return nil
}

func (gm *GTP5GManager) handleEvent(data []byte) {
    event := (*GTP5GEvent)(unsafe.Pointer(&data[0]))
    
    timestamp := time.Unix(0, int64(event.Timestamp))
    
    eventTypeStr := map[uint32]string{
        GTP5GEventTunnelCreate:   "TUNNEL_CREATE",
        GTP5GEventTunnelDelete:   "TUNNEL_DELETE",
        GTP5GEventPacketRX:       "PACKET_RX",
        GTP5GEventPacketTX:       "PACKET_TX",
        GTP5GEventQoSViolation:   "QOS_VIOLATION",
        GTP5GEventSessionTimeout: "SESSION_TIMEOUT",
    }[event.EventType]
    
    gm.stats["total"]++
    gm.stats[eventTypeStr]++
    
    // 轉換 IP 地址
    ueIP := make(net.IP, 4)
    binary.LittleEndian.PutUint32(ueIP, event.UEIP)
    
    directionStr := "UL"
    if event.Direction == 1 {
        directionStr = "DL"
    }
    
    fmt.Printf("[%s] %s TEID=%d UE=%s Size=%d QoS=%d Dir=%s\n",
        timestamp.Format("15:04:05.000"),
        eventTypeStr,
        event.TEID,
        ueIP.String(),
        event.PacketSize,
        event.QoSClass,
        directionStr)
    
    // 特殊事件處理
    switch event.EventType {
    case GTP5GEventQoSViolation:
        log.Printf("QoS violation detected for TEID %d", event.TEID)
        
    case GTP5GEventTunnelCreate:
        log.Printf("New GTP-U tunnel created: TEID %d", event.TEID)
        
    case GTP5GEventTunnelDelete:
        log.Printf("GTP-U tunnel deleted: TEID %d", event.TEID)
    }
}

func (gm *GTP5GManager) AddTunnel(teid uint32, ueIP, gnbIP, upfIP string, qosClass uint8) error {
    tunnel := &TEIDInfo{
        TEID:     teid,
        QoSClass: qosClass,
        IsActive: 1,
    }
    
    // 解析 IP 地址
    if ip := net.ParseIP(ueIP); ip != nil {
        tunnel.UEIP = binary.LittleEndian.Uint32(ip.To4())
    }
    if ip := net.ParseIP(gnbIP); ip != nil {
        tunnel.GNBIP = binary.LittleEndian.Uint32(ip.To4())
    }
    if ip := net.ParseIP(upfIP); ip != nil {
        tunnel.UPFIP = binary.LittleEndian.Uint32(ip.To4())
    }
    
    // 更新到 BPF Map
    teidMap, err := gm.module.GetMap("teid_map")
    if err != nil {
        return fmt.Errorf("failed to get teid map: %v", err)
    }
    
    if err := teidMap.Update(unsafe.Pointer(&teid), unsafe.Pointer(tunnel)); err != nil {
        return fmt.Errorf("failed to update tunnel: %v", err)
    }
    
    gm.tunnels[teid] = tunnel
    log.Printf("Added GTP-U tunnel: TEID=%d UE=%s gNB=%s UPF=%s QoS=%d",
        teid, ueIP, gnbIP, upfIP, qosClass)
    
    return nil
}

func (gm *GTP5GManager) AddPDUSession(sessionID uint32, ueIP, dnn string) error {
    session := &PDUSession{
        SessionID:    sessionID,
        SessionType:  1, // IPv4
        SSCMode:      1, // SSC mode 1
        AMBRUL:       1000000000, // 1 Gbps
        AMBRDL:       2000000000, // 2 Gbps
        CreatedTime:  uint64(time.Now().UnixNano()),
        LastActivity: uint64(time.Now().UnixNano()),
    }
    
    // 解析 UE IP
    if ip := net.ParseIP(ueIP); ip != nil {
        session.UEIP = binary.LittleEndian.Uint32(ip.To4())
    }
    
    // 複製 DNN
    copy(session.DNN[:], []byte(dnn))
    session.DNNLength = uint32(len(dnn))
    
    // 更新到 BPF Map
    sessionMap, err := gm.module.GetMap("session_map")
    if err != nil {
        return fmt.Errorf("failed to get session map: %v", err)
    }
    
    if err := sessionMap.Update(unsafe.Pointer(&sessionID), unsafe.Pointer(session)); err != nil {
        return fmt.Errorf("failed to update session: %v", err)
    }
    
    gm.sessions[sessionID] = session
    log.Printf("Added PDU session: ID=%d UE=%s DNN=%s", sessionID, ueIP, dnn)
    
    return nil
}

func (gm *GTP5GManager) AddQoSFlow(sessionID uint32, qfi, qosClass uint8, 
                                  guaranteedBR, maximumBR uint32) error {
    qosFlow := &QoSFlow{
        QFI:          qfi,
        QoSClass:     qosClass,
        GuaranteedBR: guaranteedBR,
        MaximumBR:    maximumBR,
        Priority:     50,
        PacketDelay:  100,
        PacketError:  1000,
    }
    
    // QoS Flow key: (session_id << 32) | qfi
    key := (uint64(sessionID) << 32) | uint64(qfi)
    
    qosFlowMap, err := gm.module.GetMap("qos_flow_map")
    if err != nil {
        return fmt.Errorf("failed to get qos flow map: %v", err)
    }
    
    if err := qosFlowMap.Update(unsafe.Pointer(&key), unsafe.Pointer(qosFlow)); err != nil {
        return fmt.Errorf("failed to update qos flow: %v", err)
    }
    
    log.Printf("Added QoS flow: Session=%d QFI=%d 5QI=%d GBR=%d MBR=%d",
        sessionID, qfi, qosClass, guaranteedBR, maximumBR)
    
    return nil
}

func (gm *GTP5GManager) GetTrafficStats() (*TrafficStats, error) {
    statsMap, err := gm.module.GetMap("stats_map")
    if err != nil {
        return nil, fmt.Errorf("failed to get stats map: %v", err)
    }

    key := uint32(0)
    value, err := statsMap.GetValue(unsafe.Pointer(&key))
    if err != nil {
        return nil, fmt.Errorf("failed to get stats: %v", err)
    }

    // 處理 Per-CPU 統計
    stats := &TrafficStats{}
    cpuCount := len(value) / int(unsafe.Sizeof(*stats))
    
    for i := 0; i < cpuCount; i++ {
        offset := i * int(unsafe.Sizeof(*stats))
        cpuStats := (*TrafficStats)(unsafe.Pointer(&value[offset]))
        
        stats.TotalPackets += cpuStats.TotalPackets
        stats.TotalBytes += cpuStats.TotalBytes
        stats.UplinkPackets += cpuStats.UplinkPackets
        stats.UplinkBytes += cpuStats.UplinkBytes
        stats.DownlinkPackets += cpuStats.DownlinkPackets
        stats.DownlinkBytes += cpuStats.DownlinkBytes
        stats.DroppedPackets += cpuStats.DroppedPackets
        stats.ErrorPackets += cpuStats.ErrorPackets
    }

    return stats, nil
}

func (gm *GTP5GManager) PrintStats() {
    fmt.Println("\n=== 5G GTP-U Traffic Statistics ===")
    
    // Ring Buffer 事件統計
    fmt.Printf("Event Statistics:\n")
    fmt.Printf("  Total Events: %d\n", gm.stats["total"])
    for eventType, count := range gm.stats {
        if eventType != "total" {
            fmt.Printf("  %s: %d\n", eventType, count)
        }
    }
    
    // BPF Map 流量統計
    if stats, err := gm.GetTrafficStats(); err == nil {
        fmt.Printf("\nTraffic Statistics:\n")
        fmt.Printf("  Total Packets: %d\n", stats.TotalPackets)
        fmt.Printf("  Total Bytes: %d\n", stats.TotalBytes)
        fmt.Printf("  Uplink: %d packets (%d bytes)\n", 
                   stats.UplinkPackets, stats.UplinkBytes)
        fmt.Printf("  Downlink: %d packets (%d bytes)\n", 
                   stats.DownlinkPackets, stats.DownlinkBytes)
        fmt.Printf("  Dropped: %d packets\n", stats.DroppedPackets)
        fmt.Printf("  Errors: %d packets\n", stats.ErrorPackets)
        
        if stats.TotalPackets > 0 {
            uplinkRatio := float64(stats.UplinkPackets) / float64(stats.TotalPackets) * 100
            downlinkRatio := float64(stats.DownlinkPackets) / float64(stats.TotalPackets) * 100
            fmt.Printf("  UL/DL Ratio: %.1f%% / %.1f%%\n", uplinkRatio, downlinkRatio)
        }
    }
    
    // 隧道統計
    fmt.Printf("\nActive Tunnels: %d\n", len(gm.tunnels))
    fmt.Printf("Active Sessions: %d\n", len(gm.sessions))
}

func (gm *GTP5GManager) Close() {
    if gm.rb != nil {
        gm.rb.Stop()
        gm.rb.Close()
    }
    if gm.module != nil {
        gm.module.Close()
    }
}

func main() {
    if len(os.Args) != 2 {
        fmt.Printf("Usage: %s <interface>\n", os.Args[0])
        fmt.Printf("Example: %s eth0\n", os.Args[0])
        os.Exit(1)
    }

    ifname := os.Args[1]

    manager, err := NewGTP5GManager("gtp5g_monitor.bpf.o")
    if err != nil {
        log.Fatalf("Failed to create GTP5G manager: %v", err)
    }
    defer manager.Close()

    if err := manager.AttachToInterface(ifname); err != nil {
        log.Fatalf("Failed to attach to interface: %v", err)
    }

    if err := manager.StartMonitoring(); err != nil {
        log.Fatalf("Failed to start monitoring: %v", err)
    }

    // 添加測試隧道和會話
    manager.AddTunnel(100, "192.168.1.100", "10.0.1.1", "10.0.2.1", 1)
    manager.AddPDUSession(1, "192.168.1.100", "internet")
    manager.AddQoSFlow(1, 1, 1, 100000000, 150000000) // 100Mbps/150Mbps

    fmt.Printf("5G GTP-U Monitor started on interface %s\n", ifname)
    fmt.Println("Press Ctrl+C to stop...")

    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

    ticker := time.NewTicker(30 * time.Second)
    defer ticker.Stop()

    for {
        select {
        case <-ticker.C:
            manager.PrintStats()
        case <-sigChan:
            fmt.Println("\nShutting down...")
            manager.PrintStats()
            return
        }
    }
}
```

## 編譯與測試

建立 `Makefile`：

```makefile
# 5G GTP-U Monitor Makefile

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
ARCH := x86_64

# 輸出檔案
BPF_OBJS = gtp5g_monitor.bpf.o qos_control.bpf.o
TARGET = gtp5g_manager

# 編譯標誌
CFLAGS := -O2 -g -Wall -Werror
BPF_CFLAGS := -target bpf -D__TARGET_ARCH_$(ARCH)

# 包含路徑
INCLUDES := -I/usr/include/$(shell uname -m)-linux-gnu -I. -I./vmlinux

.PHONY: all clean test setup vmlinux

all: vmlinux $(BPF_OBJS) $(TARGET)

# 生成 vmlinux.h
vmlinux:
	mkdir -p vmlinux
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux/vmlinux.h

# 編譯 eBPF 程式
%.bpf.o: %.bpf.c gtp5g_monitor.h
	$(CLANG) $(BPF_CFLAGS) $(INCLUDES) $(CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

# 編譯 Go 程式
$(TARGET): gtp5g_manager.go $(BPF_OBJS)
	go mod init gtp5g_manager || true
	go get github.com/aquasecurity/libbpfgo
	go build -o $(TARGET) gtp5g_manager.go

# 設定測試環境
setup:
	@echo "Setting up 5G test environment..."
	@echo "Note: This requires gtp5g kernel module"
	@if ! lsmod | grep -q gtp5g; then \
		echo "WARNING: gtp5g module not loaded"; \
		echo "Please install and load the gtp5g kernel module"; \
	fi

# 測試
test: $(TARGET) setup
	@echo "Testing 5G GTP-U monitor..."
	@echo "Run: sudo ./$(TARGET) <interface>"
	@echo "Make sure gtp5g module is loaded and configured"

# 檢查相依性
check-deps:
	@echo "Checking dependencies..."
	@which bpftool > /dev/null || echo "ERROR: bpftool not found"
	@which clang > /dev/null || echo "ERROR: clang not found"
	@which go > /dev/null || echo "ERROR: go not found"
	@lsmod | grep gtp5g > /dev/null || echo "WARNING: gtp5g module not loaded"

# 清理
clean:
	rm -f $(BPF_OBJS) $(TARGET)
	rm -rf vmlinux/
	rm -f go.mod go.sum

help:
	@echo "Available targets:"
	@echo "  all       - Build all components"
	@echo "  vmlinux   - Generate vmlinux.h"
	@echo "  setup     - Setup test environment"
	@echo "  test      - Run test"
	@echo "  check-deps- Check dependencies"
	@echo "  clean     - Clean all artifacts"
	@echo "  help      - Show this help"
```

## 5G 網路最佳化策略

### 1. CPU 親和性最佳化

```bash
#!/bin/bash
# 5G IRQ 最佳化腳本

# 取得 GTP-U 網路介面的 IRQ
IFACE="gtp5g0"
IRQ_LIST=$(grep "$IFACE" /proc/interrupts | cut -d: -f1 | tr -d ' ')

# 將 IRQ 綁定到特定 CPU
CPU_COUNT=$(nproc)
CPU_INDEX=0

for IRQ in $IRQ_LIST; do
    CPU_MASK=$((1 << $CPU_INDEX))
    echo $CPU_MASK > /proc/irq/$IRQ/smp_affinity
    echo "Bound IRQ $IRQ to CPU $CPU_INDEX (mask: $CPU_MASK)"
    CPU_INDEX=$(((CPU_INDEX + 1) % CPU_COUNT))
done
```

### 2. NUMA 感知最佳化

```c
// NUMA 感知的 eBPF 程式
SEC("xdp")
int numa_aware_gtp5g(struct xdp_md *ctx)
{
    int cpu = bpf_get_smp_processor_id();
    int numa_node = cpu / 8; // 假設每 8 個 CPU 為一個 NUMA 節點
    
    // 根據 NUMA 節點選擇處理策略
    if (numa_node == 0) {
        // NUMA 節點 0 處理控制平面流量
        return process_control_plane(ctx);
    } else {
        // 其他節點處理使用者平面流量
        return process_user_plane(ctx);
    }
}
```

### 3. 批次處理最佳化

```c
#define BATCH_SIZE 32

struct packet_batch {
    struct xdp_md *packets[BATCH_SIZE];
    int count;
};

static __always_inline void process_packet_batch(struct packet_batch *batch)
{
    for (int i = 0; i < batch->count; i++) {
        process_gtp5g_packet(batch->packets[i]);
    }
    batch->count = 0;
}
```

## 效能測試與調優

### 效能測試腳本

```bash
#!/bin/bash
# 5G 效能測試腳本

echo "5G GTP-U Performance Test"
echo "========================"

# 測試參數
DURATION=60
PACKET_SIZE=1500
RATE_MBPS=1000

# 啟動監控
./gtp5g_manager eth0 &
MONITOR_PID=$!

# 產生測試流量
echo "Generating test traffic..."
iperf3 -c 192.168.1.100 -t $DURATION -b ${RATE_MBPS}M -l $PACKET_SIZE

# 停止監控
kill $MONITOR_PID

echo "Performance test completed"
```

### 效能指標分析

```go
// 效能指標計算
func (gm *GTP5GManager) CalculatePerformanceMetrics() {
    stats, _ := gm.GetTrafficStats()
    
    // 計算吞吐量
    throughputMbps := float64(stats.TotalBytes*8) / (1000000 * 60) // 假設 60 秒統計週期
    
    // 計算延遲 (需要額外的時間戳記錄)
    
    // 計算丟包率
    if stats.TotalPackets > 0 {
        dropRate := float64(stats.DroppedPackets) / float64(stats.TotalPackets) * 100
        fmt.Printf("Drop Rate: %.2f%%\n", dropRate)
    }
    
    fmt.Printf("Throughput: %.2f Mbps\n", throughputMbps)
    fmt.Printf("PPS: %.0f\n", float64(stats.TotalPackets)/60)
}
```

## 總結

通過本篇文章，我們深入學習了 eBPF 在 5G 網路中的應用：

1. **理解了 5G 網路架構**：核心網元件、GTP-U 協定、用戶平面處理
2. **實作了 GTP-U 監控系統**：封包解析、隧道管理、流量統計
3. **實現了 QoS 控制機制**：流量整形、策略執行、違規檢測
4. **掌握了效能最佳化技巧**：CPU 親和性、NUMA 感知、批次處理
5. **建立了完整的測試環境**：監控工具、效能測試、指標分析

eBPF 技術在 5G 網路中的應用展現了其在高效能網路處理方面的巨大潛力。

## 思考題

1. 如何實現 5G 網路切片的流量隔離？
2. 如何使用 eBPF 實現邊緣計算的就近路由？
3. 如何處理 5G 網路中的移動性管理？

## 參考資源

- [3GPP 5G Specifications](https://www.3gpp.org/release-15)
- [GTP5G Kernel Module](https://github.com/free5gc/gtp5g)
- [5G Core Network Architecture](https://www.etsi.org/deliver/etsi_ts/123500_123599/123501/)

---

**下一篇預告**：在下一篇文章中，我們將開始深入 Linux 調度器的世界，學習調度器的基本原理、CFS 調度算法，為後續的 sched_ext 開發做好準備。
