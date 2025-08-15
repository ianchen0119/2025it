# 第3篇：開發環境搭建與工具鏈介紹

## 前言

在前兩篇文章中，我們了解了 eBPF 的歷史發展和核心架構。現在是時候動手實作了！但在開始編寫 eBPF 程式之前，我們需要搭建一個完整的開發環境。

eBPF 開發需要特定的內核支援、編譯工具鏈和函式庫。今天我們將一步步搭建這個環境，確保後續的開發工作能夠順利進行。

## 理論基礎

### eBPF 開發環境需求

要進行 eBPF 開發，我們需要以下組件：

1. **Linux 內核**：支援 eBPF 和 BTF 的現代內核（推薦 6.12+）
2. **編譯工具鏈**：LLVM/Clang 17+，支援 eBPF 目標
3. **開發函式庫**：libbpf、libbpfgo
4. **開發工具**：bpftool、pahole
5. **除錯工具**：trace-cmd、perf

### BTF（BPF Type Format）的重要性

BTF 是 eBPF 生態系統的重要組成部分，它提供：

- **型別資訊保存**：將 C 結構體資訊嵌入內核
- **CO-RE 支援**：一次編譯，到處執行
- **除錯資訊**：更好的除錯體驗
- **反射能力**：執行時型別檢查

## 實作演練：環境搭建

### 第一步：檢查系統需求

首先，讓我們檢查當前系統的 eBPF 支援情況：

```bash
#!/bin/bash
# check_ebpf_support.sh

echo "=== eBPF 環境檢查 ==="

# 檢查內核版本
echo "內核版本："
uname -r

# 檢查 eBPF 配置
echo -e "\neBPF 相關配置："
if [ -f /boot/config-$(uname -r) ]; then
    grep -E "CONFIG_BPF|CONFIG_DEBUG_INFO_BTF" /boot/config-$(uname -r) | head -10
else
    echo "未找到內核配置檔案"
fi

# 檢查 BTF 支援
echo -e "\nBTF 支援檢查："
if [ -f /sys/kernel/btf/vmlinux ]; then
    echo "✓ BTF 可用 ($(stat -c%s /sys/kernel/btf/vmlinux) bytes)"
else
    echo "✗ BTF 不可用"
fi

# 檢查 bpf 系統呼叫
echo -e "\nbpf 系統呼叫檢查："
if [ -f /proc/kallsyms ]; then
    if grep -q "sys_bpf" /proc/kallsyms; then
        echo "✓ bpf 系統呼叫可用"
    else
        echo "✗ bpf 系統呼叫不可用"
    fi
fi

# 檢查 eBPF 檔案系統
echo -e "\neBPF 檔案系統："
if mount | grep -q bpffs; then
    echo "✓ bpffs 已掛載"
    mount | grep bpffs
else
    echo "✗ bpffs 未掛載"
fi

# 檢查現有的 eBPF 程式
echo -e "\n已載入的 eBPF 程式："
if command -v bpftool &> /dev/null; then
    sudo bpftool prog list | head -5
else
    echo "bpftool 未安裝"
fi
```

執行檢查腳本：

```bash
chmod +x check_ebpf_support.sh
./check_ebpf_support.sh
```

### 第二步：內核編譯與配置

如果你的系統不支援 BTF 或 eBPF 功能不完整，你可能需要編譯自訂內核。

#### 獲取內核源碼

```bash
# 下載最新的穩定版內核（以 6.12 為例）
wget https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz
tar -xf linux-6.12.tar.xz
cd linux-6.12
```

#### 配置內核

```bash
# 複製當前系統配置作為基礎
cp /boot/config-$(uname -r) .config

# 使用 menuconfig 調整配置
make menuconfig
```

重要的 eBPF 相關配置選項：

```bash
# eBPF 核心配置
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_HAVE_EBPF_JIT=y

# BTF 支援
CONFIG_DEBUG_INFO_BTF=y
CONFIG_DEBUG_INFO_BTF_MODULES=y
CONFIG_PAHOLE_HAS_SPLIT_BTF=y

# 不同程式類型的支援
CONFIG_BPF_EVENTS=y
CONFIG_BPF_STREAM_PARSER=y
CONFIG_NETFILTER_XT_MATCH_BPF=y
CONFIG_NET_CLS_BPF=y
CONFIG_NET_ACT_BPF=y
CONFIG_CGROUP_BPF=y

# XDP 支援
CONFIG_XDP_SOCKETS=y
CONFIG_XDP_SOCKETS_DIAG=y

# sched_ext 支援（Linux 6.12+）
CONFIG_SCHED_CLASS_EXT=y

# LSM BPF 支援
CONFIG_BPF_LSM=y

# 除錯支援
CONFIG_DEBUG_INFO=y
CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y
CONFIG_FTRACE=y
CONFIG_KPROBES=y
CONFIG_KPROBE_EVENTS=y
CONFIG_UPROBE_EVENTS=y
```

或者使用腳本自動配置：

```bash
#!/bin/bash
# configure_kernel_for_ebpf.sh

# 確保基本的 eBPF 支援
echo "CONFIG_BPF=y" >> .config
echo "CONFIG_BPF_SYSCALL=y" >> .config
echo "CONFIG_BPF_JIT=y" >> .config
echo "CONFIG_HAVE_EBPF_JIT=y" >> .config

# BTF 支援
echo "CONFIG_DEBUG_INFO_BTF=y" >> .config
echo "CONFIG_DEBUG_INFO_BTF_MODULES=y" >> .config

# 各種程式類型支援
echo "CONFIG_BPF_EVENTS=y" >> .config
echo "CONFIG_NET_CLS_BPF=y" >> .config
echo "CONFIG_NET_ACT_BPF=y" >> .config
echo "CONFIG_CGROUP_BPF=y" >> .config
echo "CONFIG_XDP_SOCKETS=y" >> .config

# sched_ext 支援
echo "CONFIG_SCHED_CLASS_EXT=y" >> .config

# 除錯支援
echo "CONFIG_DEBUG_INFO=y" >> .config
echo "CONFIG_FTRACE=y" >> .config
echo "CONFIG_KPROBES=y" >> .config
echo "CONFIG_KPROBE_EVENTS=y" >> .config

# 清理重複配置
make oldconfig
```

#### 編譯內核

```bash
# 編譯內核（使用所有可用 CPU 核心）
make -j$(nproc)

# 編譯模組
make modules -j$(nproc)

# 安裝模組
sudo make modules_install

# 安裝內核
sudo make install

# 更新 GRUB
sudo update-grub

# 重新啟動到新內核
sudo reboot
```

### 第三步：安裝 LLVM/Clang 工具鏈

#### Ubuntu/Debian 系統

```bash
# 安裝 LLVM 17
wget https://apt.llvm.org/llvm.sh
chmod +x llvm.sh
sudo ./llvm.sh 17

# 安裝必要的套件
sudo apt update
sudo apt install -y \
    clang-17 \
    llvm-17 \
    llvm-17-dev \
    libclang-17-dev \
    build-essential \
    linux-headers-$(uname -r) \
    linux-tools-$(uname -r) \
    linux-tools-common \
    linux-tools-generic

# 設定符號鏈接
sudo ln -sf /usr/bin/clang-17 /usr/bin/clang
sudo ln -sf /usr/bin/llc-17 /usr/bin/llc
sudo ln -sf /usr/bin/llvm-strip-17 /usr/bin/llvm-strip
```

#### CentOS/RHEL/Fedora 系統

```bash
# 安裝 EPEL 倉庫（CentOS/RHEL）
sudo yum install -y epel-release

# 安裝編譯工具
sudo yum groupinstall -y "Development Tools"
sudo yum install -y \
    clang \
    llvm \
    llvm-devel \
    kernel-devel \
    kernel-headers \
    elfutils-libelf-devel \
    zlib-devel

# 或者在 Fedora 上
sudo dnf install -y \
    clang \
    llvm \
    llvm-devel \
    kernel-devel \
    kernel-headers \
    elfutils-libelf-devel \
    zlib-devel
```

#### 驗證 LLVM 安裝

```bash
# 檢查 Clang 版本和 eBPF 目標支援
clang --version
llc --version | grep bpf

# 測試 eBPF 編譯
echo 'int main() { return 0; }' | clang -target bpf -c -o /dev/null -
echo $? # 應該輸出 0
```

### 第四步：安裝 libbpf 函式庫

#### 從源碼編譯 libbpf

```bash
# 下載 libbpf 源碼
git clone https://github.com/libbpf/libbpf.git
cd libbpf/src

# 編譯並安裝
make -j$(nproc)
sudo make install

# 更新動態連結庫快取
sudo ldconfig

# 驗證安裝
pkg-config --cflags --libs libbpf
```

#### 安裝 bpftool

```bash
# 從內核源碼編譯 bpftool
git clone --depth=1 https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git
cd linux/tools/bpf/bpftool

# 編譯
make -j$(nproc)

# 安裝
sudo make install

# 驗證安裝
bpftool version
```

或者使用套件管理器安裝：

```bash
# Ubuntu/Debian
sudo apt install -y bpftool

# CentOS/RHEL/Fedora
sudo yum install -y bpftool
# 或
sudo dnf install -y bpftool
```

### 第五步：安裝 pahole 工具

pahole 用於生成 BTF 資訊：

```bash
# Ubuntu/Debian
sudo apt install -y dwarves

# CentOS/RHEL/Fedora
sudo yum install -y dwarves
# 或
sudo dnf install -y dwarves

# 驗證安裝
pahole --version
```

### 第六步：設定 Golang 環境

#### 安裝 Go

```bash
# 下載 Go 1.21+
wget https://go.dev/dl/go1.21.5.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.21.5.linux-amd64.tar.gz

# 設定環境變數
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
echo 'export GOPATH=$HOME/go' >> ~/.bashrc
echo 'export PATH=$PATH:$GOPATH/bin' >> ~/.bashrc
source ~/.bashrc

# 驗證安裝
go version
```

#### 安裝 libbpfgo

```bash
# 建立專案目錄
mkdir -p ~/ebpf-golang-scheduler
cd ~/ebpf-golang-scheduler

# 初始化 Go 模組
go mod init ebpf-golang-scheduler

# 安裝 libbpfgo
go get github.com/aquasecurity/libbpfgo@latest

# 安裝其他依賴套件
go get github.com/cilium/ebpf@latest
go get golang.org/x/sys/unix@latest
```

### 第七步：環境驗證

建立一個完整的環境驗證腳本：

```bash
#!/bin/bash
# verify_environment.sh

echo "=== eBPF 開發環境驗證 ==="

# 顏色定義
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

check_command() {
    if command -v $1 &> /dev/null; then
        echo -e "${GREEN}✓${NC} $1 已安裝: $(which $1)"
        if [ "$1" = "clang" ]; then
            clang --version | head -1
        elif [ "$1" = "go" ]; then
            go version
        fi
    else
        echo -e "${RED}✗${NC} $1 未安裝"
        return 1
    fi
}

check_file() {
    if [ -f $1 ]; then
        echo -e "${GREEN}✓${NC} $1 存在"
    else
        echo -e "${RED}✗${NC} $1 不存在"
        return 1
    fi
}

check_kernel_config() {
    config_name=$1
    if grep -q "CONFIG_$config_name=y" /boot/config-$(uname -r) 2>/dev/null; then
        echo -e "${GREEN}✓${NC} CONFIG_$config_name 已啟用"
    else
        echo -e "${RED}✗${NC} CONFIG_$config_name 未啟用"
        return 1
    fi
}

echo -e "\n1. 基本工具檢查："
check_command clang
check_command llc
check_command llvm-strip
check_command bpftool
check_command pahole
check_command go

echo -e "\n2. 核心檔案檢查："
check_file /sys/kernel/btf/vmlinux
check_file /boot/config-$(uname -r)

echo -e "\n3. 內核配置檢查："
check_kernel_config BPF
check_kernel_config BPF_SYSCALL
check_kernel_config DEBUG_INFO_BTF

echo -e "\n4. eBPF 功能測試："

# 測試 eBPF 編譯
cat > /tmp/test.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int test_prog(struct xdp_md *ctx) {
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
EOF

if clang -target bpf -O2 -c /tmp/test.c -o /tmp/test.o 2>/dev/null; then
    echo -e "${GREEN}✓${NC} eBPF 程式編譯成功"
    
    # 檢查生成的物件檔案
    if bpftool prog load /tmp/test.o /sys/fs/bpf/test_prog 2>/dev/null; then
        echo -e "${GREEN}✓${NC} eBPF 程式載入成功"
        sudo rm -f /sys/fs/bpf/test_prog
    else
        echo -e "${RED}✗${NC} eBPF 程式載入失敗"
    fi
else
    echo -e "${RED}✗${NC} eBPF 程式編譯失敗"
fi

# 清理臨時檔案
rm -f /tmp/test.c /tmp/test.o

echo -e "\n5. Go 環境檢查："
if go version &> /dev/null; then
    # 測試 libbpfgo 匯入
    cat > /tmp/test_go.go << 'EOF'
package main

import (
    "github.com/aquasecurity/libbpfgo"
)

func main() {
    bpfModule, err := bpf.NewModuleFromFile("nonexistent.o")
    if err != nil {
        // 預期的錯誤，檔案不存在
        return
    }
    defer bpfModule.Close()
}
EOF

    cd /tmp
    go mod init test
    if go get github.com/aquasecurity/libbpfgo@latest &> /dev/null && \
       go build test_go.go &> /dev/null; then
        echo -e "${GREEN}✓${NC} libbpfgo 可正常使用"
    else
        echo -e "${RED}✗${NC} libbpfgo 無法使用"
    fi
    
    rm -f test_go.go test_go go.mod go.sum
    cd - > /dev/null
fi

echo -e "\n=== 環境驗證完成 ==="

# 提供修復建議
echo -e "\n修復建議："
echo "如果有任何 ✗ 項目，請參考本文的相關章節進行修復。"
echo "完整的修復指南可在專案 README 中找到。"
```

執行驗證：

```bash
chmod +x verify_environment.sh
./verify_environment.sh
```

## 深度分析：開發工具鏈的選擇

### LLVM vs GCC

為什麼 eBPF 使用 LLVM 而不是 GCC？

1. **eBPF 後端支援**：LLVM 率先支援 eBPF 目標架構
2. **社群驅動**：eBPF 社群主要圍繞 LLVM 生態發展
3. **最佳化品質**：LLVM 的 eBPF 後端最佳化更成熟
4. **工具鏈整合**：更好的工具鏈整合和除錯支援

### libbpf vs 其他函式庫

libbpf 的優勢：

1. **官方支援**：Linux 內核官方維護
2. **完整功能**：支援所有 eBPF 功能
3. **向前相容**：與新內核功能同步更新
4. **CO-RE 支援**：完整的 CO-RE 功能實現

### BTF 的重要性

BTF 為什麼如此重要：

```c
// 沒有 BTF 的時代，需要手動定義結構
struct task_struct_offsets {
    int pid_offset;
    int comm_offset;
    int cred_offset;
};

// 有了 BTF，可以直接使用
#include "vmlinux.h"
// task_struct 定義自動可用，支援不同內核版本
```

## 除錯和監控工具設定

### 設定 trace-cmd

```bash
# 安裝 trace-cmd
sudo apt install -y trace-cmd

# 或從源碼編譯
git clone https://git.kernel.org/pub/scm/utils/trace-cmd/trace-cmd.git
cd trace-cmd
make -j$(nproc)
sudo make install
```

### 設定 perf 工具

```bash
# 安裝 perf
sudo apt install -y linux-perf

# 或從內核源碼編譯
cd linux/tools/perf
make -j$(nproc)
sudo make install
```

### eBPF 除錯設定

```bash
# 掛載 debugfs（如果未掛載）
sudo mount -t debugfs none /sys/kernel/debug

# 掛載 bpffs（如果未掛載）
sudo mount -t bpf none /sys/fs/bpf

# 設定權限（可選，用於非 root 使用者）
sudo chown $USER:$USER /sys/fs/bpf
```

## 開發工作流程建議

### 專案結構

```
ebpf-project/
├── src/
│   ├── kernel/          # eBPF 程式（.c 檔案）
│   └── userspace/       # 使用者空間程式（.go 檔案）
├── headers/
│   └── vmlinux.h        # 內核標頭檔
├── scripts/
│   ├── build.sh         # 建置腳本
│   └── test.sh          # 測試腳本
├── Makefile
├── go.mod
├── go.sum
└── README.md
```

### Makefile 範本

```makefile
# Makefile
CLANG := clang
LLVM_STRIP := llvm-strip
BPFTOOL := bpftool
GO := go

# 編譯器旗標
CLANG_BPF_SYS_INCLUDES := $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ //!p }')

BPF_CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_x86 \
	$(foreach dir,$(CLANG_BPF_SYS_INCLUDES),-idirafter $(dir))

# 目標定義
KERNEL_SRC := src/kernel
USERSPACE_SRC := src/userspace
BPF_OBJS := $(patsubst $(KERNEL_SRC)/%.c,%.o,$(wildcard $(KERNEL_SRC)/*.c))

.PHONY: all clean vmlinux.h

all: vmlinux.h $(BPF_OBJS) userspace

# 生成 vmlinux.h
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > headers/vmlinux.h

# 編譯 eBPF 程式
%.o: $(KERNEL_SRC)/%.c
	$(CLANG) $(BPF_CFLAGS) -I./headers -c $< -o $@
	$(LLVM_STRIP) -g $@

# 編譯使用者空間程式
userspace:
	$(GO) build -o bin/main $(USERSPACE_SRC)/main.go

# 清理
clean:
	rm -f *.o bin/main headers/vmlinux.h

# 安裝依賴
deps:
	$(GO) mod tidy
	$(GO) mod download
```

### 開發腳本

```bash
#!/bin/bash
# scripts/build.sh

set -e

echo "建置 eBPF 專案..."

# 檢查工具
command -v clang >/dev/null 2>&1 || { echo "錯誤: clang 未安裝" >&2; exit 1; }
command -v bpftool >/dev/null 2>&1 || { echo "錯誤: bpftool 未安裝" >&2; exit 1; }

# 建立目錄
mkdir -p bin headers

# 執行建置
make clean
make all

echo "建置完成！"
```

## 總結

今天我們完成了 eBPF 開發環境的搭建，包括：

1. **內核準備**：確保支援 eBPF 和 BTF 功能
2. **工具鏈安裝**：LLVM/Clang、bpftool、pahole
3. **函式庫安裝**：libbpf、libbpfgo
4. **環境驗證**：完整的檢查和測試流程
5. **開發工作流程**：專案結構和建置系統

一個正確配置的開發環境是成功進行 eBPF 開發的基礎。在下一篇文章中，我們將使用這個環境編寫第一個 eBPF 程式。

## 思考題

1. 為什麼 BTF 對現代 eBPF 開發如此重要？
2. 在生產環境中部署 eBPF 程式時，需要考慮哪些額外的環境因素？
3. 如何在不同的 Linux 發行版之間保持開發環境的一致性？

---

**本系列文章專案地址**：[GitHub Repository](https://github.com/your-repo/ebpf-golang-scheduler)

**下期預告**：第4篇 - 第一個 eBPF 程式：Hello World 與基本概念實作
