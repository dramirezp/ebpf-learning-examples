# eBPF Learning Examples

This repository contains a collection of eBPF (extended Berkeley Packet Filter) programs demonstrating various kernel programming concepts and practical applications. eBPF allows you to run sandboxed programs in kernel space without changing kernel source code or loading kernel modules.

## 📋 Table of Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Programs Description](#programs-description)
- [Installation](#installation)
- [Usage Examples](#usage-examples)
- [Understanding eBPF Concepts](#understanding-ebpf-concepts)
- [Troubleshooting](#troubleshooting)
- [Learning Resources](#learning-resources)

## 🎯 Overview

These programs demonstrate:
- **Kernel Tracing**: Monitor system calls and kernel events
- **Performance Monitoring**: CPU and memory usage tracking
- **Network Programming**: High-performance packet filtering with XDP
- **Data Structures**: eBPF hash maps and data sharing between kernel/userspace
- **Real-time Analytics**: Live system monitoring and statistics

## 🔧 Prerequisites

### System Requirements
- **Linux Kernel**: 4.8+ (XDP requires 4.8+, some features need 5.0+)
- **Root Access**: All programs require `sudo` privileges
- **Architecture**: x86_64 (most common)

### Check your kernel version:
```bash
uname -r
```

### Required Packages

**Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install -y python3-pip python3-dev
sudo apt install -y linux-headers-$(uname -r)
sudo apt install -y clang llvm
sudo apt install -y libbpf-dev
pip3 install bcc
```

**CentOS/RHEL/Fedora:**
```bash
sudo yum install -y python3-pip python3-devel
sudo yum install -y kernel-headers-$(uname -r)
sudo yum install -y clang llvm
pip3 install bcc
```

## 📁 Programs Description

### 1. `hola_ebpf.py` - Hello World eBPF
**Purpose**: Introduction to eBPF basics  
**Complexity**: ⭐ Beginner  
**What it does**:
- Hooks into the `clone()` system call
- Prints "Hello from eBPF" when new processes are created
- Demonstrates basic kprobe attachment and kernel tracing

**Learning objectives**:
- Understanding eBPF program structure
- Basic kprobe usage
- Kernel-userspace communication via trace buffer

### 2. `ebpf_maps.py` - File Access Counter
**Purpose**: Demonstrates eBPF hash maps and data aggregation  
**Complexity**: ⭐⭐ Intermediate  
**What it does**:
- Monitors `openat()` system calls (file operations)
- Uses eBPF hash map to count files opened per process
- Shows top 10 processes by file activity

**Learning objectives**:
- eBPF hash maps (BPF_HASH)
- Process identification in kernel space
- Data aggregation and sorting in userspace

### 3. `monitor.py` - Advanced System Monitor
**Purpose**: Real-time CPU and memory monitoring  
**Complexity**: ⭐⭐⭐ Advanced  
**What it does**:
- Tracks CPU time from kernel task structures
- Combines eBPF data with `/proc` filesystem information
- Outputs CSV data suitable for Grafana/monitoring tools
- Calculates CPU percentages and memory usage

**Learning objectives**:
- Complex kernel structure access
- Real-time metrics calculation
- Data export for monitoring systems
- Signal handling and graceful shutdown

### 4. `xdp_loadbalancer.py` - Network Firewall
**Purpose**: High-performance packet filtering  
**Complexity**: ⭐⭐⭐⭐ Expert  
**What it does**:
- Implements XDP (eXpress Data Path) firewall
- Filters packets at network interface level
- Interactive management interface for blocking IPs
- Provides real-time packet statistics

**Learning objectives**:
- XDP programming concepts
- Network packet parsing (Ethernet/IP headers)
- High-performance packet processing
- Network interface programming

### 5. `process_metrics.csv` - Sample Data
**Purpose**: Example output from monitor.py  
Contains timestamped CPU and memory metrics that can be imported into analysis tools.

## 🚀 Installation

1. **Clone or download the files to your system**

2. **Install dependencies:**
```bash
# Install BCC (BPF Compiler Collection)
sudo apt install -y python3-bpfcc

# Or install via pip
pip3 install bcc
```

3. **Verify eBPF support:**
```bash
# Check if BPF is enabled in kernel
zcat /proc/config.gz | grep BPF

# Check available eBPF features
ls /sys/fs/bpf/
```

## 💡 Usage Examples

### Hello World eBPF
```bash
# Run the basic eBPF program
sudo python3 hola_ebpf.py

# In another terminal, create processes to see the output
ls
ps
```

### File Access Monitor
```bash
# Monitor file access for 30 seconds
sudo python3 ebpf_maps.py

# Generate file activity in another terminal
find /etc -name "*.conf" 2>/dev/null
cat /proc/cpuinfo > /dev/null
```

### System Performance Monitor
```bash
# Start real-time monitoring (saves to CSV)
sudo python3 monitor.py

# View the generated data
head -20 process_metrics.csv

# Import into spreadsheet or monitoring tool
```

### XDP Network Firewall
```bash
# Start firewall on network interface (replace eth0 with your interface)
sudo python3 xdp_loadbalancer.py eth0

# Interactive commands:
> block 192.168.1.100    # Block an IP
> list                   # Show blocked IPs
> stats                  # Show statistics
> unblock 192.168.1.100  # Unblock an IP
> quit                   # Exit
```

## 🧠 Understanding eBPF Concepts

### Key Components

1. **eBPF Programs**: C code compiled to eBPF bytecode that runs in kernel
2. **Maps**: Data structures shared between kernel and userspace
3. **Hooks**: Attachment points (kprobes, uprobes, XDP, etc.)
4. **Verifier**: Kernel component ensuring program safety

### Program Flow
```
User Space          Kernel Space
┌─────────────┐     ┌─────────────┐
│ Python      │────▶│ eBPF Program│
│ Script      │     │ (C code)    │
└─────────────┘     └─────────────┘
       ▲                    │
       │                    ▼
┌─────────────┐     ┌─────────────┐
│ BPF Maps    │◀────│ System Call │
│ (Data)      │     │ Hook        │
└─────────────┘     └─────────────┘
```

### Map Types Used
- **BPF_HASH**: Key-value hash map for fast lookups
- **BPF_ARRAY**: Array-like structure for indexed data
- **BPF_PERF_OUTPUT**: High-performance event streaming

## 🔍 Troubleshooting

### Common Issues

**Permission Denied**
```bash
# Solution: Always use sudo
sudo python3 program_name.py
```

**BCC Import Error**
```bash
# Install BCC properly
sudo apt install python3-bpfcc
# Or
pip3 install bcc
```

**Kernel Version Issues**
```bash
# Check kernel version
uname -r
# eBPF requires 4.8+, full features need 5.0+
```

**XDP Interface Not Found**
```bash
# List available interfaces
ip link show
# Use correct interface name (eth0, enp0s3, etc.)
```

**Missing Kernel Headers**
```bash
# Install headers for your kernel
sudo apt install linux-headers-$(uname -r)
```

### Debugging Tips

1. **Check kernel logs**: `dmesg | tail`
2. **Verify eBPF mount**: `ls /sys/fs/bpf/`
3. **Test simple program first**: Start with `hola_ebpf.py`
4. **Check interface status**: `ip link show` for XDP programs

## 📚 Learning Resources

### Official Documentation
- [eBPF Documentation](https://ebpf.io/)
- [BCC Tutorial](https://github.com/iovisor/bcc/blob/master/docs/tutorial.md)
- [Kernel eBPF Documentation](https://www.kernel.org/doc/html/latest/bpf/index.html)

### Books
- "Learning eBPF" by Liz Rice
- "Systems Performance" by Brendan Gregg

### Online Resources
- [eBPF.io Learning Hub](https://ebpf.io/what-is-ebpf/)
- [BCC Python Developer Tutorial](https://github.com/iovisor/bcc/blob/master/docs/tutorial_bcc_python_developer.md)
- [XDP Tutorial](https://github.com/xdp-project/xdp-tutorial)

### Practice Ideas

1. **Extend the file monitor**: Add file path tracking
2. **Create custom metrics**: Monitor specific system calls
3. **Build network tools**: Implement packet counters or load balancers
4. **Security monitoring**: Track suspicious process behavior
5. **Performance analysis**: Create CPU scheduler analysis tools

## 🛠️ Development Environment

### Recommended Setup
```bash
# Install development tools
sudo apt install -y build-essential git vim

# Create virtual environment for Python dependencies
python3 -m venv ebpf-env
source ebpf-env/bin/activate
pip install bcc

# Enable BPF tracing (if needed)
sudo mount -t debugfs debugfs /sys/kernel/debug
```

### IDE Configuration
- **VS Code**: Install C/C++ extension for eBPF syntax highlighting
- **Vim**: Use syntax highlighting for C code sections

## 🔒 Security Considerations

- **Always run with minimal necessary privileges**
- **Test in isolated environments first**
- **Be aware that eBPF programs run in kernel space**
- **Monitor resource usage to avoid kernel performance issues**
- **Use proper error handling to prevent kernel panics**

## 📊 Performance Notes

- **XDP provides highest performance** (processes packets before kernel stack)
- **eBPF maps are highly optimized** for kernel-userspace data sharing
- **Minimize string operations** in kernel space programs
- **Use appropriate map types** for your use case
- **Consider memory limitations** in kernel space

---

**Happy eBPF Learning! 🚀**

For questions or issues, check the troubleshooting section or refer to the official eBPF documentation.