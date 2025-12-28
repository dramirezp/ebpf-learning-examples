#!/usr/bin/env python3
"""
eBPF File Open Counter
This program demonstrates the use of eBPF hash maps to count file operations per process.
It tracks how many files each process opens by hooking into the openat system call.
"""

from bcc import BPF  # BCC (BPF Compiler Collection) framework for eBPF programs
from time import sleep

# eBPF program written in C that runs in kernel space
programa = r"""
#include <uapi/linux/ptrace.h>  // Required for kprobe context
#include <linux/fs.h>           // File system related structures

// Structure to store process identification information
// This will be used as the key in our hash map
struct info_proceso {
    u32 pid;           // Process ID
    char comm[16];     // Process name (max 16 characters in Linux)
};

// BPF hash map to count file opens per process
// Key: process info struct, Value: file open counter
BPF_HASH(contador, struct info_proceso, u64);

// Kprobe function that gets called every time openat() syscall is invoked
int contar_open(struct pt_regs *ctx) {
    struct info_proceso info = {};  // Initialize structure to zero
    
    // Get current process PID (upper 32 bits contain the PID)
    info.pid = bpf_get_current_pid_tgid() >> 32;
    
    // Get current process name/command
    bpf_get_current_comm(&info.comm, sizeof(info.comm));
    
    // Look up current count for this process in the hash map
    u64 *count = contador.lookup(&info);
    if (count) {
        // Process already exists in map, increment counter
        (*count)++;
    } else {
        // First time seeing this process, initialize with count = 1
        u64 uno = 1;
        contador.update(&info, &uno);
    }
    
    return 0;  // Always return 0 to continue normal syscall execution
}
"""

# Load the eBPF program into the kernel
b = BPF(text=programa)

# Attach our kprobe function to the openat system call
# This means our function will be called every time any process calls openat()
b.attach_kprobe(event=b.get_syscall_fnname("openat"), fn_name="contar_open")

print("Counting files opened by each process... Press Ctrl+C to see results")

try:
    # Monitor for 30 seconds
    sleep(30)
except KeyboardInterrupt:
    # Allow early termination with Ctrl+C
    pass

# Display results in a formatted table
print("\n{:<10} {:<20} {:<20}".format("PID", "PROCESS NAME", "FILES OPENED"))
print("-" * 50)

# Get the hash map data and sort by file count (descending), show top 10
for k, v in sorted(b["contador"].items(), key=lambda x: x[1].value, reverse=True)[:10]:
    print("{:<10} {:<20} {:<20}".format(
        k.pid,                                    # Process ID
        k.comm.decode('utf-8', 'replace'),      # Process name (decode bytes to string)
        v.value                                  # File open count
    ))
