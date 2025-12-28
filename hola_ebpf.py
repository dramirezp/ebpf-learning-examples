#!/usr/bin/env python3
"""
Hello World eBPF Program
This is a simple introduction to eBPF that demonstrates basic kernel space programming.
It hooks into the clone system call and prints a message every time a new process is created.
"""

from bcc import BPF  # BCC framework for compiling and loading eBPF programs

# eBPF program written in C that executes in kernel space
# This program will run with kernel privileges and has access to kernel functions
programa = r"""
#include <uapi/linux/ptrace.h>  // Required for kprobe context and pt_regs structure

// Kprobe function that gets executed when clone() system call is invoked
// clone() is called when new processes/threads are created
int hola_mundo(struct pt_regs *ctx) {
    // bpf_trace_printk() sends output to /sys/kernel/debug/tracing/trace_pipe
    // This is the eBPF equivalent of printf() for debugging
    bpf_trace_printk("Hello from eBPF kernel space!\n");
    return 0;  // Return 0 to allow normal syscall execution to continue
}
"""

# Compile and load the eBPF program into the kernel
b = BPF(text=programa)

# Attach our function to the clone system call using a kprobe
# Every time a process calls clone() (to create new processes/threads), 
# our hola_mundo function will be executed
b.attach_kprobe(event=b.get_syscall_fnname("clone"), fn_name="hola_mundo")

print("Monitoring process creation... Press Ctrl+C to exit")
print("New processes will trigger our eBPF program in kernel space")

# Read and display trace messages from the kernel
# This will show our "Hello from eBPF" messages along with process info
try:
    b.trace_print()  # Continuously read from kernel trace buffer
except KeyboardInterrupt:
    print("\nExiting...")
