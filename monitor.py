#!/usr/bin/env python3
"""
eBPF System Monitor: CPU and Memory Usage Tracker
This advanced eBPF program monitors system resources by tracking CPU time and memory usage
for all processes. It demonstrates:
1. Complex eBPF maps for storing process information
2. Integration with /proc filesystem for memory data
3. Real-time metrics collection and CSV output for analysis tools like Grafana
4. Signal handling for graceful shutdown
"""

from bcc import BPF           # BCC framework for eBPF programs
from time import sleep, strftime  # Time utilities for monitoring intervals and timestamps
import signal                # For handling Ctrl+C gracefully
import sys                   # System utilities
import os                    # Operating system interface

# Global variable to control the monitoring loop
running = True

def signal_handler(sig, frame):
    """Handle Ctrl+C signal to gracefully stop monitoring"""
    global running
    print("\n\nStopping monitor...")
    running = False

# eBPF program that executes in kernel space for performance monitoring
bpf_program = r"""
#include <uapi/linux/ptrace.h>  // Required for kprobe context
#include <linux/sched.h>        // Task/process structures

// Structure to store process performance metrics
struct process_info {
    u32 pid;                    // Process identifier
    char comm[TASK_COMM_LEN];   // Process name (defined in kernel as 16 chars)
    u64 cpu_time;               // Cumulative CPU execution time in nanoseconds
};

// BPF hash map to store process information
// Key: PID (u32), Value: process_info structure
BPF_HASH(process_map, u32, struct process_info);

// Kprobe function that captures process metrics
// This gets called on various syscalls to track active processes
int capture_metrics(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;  // Extract PID from combined PID/TID
    
    // Skip kernel idle process (PID 0) as it's not useful for monitoring
    if (pid == 0) return 0;
    
    // Get pointer to current task structure (represents the running process)
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct process_info info = {};
    
    info.pid = pid;
    // Get the process name/command from kernel
    bpf_get_current_comm(&info.comm, sizeof(info.comm));
    
    // Read CPU time from task structure
    // sum_exec_runtime contains total time this process has been scheduled
    u64 cpu_time = 0;
    bpf_probe_read_kernel(&cpu_time, sizeof(cpu_time), &task->se.sum_exec_runtime);
    info.cpu_time = cpu_time;
    
    // Store/update process information in the map
    process_map.update(&pid, &info);
    
    return 0;
}
"""

def get_memory_from_proc(pid):
    """
    Read memory usage from /proc filesystem
    Returns RSS (Resident Set Size) memory in MB
    
    Args:
        pid (int): Process ID to get memory usage for
    
    Returns:
        float: Memory usage in megabytes, or 0.0 if unable to read
    """
    try:
        # Read process status file which contains memory information
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    # VmRSS (Virtual Memory Resident Set Size) is in kilobytes
                    kb = int(line.split()[1])
                    return kb / 1024.0  # Convert to megabytes
    except (FileNotFoundError, PermissionError, ValueError):
        # Process may have exited, or we don't have permission, or invalid data
        return 0.0
    return 0.0

def main():
    """Main monitoring function that sets up eBPF and collects metrics"""
    global running
    
    # Set up signal handler for graceful shutdown on Ctrl+C
    signal.signal(signal.SIGINT, signal_handler)
    
    print("Starting eBPF CPU and Memory Monitor...")
    print("Data will be saved to: process_metrics.csv")
    print("Press Ctrl+C to stop\n")
    
    # Load and compile the eBPF program into the kernel
    try:
        b = BPF(text=bpf_program)
    except Exception as e:
        print(f"Error loading eBPF program: {e}")
        print("Make sure to run with sudo and have kernel >= 4.x")
        sys.exit(1)
    
    # Attach our eBPF function to multiple system calls
    # This ensures we capture activity from various types of processes
    syscalls = ["read", "write", "getpid", "clock_gettime"]
    attached = 0
    
    for syscall in syscalls:
        try:
            b.attach_kprobe(event=b.get_syscall_fnname(syscall), fn_name="capture_metrics")
            attached += 1
            print(f"  ✓ Attached to syscall: {syscall}")
        except Exception as e:
            print(f"  ✗ Could not attach to {syscall}: {e}")
    
    if attached == 0:
        print("Error: Could not attach to any syscalls")
        sys.exit(1)
    
    print(f"\n✓ Monitor active with {attached} monitoring points\n")
    
    # Create/open CSV file for storing metrics
    with open("process_metrics.csv", "w") as f:
        # Write CSV header for data analysis tools like Grafana
        f.write("timestamp,pid,process_name,cpu_percent,memory_mb\n")
        f.flush()
        
        # Dictionary to store previous CPU times for calculating percentage
        prev_cpu_time = {}
        sample_interval = 1.0  # Sample every 1 second
        
        print(f"{'Timestamp':<20} {'PID':<8} {'Process':<20} {'CPU %':<10} {'Memory (MB)':<12}")
        print("-" * 80)

        iteration = 0
        while running:
            try:
                sleep(sample_interval)
                iteration += 1

                # Get current timestamp for this sample
                timestamp = strftime("%Y-%m-%d %H:%M:%S")

                # Access the eBPF hash map containing process data
                process_map = b.get_table("process_map")

                metrics_batch = []

                # Process each entry in the eBPF map
                for k, v in process_map.items():
                    pid = k.value
                    process_name = v.comm.decode('utf-8', 'replace')
                    current_cpu_time = v.cpu_time

                    # Calculate CPU percentage based on time delta
                    cpu_percent = 0.0
                    if pid in prev_cpu_time:
                        cpu_delta = current_cpu_time - prev_cpu_time[pid]
                        # Convert from nanoseconds to percentage
                        # cpu_delta is in ns, sample_interval is in seconds
                        cpu_percent = (cpu_delta / (sample_interval * 1e9)) * 100
                        cpu_percent = min(cpu_percent, 100.0)  # Cap at 100%

                    prev_cpu_time[pid] = current_cpu_time

                    # Read memory usage from /proc (more reliable than accessing kernel mm_struct)
                    memory_mb = get_memory_from_proc(pid)

                    # Only show processes with significant activity to reduce noise
                    if cpu_percent > 0.1 or memory_mb > 1.0:
                        metrics_batch.append({
                            'timestamp': timestamp,
                            'pid': pid,
                            'name': process_name,
                            'cpu': cpu_percent,
                            'memory': memory_mb
                        })

                # Sort by CPU usage (descending) for display
                metrics_batch.sort(key=lambda x: x['cpu'], reverse=True)

                # Write to CSV file and display in console (top 10 processes)
                for i, metric in enumerate(metrics_batch):
                    # Write all metrics to CSV file for later analysis
                    f.write(f"{metric['timestamp']},{metric['pid']},{metric['name']},"
                           f"{metric['cpu']:.2f},{metric['memory']:.2f}\n")

                    # Display only top 10 in console for readability
                    if i < 10:
                        print(f"{metric['timestamp']:<20} {metric['pid']:<8} "
                              f"{metric['name']:<20} {metric['cpu']:>8.2f}% "
                              f"{metric['memory']:>10.2f} MB")

                f.flush()  # Ensure data is written to disk immediately

                # Add visual separator every 10 iterations for better readability
                if iteration % 10 == 0:
                    print("-" * 80)

                # Clean up processes that no longer exist from our tracking dictionary
                current_pids = set(k.value for k in process_map.keys())
                prev_cpu_time = {pid: time for pid, time in prev_cpu_time.items() 
                               if pid in current_pids}

            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"Error in iteration: {e}")
                continue
    
    print("\n✓ Monitor stopped. Data saved to process_metrics.csv")

if __name__ == "__main__":
    # Ensure script is run with root privileges (required for eBPF)
    if os.geteuid() != 0:
        print("This program requires root privileges (sudo)")
        sys.exit(1)
    
    main()
