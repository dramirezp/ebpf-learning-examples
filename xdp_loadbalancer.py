#!/usr/bin/env python3
"""
XDP (eXpress Data Path) Simple Firewall
This program demonstrates XDP, a high-performance packet processing framework that runs in kernel space.
XDP allows packet filtering at the network interface level before packets reach the kernel network stack.

Features:
- Packet filtering based on source IP addresses
- High-performance packet processing (bypasses kernel network stack)
- Real-time statistics and management interface
- Compatible with older kernel versions (4.8+)

XDP Actions:
- XDP_PASS: Allow packet to continue to kernel network stack
- XDP_DROP: Drop packet immediately (high performance)
- XDP_TX: Transmit packet back out the same interface
"""

from bcc import BPF     # BCC framework for eBPF/XDP programs
import sys              # System utilities
import socket           # Socket utilities for IP address conversion
import struct           # Binary data handling for IP addresses

# XDP firewall program written in C that runs in kernel space
# This program processes packets at the network interface level
xdp_program = r"""
#include <uapi/linux/bpf.h>  // BPF constants and structures
#include <linux/in.h>        // Internet protocol family constants
#include <linux/if_ether.h>  // Ethernet protocol definitions
#include <linux/ip.h>        // IP header structure

// BPF hash map to store blocked IP addresses
// Key: IP address (u32), Value: packet count (u64)
BPF_HASH(blocked_ips, u32, u64);

// XDP program entry point - processes each incoming packet
int xdp_firewall(struct xdp_md *ctx) {
    // Get packet boundaries from XDP context
    void *data_end = (void *)(long)ctx->data_end;  // End of packet data
    void *data = (void *)(long)ctx->data;          // Start of packet data
    
    // Parse Ethernet header first
    struct ethhdr *eth = data;
    
    // Bounds check: ensure we have enough data for Ethernet header
    if (data + sizeof(*eth) > data_end)
        return XDP_PASS;  // Not enough data, pass to kernel
    
    // Only process IPv4 packets (skip IPv6, ARP, etc.)
    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;
    
    // Parse IP header (comes after Ethernet header)
    struct iphdr *ip = data + sizeof(*eth);
    
    // Bounds check: ensure we have enough data for IP header
    if ((void*)ip + sizeof(*ip) > data_end)
        return XDP_PASS;  // Malformed packet, pass to kernel
    
    // Extract source IP address from packet
    u32 src_ip = ip->saddr;
    
    // Check if this source IP is in our blocked list
    u64 *blocked_count = blocked_ips.lookup(&src_ip);
    
    if (blocked_count) {
        // IP is blocked - increment counter and drop packet
        // This happens in kernel space before packet reaches userspace
        (*blocked_count)++;
        return XDP_DROP;  // High-performance packet drop
    }
    
    // IP is allowed - pass packet to kernel network stack for normal processing
    return XDP_PASS;
}
"""

def ip_to_int(ip_str):
    """
    Convert IP string (e.g., "192.168.1.1") to 32-bit integer
    Uses network byte order for compatibility with kernel structures
    
    Args:
        ip_str (str): IP address in dotted decimal notation
    
    Returns:
        int: 32-bit integer representation of IP address
    """
    return struct.unpack("=I", socket.inet_aton(ip_str))[0]

def int_to_ip(ip_int):
    """
    Convert 32-bit integer back to IP string format
    
    Args:
        ip_int (int): 32-bit integer representation
    
    Returns:
        str: IP address in dotted decimal notation
    """
    return socket.inet_ntoa(struct.pack("=I", ip_int))

def main():
    """Main function that sets up XDP firewall and provides management interface"""
    if len(sys.argv) < 2:
        print("Usage: sudo python3 xdp_simple_firewall.py <interface>")
        print("Example: sudo python3 xdp_simple_firewall.py eth0")
        print("\nAvailable network interfaces:")
        import os
        for iface in os.listdir('/sys/class/net/'):
            print(f"  - {iface}")
        sys.exit(1)
    
    interface = sys.argv[1]
    
    print(f"🔥 XDP Firewall starting on network interface: {interface}")
    print("=" * 60)
    
    # Load and attach XDP program to network interface
    try:
        b = BPF(text=xdp_program)  # Compile the XDP program
        fn = b.load_func("xdp_firewall", BPF.XDP)  # Load as XDP program
        b.attach_xdp(interface, fn, 0)  # Attach to network interface
    except Exception as e:
        print(f"❌ Error loading XDP program: {e}")
        print("\nPossible solutions:")
        print("  1. Run with sudo (XDP requires root privileges)")
        print("  2. Verify network interface exists")
        print("  3. Check kernel version: uname -r (need >= 4.8)")
        print("  4. Install kernel headers: apt install linux-headers-$(uname -r)")
        print("  5. Ensure interface supports XDP")
        sys.exit(1)
    
    print(f"✅ XDP firewall active on {interface}")
    print("🚀 Packets are now being processed at kernel level for maximum performance")
    print("\nAvailable commands:")
    print("  block <IP>    - Block an IP address (packets will be dropped)")
    print("  unblock <IP>  - Unblock an IP address")
    print("  list          - List all blocked IPs and their statistics")
    print("  stats         - Show overall firewall statistics")
    print("  clear         - Clear all IP blocks")
    print("  quit          - Exit and disable firewall")
    print("\n" + "=" * 60)
    
    # Get reference to the blocked IPs hash map
    blocked_ips_map = b.get_table("blocked_ips")
    
    try:
        # Interactive command loop for firewall management
        while True:
            cmd = input("\n> ").strip().split()
            
            if not cmd:
                continue
            
            action = cmd[0].lower()
            
            # Block IP address command
            if action == "block" and len(cmd) == 2:
                ip_str = cmd[1]
                try:
                    ip_int = ip_to_int(ip_str)
                    # Add IP to blocked list with initial count of 0
                    blocked_ips_map[blocked_ips_map.Key(ip_int)] = blocked_ips_map.Leaf(0)
                    print(f"✅ IP {ip_str} is now blocked (packets will be dropped at kernel level)")
                except Exception as e:
                    print(f"❌ Error: {e}")
            
            # Unblock IP address command
            elif action == "unblock" and len(cmd) == 2:
                ip_str = cmd[1]
                try:
                    ip_int = ip_to_int(ip_str)
                    del blocked_ips_map[blocked_ips_map.Key(ip_int)]
                    print(f"✅ IP {ip_str} is now unblocked")
                except KeyError:
                    print(f"⚠️  IP {ip_str} was not in the blocked list")
                except Exception as e:
                    print(f"❌ Error: {e}")
            
            # List all blocked IPs with statistics
            elif action == "list":
                print("\n📋 Blocked IP Addresses:")
                print(f"{'IP Address':<20} {'Packets Blocked':<20}")
                print("-" * 40)
                
                if len(blocked_ips_map) == 0:
                    print("  (no IPs currently blocked)")
                else:
                    # Sort by number of blocked packets (descending)
                    sorted_ips = sorted(blocked_ips_map.items(), 
                                       key=lambda x: x[1].value, 
                                       reverse=True)
                    for k, v in sorted_ips:
                        ip_str = int_to_ip(k.value)
                        count = v.value
                        print(f"{ip_str:<20} {count:<20}")
            
            # Show firewall statistics
            elif action == "stats":
                total_blocked = sum(v.value for v in blocked_ips_map.values())
                num_ips = len(blocked_ips_map)
                
                print("\n📊 XDP Firewall Statistics:")
                print(f"  Total blocked IP addresses: {num_ips}")
                print(f"  Total packets blocked: {total_blocked}")
                print(f"  Performance: Packets dropped at kernel level (high performance)")
                
                if num_ips > 0:
                    print("\n  🥇 Top 5 most active blocked IPs:")
                    sorted_ips = sorted(blocked_ips_map.items(),
                                       key=lambda x: x[1].value,
                                       reverse=True)
                    for i, (k, v) in enumerate(sorted_ips[:5], 1):
                        ip_str = int_to_ip(k.value)
                        print(f"    {i}. {ip_str}: {v.value} packets blocked")
            
            # Clear all blocked IPs
            elif action == "clear":
                blocked_ips_map.clear()
                print("✅ All IP blocks have been cleared")
            
            # Exit firewall
            elif action == "quit" or action == "exit":
                print("\n🛑 Shutting down XDP firewall...")
                break
            
            # Invalid command
            else:
                print("❌ Unknown command. Available: block, unblock, list, stats, clear, quit")
    
    except KeyboardInterrupt:
        print("\n\n🛑 Received Ctrl+C, shutting down firewall...")
    
    finally:
        # Clean up: remove XDP program from network interface
        b.remove_xdp(interface, 0)
        print(f"✅ XDP firewall has been removed from {interface}")
        print("🔓 All traffic now flows normally through the interface")

if __name__ == "__main__":
    import os
    # Ensure script is run with root privileges (required for XDP)
    if os.geteuid() != 0:
        print("❌ This program requires root privileges (sudo)")
        print("   XDP requires kernel-level access to network interfaces")
        sys.exit(1)
    
    main()
