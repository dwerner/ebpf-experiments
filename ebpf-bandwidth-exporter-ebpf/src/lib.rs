#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{kprobe, map},
    maps::HashMap,
    programs::ProbeContext,
    EbpfContext,
};

// Structure to track network I/O per PID
#[repr(C)]
pub struct TrafficStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

// Map to store traffic stats per PID
#[map]
static TRAFFIC_MAP: HashMap<u32, TrafficStats> = HashMap::with_max_entries(10240, 0);

// Hook into tcp_sendmsg to track TCP sends
#[kprobe]
pub fn tcp_sendmsg(ctx: ProbeContext) -> u32 {
    try_tcp_sendmsg(&ctx).unwrap_or_else(|_| 0)
}

fn try_tcp_sendmsg(ctx: &ProbeContext) -> Result<u32, i64> {
    let pid = ctx.pid() as u32;

    // Get size parameter from function (3rd parameter on x86_64)
    let size: usize = ctx.arg(2).ok_or(0i64)?;

    // Update traffic stats
    if let Some(stats) = TRAFFIC_MAP.get_ptr_mut(&pid) {
        unsafe {
            (*stats).tx_bytes += size as u64;
        }
    } else {
        let stats = TrafficStats {
            tx_bytes: size as u64,
            rx_bytes: 0,
        };
        TRAFFIC_MAP.insert(&pid, &stats, 0).ok();
    }

    Ok(0)
}

// Hook into tcp_cleanup_rbuf to track TCP receives
#[kprobe]
pub fn tcp_cleanup_rbuf(ctx: ProbeContext) -> u32 {
    try_tcp_cleanup_rbuf(&ctx).unwrap_or_else(|_| 0)
}

fn try_tcp_cleanup_rbuf(ctx: &ProbeContext) -> Result<u32, i64> {
    let pid = ctx.pid() as u32;

    // Get copied bytes (2nd parameter)
    let size: i32 = ctx.arg(1).ok_or(0i64)?;

    if size <= 0 {
        return Ok(0);
    }

    // Update traffic stats
    if let Some(stats) = TRAFFIC_MAP.get_ptr_mut(&pid) {
        unsafe {
            (*stats).rx_bytes += size as u64;
        }
    } else {
        let stats = TrafficStats {
            tx_bytes: 0,
            rx_bytes: size as u64,
        };
        TRAFFIC_MAP.insert(&pid, &stats, 0).ok();
    }

    Ok(0)
}

// Hook into udp_sendmsg for UDP sends
#[kprobe]
pub fn udp_sendmsg(ctx: ProbeContext) -> u32 {
    try_udp_sendmsg(&ctx).unwrap_or_else(|_| 0)
}

fn try_udp_sendmsg(ctx: &ProbeContext) -> Result<u32, i64> {
    let pid = ctx.pid() as u32;

    // Get size parameter
    let size: usize = ctx.arg(2).ok_or(0i64)?;

    // Update traffic stats
    if let Some(stats) = TRAFFIC_MAP.get_ptr_mut(&pid) {
        unsafe {
            (*stats).tx_bytes += size as u64;
        }
    } else {
        let stats = TrafficStats {
            tx_bytes: size as u64,
            rx_bytes: 0,
        };
        TRAFFIC_MAP.insert(&pid, &stats, 0).ok();
    }

    Ok(0)
}

// Hook into udp_recvmsg for UDP receives
#[kprobe]
pub fn udp_recvmsg(ctx: ProbeContext) -> u32 {
    try_udp_recvmsg(&ctx).unwrap_or_else(|_| 0)
}

fn try_udp_recvmsg(ctx: &ProbeContext) -> Result<u32, i64> {
    let pid = ctx.pid() as u32;

    // Get size parameter
    let size: usize = ctx.arg(2).ok_or(0i64)?;

    // Update traffic stats
    if let Some(stats) = TRAFFIC_MAP.get_ptr_mut(&pid) {
        unsafe {
            (*stats).rx_bytes += size as u64;
        }
    } else {
        let stats = TrafficStats {
            tx_bytes: 0,
            rx_bytes: size as u64,
        };
        TRAFFIC_MAP.insert(&pid, &stats, 0).ok();
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
