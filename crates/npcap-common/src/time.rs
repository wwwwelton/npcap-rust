//! Timestamp synchronization and conversion from `packetWin7/npf/npf/time_calls.h`.

use crate::defs::{
    TimeVal, TIMESTAMPMODE_QUERYSYSTEMTIME, TIMESTAMPMODE_QUERYSYSTEMTIME_PRECISE,
    TIMESTAMPMODE_SINGLE_SYNCHRONIZATION,
};

/// Microseconds per second.
pub const NUM_USECS: i64 = 1_000_000;
/// Nanoseconds per second.
pub const NUM_NSECS: i64 = 1_000_000_000;
/// 100-nanosecond intervals per second (Windows FILETIME / SystemTime tick rate).
pub const NUM_SYSTIME: i64 = 10_000_000;
/// Seconds between Windows epoch (1601-01-01) and Unix epoch (1970-01-01).
pub const MS_EPOCH: i64 = 11_644_473_600;

/// Supported timestamp modes reported by `BIOCGTIMESTAMPMODES`.
pub const SUPPORTED_TIMESTAMP_MODES: [u32; 3] = [
    TIMESTAMPMODE_SINGLE_SYNCHRONIZATION,
    TIMESTAMPMODE_QUERYSYSTEMTIME,
    TIMESTAMPMODE_QUERYSYSTEMTIME_PRECISE,
];

#[inline]
pub const fn timestamp_mode_supported(mode: u32) -> bool {
    matches!(
        mode,
        TIMESTAMPMODE_SINGLE_SYNCHRONIZATION
            | TIMESTAMPMODE_QUERYSYSTEMTIME
            | TIMESTAMPMODE_QUERYSYSTEMTIME_PRECISE
    )
}

/// Compute the boot-time anchor (`start`, stored in nanoseconds in `tv_usec`)
/// from a synchronized pair of `KeQueryPerformanceCounter` and `SystemTime`.
#[inline]
pub fn time_synchronize(start: &mut TimeVal, perf_count: i64, perf_freq: i64, system_time: i64) {
    if (start.tv_sec != 0 || start.tv_usec != 0) || perf_freq <= 0 {
        return;
    }

    let mut sec = system_time / NUM_SYSTIME - MS_EPOCH;
    let mut nsec = (system_time % NUM_SYSTIME) * 100;

    sec -= perf_count / perf_freq;
    nsec -= ((perf_count % perf_freq) as i128 * NUM_NSECS as i128 / perf_freq as i128) as i64;

    if nsec < 0 {
        sec -= 1;
        nsec += NUM_NSECS;
    }

    start.tv_sec = sec as i32;
    start.tv_usec = nsec as i32;
}

/// Convert a `KeQueryPerformanceCounter` sample into a `TimeVal` using `start`.
#[inline]
pub fn timeval_from_perf_count(start: TimeVal, perf_count: i64, perf_freq: i64, nano: bool) -> TimeVal {
    if perf_freq <= 0 {
        return TimeVal::default();
    }
    let mut sec = (start.tv_sec as i64) + (perf_count / perf_freq);
    let mut ns = (start.tv_usec as i64)
        + ((perf_count % perf_freq) as i128 * NUM_NSECS as i128 / perf_freq as i128) as i64;
    if ns >= NUM_NSECS {
        sec += 1;
        ns -= NUM_NSECS;
    }
    TimeVal {
        tv_sec: sec as i32,
        tv_usec: if nano { ns as i32 } else { (ns / 1000) as i32 },
    }
}

/// Convert a Windows `SystemTime` (100-ns ticks since 1601-01-01) into a `TimeVal`.
#[inline]
pub fn timeval_from_system_time(system_time: i64, nano: bool) -> TimeVal {
    let rem = system_time.rem_euclid(NUM_SYSTIME);
    let sec = system_time.div_euclid(NUM_SYSTIME) - MS_EPOCH;
    TimeVal {
        tv_sec: sec as i32,
        tv_usec: if nano {
            (rem * 100) as i32
        } else {
            (rem / 10) as i32
        },
    }
}
