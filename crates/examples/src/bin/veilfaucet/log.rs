//! Faucet logging.
//!
//! The shipped systemd unit sets `StandardError=null`, so anything written with
//! `eprintln!` is discarded. Every log line therefore goes to stdout, which the
//! unit forwards to the journal, prefixed with a UTC timestamp and a level so
//! the output is still readable outside the journal.

use std::fmt;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

/// Severity of a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Normal operation.
    Info,
    /// Something is off, but the faucet keeps running.
    Warn,
    /// An operation failed.
    Error,
}

impl Level {
    /// The fixed-width label shown in the log line.
    fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// Write one line to stdout.
///
/// Logging never panics and never propagates an I/O error: a closed stdout must
/// not take down a faucet that is still paying people. The explicit flush keeps
/// each line from sitting in the buffer when stdout is a pipe.
pub fn write(level: Level, args: fmt::Arguments<'_>) {
    let mut stdout = std::io::stdout().lock();

    let _ = writeln!(stdout, "{} [{}] {args}", timestamp(), level.label());
    let _ = stdout.flush();
}

/// The current UTC time as `YYYY-MM-DD HH:MM:SS`.
fn timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);

    let days = (seconds / 86_400) as i64;
    let time_of_day = seconds % 86_400;

    let (year, month, day) = civil_from_days(days);

    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Convert days since the unix epoch to a civil date.
///
/// Howard Hinnant's `civil_from_days`, which stays exact for the whole range a
/// `u64` of seconds can reach.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };

    (year + i64::from(month <= 2), month, day)
}

macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::Level::Info, format_args!($($arg)*))
    };
}

macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::Level::Warn, format_args!($($arg)*))
    };
}

macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::Level::Error, format_args!($($arg)*))
    };
}

pub(crate) use {log_error, log_info, log_warn};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unix_epoch_is_the_first_of_january_1970() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn leap_days_are_counted() {
        // 1970 is not a leap year, so day 59 is the first of March.
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        // 2024 is a leap year and starts on day 19_723.
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_785), (2026, 11, 28));
    }

    #[test]
    fn a_date_before_the_epoch_still_converts() {
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn levels_have_distinct_labels() {
        assert_eq!(Level::Info.label(), "INFO");
        assert_eq!(Level::Warn.label(), "WARN");
        assert_eq!(Level::Error.label(), "ERROR");
    }
}
