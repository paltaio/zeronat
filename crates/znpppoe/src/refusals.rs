//! Log lines for connections refused because no session can carry them. A
//! client that retries through an outage is refused hundreds of times a minute,
//! so the first refusal is logged as it happens and the rest as a count.

use std::fmt::Display;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::{interval, MissedTickBehavior};

const REPORT_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Counts {
    /// Refused since the last report.
    recent: u64,
    /// Refused since the last interval that saw none.
    total: u64,
}

#[derive(Default)]
pub struct Refusals(Mutex<Counts>);

impl Refusals {
    /// Count one refused connection to `target`, logging it if it is the first.
    pub fn note(&self, target: impl Display) {
        if self.count() {
            eprintln!("znpppoe: no live session for {target}; counting further refusals");
        }
    }

    /// Count one refusal; whether it is the first.
    fn count(&self) -> bool {
        let mut counts = self.0.lock().unwrap();
        counts.recent += 1;
        counts.total += 1;
        counts.total == 1
    }

    /// Log the count every `REPORT_INTERVAL` while connections are refused, and
    /// the total once an interval passes with none.
    pub async fn report(&self) {
        let mut ticks = interval(REPORT_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            if let Some(line) = self.summary() {
                eprintln!("znpppoe: {line}");
            }
        }
    }

    /// Close the current interval and describe it. `None` when nothing was
    /// refused beyond a single connection `note` already logged.
    fn summary(&self) -> Option<String> {
        let mut counts = self.0.lock().unwrap();
        let recent = std::mem::take(&mut counts.recent);
        if recent == 0 {
            let total = std::mem::take(&mut counts.total);
            return (total > 1)
                .then(|| format!("refusals stopped; {total} connections had no live session"));
        }
        let plural = if recent == 1 { "" } else { "s" };
        (counts.total > 1).then(|| {
            format!("refused {recent} connection{plural} in the last minute: no live session")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_outage_logs_its_first_refusal_then_counts_then_a_total() {
        let r = Refusals::default();
        assert_eq!(r.summary(), None);
        assert!(r.count());
        assert!((0..847).all(|_| !r.count()));
        assert_eq!(
            r.summary().unwrap(),
            "refused 848 connections in the last minute: no live session"
        );
        assert!(!r.count());
        assert_eq!(
            r.summary().unwrap(),
            "refused 1 connection in the last minute: no live session"
        );
        assert_eq!(
            r.summary().unwrap(),
            "refusals stopped; 849 connections had no live session"
        );
        assert_eq!(r.summary(), None);
        assert!(r.count(), "the next outage logs its first refusal again");
    }

    #[test]
    fn a_single_refusal_is_logged_once() {
        let r = Refusals::default();
        assert!(r.count());
        assert_eq!(r.summary(), None);
        assert_eq!(r.summary(), None);
        assert!(r.count());
    }
}
