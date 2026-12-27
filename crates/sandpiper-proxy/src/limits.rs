//! Budgets for one machine (D19). Each denied name, and each allowed or denied
//! connection, is a record in the event log, and the guest decides how many
//! there are. A machine that empties a budget is stopped as a policy violation.
//!
//! An allowed lookup is not a record and spends nothing: nothing left the host
//! (D15).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::control::Spent;
use crate::rules::Reason;

/// All records: 1000 at once, and 10 each second after.
const RECORDS: Bucket = Bucket::new(1000, 10);

/// Denials: 200 at once, and 1 each second after. That many is a probe or a
/// broken setup.
const DENIALS: Bucket = Bucket::new(200, 1);

/// One token, in the unit a bucket counts: a token per second gives one of
/// these each nanosecond, so the sums are exact.
const TOKEN: u128 = 1_000_000_000;

/// A token bucket. It starts full, holds at most `burst` tokens and gains
/// `per_second` tokens each second.
#[derive(Debug, Clone)]
pub struct Bucket {
    burst: u32,
    per_second: u32,
    /// What is gone from a full bucket, so that a new bucket needs no clock.
    used: u128,
    /// The latest time seen.
    last: Option<Instant>,
}

impl Bucket {
    pub const fn new(burst: u32, per_second: u32) -> Bucket {
        Bucket {
            burst,
            per_second,
            used: 0,
            last: None,
        }
    }

    /// Takes one token. False when there is none.
    pub fn take(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last {
            let gained = now.saturating_duration_since(last).as_nanos();
            let gained = gained.saturating_mul(self.per_second.into());
            self.used = self.used.saturating_sub(gained);
        }
        // An earlier time must not count the same span twice.
        self.last = self.last.max(Some(now));
        let used = self.used + TOKEN;
        let taken = used <= u128::from(self.burst) * TOKEN;
        if taken {
            self.used = used;
        }
        taken
    }
}

/// The two budgets of one machine.
#[derive(Debug, Clone)]
pub struct Budget {
    records: Bucket,
    denials: Bucket,
}

impl Default for Budget {
    fn default() -> Budget {
        Budget {
            records: RECORDS,
            denials: DENIALS,
        }
    }
}

impl Budget {
    /// Twice each budget, for the host agent's own count (D19): a broken
    /// proxy must not fill the log.
    pub fn doubled() -> Budget {
        let twice = |b: Bucket| Bucket::new(b.burst * 2, b.per_second * 2);
        Budget {
            records: twice(RECORDS),
            denials: twice(DENIALS),
        }
    }

    /// Pays for one decision: `denied` is `None` for an allowed one. The
    /// error names the budget that is empty.
    ///
    /// A denial is paid from both budgets. `ResolveFailed` is paid from the
    /// records only: a broken upstream is not a probe.
    pub fn spend(&mut self, denied: Option<Reason>, now: Instant) -> Result<(), Spent> {
        if !self.records.take(now) {
            return Err(Spent::Records);
        }
        let denial = denied.is_some_and(|reason| reason != Reason::ResolveFailed);
        if denial && !self.denials.take(now) {
            return Err(Spent::Denials);
        }
        Ok(())
    }
}

/// How long a denied lookup of a name stands for the ones after it.
const REPEAT: Duration = Duration::from_secs(1);

/// The most names [`Recent`] holds.
const MAX_RECENT: usize = 256;

/// The denied lookups of the last second. A program asks for A and AAAA at
/// once: that is one event and one denial.
#[derive(Debug, Default)]
pub struct Recent {
    recorded: HashMap<String, Instant>,
}

impl Recent {
    /// True when this lookup of `name` needs a record: none was made for the
    /// name in the last second. A repeat does not move the recorded time, so
    /// a guest that asks without a stop still gets a record each second.
    pub fn first(&mut self, name: &str, now: Instant) -> bool {
        let fresh = |at: Instant| now.saturating_duration_since(at) < REPEAT;
        if let Some(at) = self.recorded.get_mut(name) {
            if fresh(*at) {
                return false;
            }
            *at = now;
            return true;
        }
        if self.recorded.len() >= MAX_RECENT {
            self.recorded.retain(|_, &mut at| fresh(at));
        }
        if self.recorded.len() < MAX_RECENT {
            self.recorded.insert(name.to_owned(), now);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn drain(bucket: &mut Bucket, now: Instant) -> usize {
        std::iter::from_fn(|| bucket.take(now).then_some(())).count()
    }

    #[test]
    fn a_new_bucket_holds_its_burst() {
        let now = Instant::now();
        assert_eq!(drain(&mut Bucket::new(5, 1), now), 5);
    }

    #[test]
    fn a_bucket_refills_at_its_rate() {
        let start = Instant::now();
        let mut bucket = Bucket::new(100, 10);
        assert_eq!(drain(&mut bucket, start), 100);
        assert!(!bucket.take(start + ms(99)));
        assert!(bucket.take(start + ms(100)));
        assert!(!bucket.take(start + ms(100)));
        assert_eq!(drain(&mut bucket, start + ms(1100)), 10);
    }

    #[test]
    fn parts_of_a_token_add_up() {
        let start = Instant::now();
        let mut bucket = Bucket::new(1, 1);
        assert!(bucket.take(start));
        for n in 1..10 {
            assert!(!bucket.take(start + ms(n * 100)), "{n}");
        }
        assert!(bucket.take(start + ms(1000)));
    }

    #[test]
    fn a_bucket_never_holds_more_than_its_burst() {
        let start = Instant::now();
        let mut bucket = Bucket::new(5, 10);
        assert_eq!(drain(&mut bucket, start), 5);
        assert_eq!(drain(&mut bucket, start + ms(3_600_000)), 5);
    }

    #[test]
    fn an_earlier_time_gives_nothing_back() {
        let start = Instant::now() + ms(10_000);
        let mut bucket = Bucket::new(1, 1);
        assert!(bucket.take(start));
        assert!(!bucket.take(start - ms(5000)));
        assert!(!bucket.take(start + ms(500)));
    }

    #[test]
    fn two_hundred_denials_pass_and_the_next_does_not() {
        let now = Instant::now();
        let mut budget = Budget::default();
        let denied = Some(Reason::NameNotAllowed);
        for n in 0..200 {
            assert_eq!(budget.spend(denied, now), Ok(()), "{n}");
        }
        assert_eq!(budget.spend(denied, now), Err(Spent::Denials));
        // Allowed decisions are not denials.
        assert_eq!(budget.spend(None, now), Ok(()));
        // One denial each second after.
        assert_eq!(budget.spend(denied, now + ms(1000)), Ok(()));
        assert_eq!(budget.spend(denied, now + ms(1000)), Err(Spent::Denials));
    }

    #[test]
    fn a_thousand_records_pass_and_the_next_does_not() {
        let now = Instant::now();
        let mut budget = Budget::default();
        for n in 0..1000 {
            assert_eq!(budget.spend(None, now), Ok(()), "{n}");
        }
        assert_eq!(budget.spend(None, now), Err(Spent::Records));
        // Ten records each second after.
        let later = now + ms(1000);
        for n in 0..10 {
            assert_eq!(budget.spend(None, later), Ok(()), "{n}");
        }
        assert_eq!(budget.spend(None, later), Err(Spent::Records));
    }

    #[test]
    fn a_denial_spends_a_record_too() {
        let now = Instant::now();
        let mut budget = Budget::default();
        for _ in 0..200 {
            budget.spend(Some(Reason::NotTls), now).unwrap();
        }
        for n in 0..800 {
            assert_eq!(budget.spend(None, now), Ok(()), "{n}");
        }
        assert_eq!(budget.spend(None, now), Err(Spent::Records));
    }

    #[test]
    fn a_failed_resolve_spends_only_a_record() {
        let now = Instant::now();
        let mut budget = Budget::default();
        let failed = Some(Reason::ResolveFailed);
        for n in 0..1000 {
            assert_eq!(budget.spend(failed, now), Ok(()), "{n}");
        }
        assert_eq!(budget.spend(failed, now), Err(Spent::Records));
        // No denial was spent.
        assert_eq!(drain(&mut budget.denials, now), 200);
    }

    #[test]
    fn a_doubled_budget_holds_and_gains_twice_as_much() {
        let now = Instant::now();
        let spend = |budget: &mut Budget, denied, at| {
            std::iter::from_fn(|| budget.spend(denied, at).ok()).count()
        };
        let mut budget = Budget::doubled();
        assert_eq!(spend(&mut budget, Some(Reason::NotTls), now), 400);
        assert_eq!(spend(&mut budget, Some(Reason::NotTls), now + ms(1000)), 2);
        let mut budget = Budget::doubled();
        assert_eq!(spend(&mut budget, None, now), 2000);
        assert_eq!(spend(&mut budget, None, now + ms(1000)), 20);
    }

    #[test]
    fn a_name_is_first_again_after_one_second() {
        let start = Instant::now();
        let mut recent = Recent::default();
        assert!(recent.first("a.com", start));
        assert!(!recent.first("a.com", start));
        assert!(!recent.first("a.com", start + ms(900)));
        assert!(recent.first("b.com", start + ms(900)));
        // The repeat at 0.9 s did not move the recorded time.
        assert!(recent.first("a.com", start + ms(1000)));
        assert!(!recent.first("a.com", start + ms(1999)));
    }

    #[test]
    fn name_257_is_first_each_time() {
        let now = Instant::now();
        let mut recent = Recent::default();
        for n in 0..256 {
            assert!(recent.first(&format!("h{n}.com"), now), "{n}");
        }
        assert!(recent.first("over.com", now));
        assert!(recent.first("over.com", now));
        assert_eq!(recent.recorded.len(), 256);
        // The held names are still known.
        assert!(!recent.first("h0.com", now));
    }

    #[test]
    fn old_names_make_room_for_new_ones() {
        let start = Instant::now();
        let mut recent = Recent::default();
        for n in 0..256 {
            recent.first(&format!("h{n}.com"), start);
        }
        let later = start + ms(1000);
        assert!(recent.first("new.com", later));
        assert!(!recent.first("new.com", later));
        assert_eq!(recent.recorded.len(), 1);
    }
}
