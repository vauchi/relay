// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The cohort store's expiry sweep (vauchi/private#1480): its statements,
//! run in one transaction under the store's lock, and their query plans.
//! Its boundary is the store's `first_kept_period`, the one the read path
//! refuses by.

use rusqlite::params_from_iter;

use super::{CohortStore, Erased, Refused, Tier, first_kept_period, to_sql};

impl CohortStore {
    /// Erases every batch the read path refuses as expired at `now`, and
    /// the membership of each device whose last record goes with it;
    /// returns how many of each went. A device that never wrote goes once
    /// its enrolment is past retention.
    pub fn expire(&self, now: u64) -> Result<Erased, Refused> {
        let bounds = self.sweep_bounds(now);
        let mut connection = self.connection.lock();
        let transaction = connection.transaction()?;
        let mut erased = Erased::default();
        for (index, sql) in sweep_statements().iter().enumerate() {
            let mut statement = transaction.prepare(sql)?;
            let count = statement.parameter_count();
            let changed = statement.execute(params_from_iter(&bounds[..count]))?;
            match index {
                MEMBERSHIP_STATEMENTS_START..RECORDS_STATEMENT => erased.memberships += changed,
                RECORDS_STATEMENT => erased.records = changed,
                _ => {}
            }
        }
        transaction.commit()?;
        Ok(erased)
    }

    /// The plan SQLite takes for each statement of a sweep at `now`, one
    /// step per line as `EXPLAIN QUERY PLAN` names it.
    pub fn sweep_plan(&self, now: u64) -> Result<Vec<Vec<String>>, Refused> {
        let bounds = self.sweep_bounds(now);
        let connection = self.connection.lock();
        let mut plans = Vec::new();
        for sql in sweep_statements() {
            let mut explain = connection.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
            let count = explain.parameter_count();
            let steps = explain
                .query_map(params_from_iter(&bounds[..count]), |row| {
                    row.get::<_, String>(3)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            plans.push(steps);
        }
        Ok(plans)
    }

    /// ?1 to ?5 of the sweep's statements at `now`: each tier's code and
    /// first kept period, then the minute `now` falls in.
    fn sweep_bounds(&self, now: u64) -> [i64; 5] {
        let first_kept =
            |tier: Tier| to_sql(first_kept_period(tier.period_seconds(&self.limits), now));
        [
            Tier::Fast.code(),
            first_kept(Tier::Fast),
            Tier::Background.code(),
            first_kept(Tier::Background),
            self.minute(now),
        ]
    }
}

/// A `cohort_slots` row past retention, given each tier's code and first
/// kept period as ?1 to ?4, and its complement.
const EXPIRED: &str = "((tier = ?1 AND period < ?2) OR (tier = ?3 AND period < ?4))";
const MEMBERSHIP_STATEMENTS_START: usize = 1;
const RECORDS_STATEMENT: usize = 3;
const KEPT: &str = "((tier = ?1 AND period >= ?2) OR (tier = ?3 AND period >= ?4))";

/// The sweep's statements, run in this order in one transaction: stamp
/// the memberships a file from before enrolment times holds without one;
/// erase the memberships of devices among the expired rows that have no
/// kept row; erase those that never wrote, once their enrolment minute is
/// past retention as a fast record of it would be (?2); erase the expired
/// rows. Each binds the first of [`CohortStore::sweep_bounds`] it uses.
fn sweep_statements() -> [String; 4] {
    [
        "UPDATE cohort_devices SET enrolled = ?5 WHERE enrolled IS NULL".to_string(),
        format!(
            "DELETE FROM cohort_devices
             WHERE (cohort, device) IN (SELECT cohort, device FROM cohort_slots WHERE {EXPIRED})
             AND NOT EXISTS (SELECT 1 FROM cohort_slots AS kept
                 WHERE kept.cohort = cohort_devices.cohort
                 AND kept.device = cohort_devices.device AND {KEPT})"
        ),
        "DELETE FROM cohort_devices WHERE enrolled < ?2
         AND NOT EXISTS (SELECT 1 FROM cohort_slots AS held
             WHERE held.cohort = cohort_devices.cohort
             AND held.device = cohort_devices.device)"
            .to_string(),
        format!("DELETE FROM cohort_slots WHERE {EXPIRED}"),
    ]
}
