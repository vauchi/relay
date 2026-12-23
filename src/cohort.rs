// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mailbox cohorts, the relay's half (ADR-081, proposed;
//! vauchi/private#1281): each device writes a fixed number of slots in
//! each period, and a period's records are published as one batch when
//! the period ends, which every member downloads whole, in fixed-size
//! chunks.
//!
//! An executable specification, served over OHTTP by `cohort_api` only
//! when `RELAY_COHORT_STORE` names a store; its figures are the design's
//! current defaults where ADR-081 leaves a question open
//! (question 1, the background rhythm; 4, how a device is known; 12, the
//! quota per tier). A device is an opaque key here, whatever question 4
//! decides it is.

use std::path::Path;

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};

mod sweep;

/// ADR-029's window, which ADR-081 keeps.
pub const RETENTION_SECONDS: u64 = 120 * 86_400;
/// A multiple of both record sizes, so that a chunk holds whole records;
/// about 63 KiB until the OHTTP relay's spike measures what suits it.
pub const CHUNK_BYTES: usize = 576 * 112;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeClass {
    Notice,
    Content,
}

impl SizeClass {
    pub fn record_bytes(self) -> usize {
        match self {
            Self::Notice => 96,
            Self::Content => 576,
        }
    }

    fn code(self) -> i64 {
        match self {
            Self::Notice => 0,
            Self::Content => 1,
        }
    }
}

/// The fast tier's one-minute ticks while an app is open, and the
/// background sessions' longer periods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Fast,
    Background,
}

impl Tier {
    pub fn period_seconds(self, limits: &CohortLimits) -> u64 {
        match self {
            Self::Fast => limits.fast_period_seconds,
            Self::Background => limits.background_period_seconds,
        }
    }

    fn code(self) -> i64 {
        match self {
            Self::Fast => 0,
            Self::Background => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CohortLimits {
    pub devices: usize,
    pub fast_period_seconds: u64,
    pub background_period_seconds: u64,
    fast_slots: [u16; 2],
    background_slots: [u16; 2],
}

impl CohortLimits {
    /// Alpha and beta (owner, 2026-11-18 to 2026-11-22): one cohort of at
    /// most 330 devices; a one-minute tick of 40 notice and 2 content
    /// slots; a background session of 80 notice and 5 content slots, as
    /// the notice core writes them (protocol section 8). The background
    /// period waits on question 1.
    pub fn alpha() -> Self {
        Self {
            devices: 330,
            fast_period_seconds: 60,
            background_period_seconds: 4 * 3_600,
            fast_slots: [40, 2],
            background_slots: [80, 5],
        }
    }

    pub fn slots(&self, tier: Tier, class: SizeClass) -> u16 {
        let per_class = match tier {
            Tier::Fast => self.fast_slots,
            Tier::Background => self.background_slots,
        };
        match class {
            SizeClass::Notice => per_class[0],
            SizeClass::Content => per_class[1],
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DeviceKey([u8; 32]);

impl DeviceKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Stored,
    /// The same bytes again: acknowledged, not counted.
    Again,
    /// Legacy response from a relay that replaced a record before the
    /// next-period write rule; current writes never produce it.
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    WrongSize,
    NotInCohort,
    CohortFull,
    NoSuchSlot,
    SlotUsed,
    NotPublished,
    Expired,
    NoSuchChunk,
    Unavailable,
}

impl From<rusqlite::Error> for Refused {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

/// What one sweep erased.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Erased {
    pub records: usize,
    pub memberships: usize,
}

/// A published batch: one cohort's records of one size class written in
/// one period of one tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub cohort: u32,
    pub tier: Tier,
    pub class: SizeClass,
    pub period: u64,
    pub records: usize,
    pub chunks: usize,
    /// The next period to read, including the current empty period when no
    /// later period has records of this class.
    pub next_non_empty: Option<u64>,
}

pub struct CohortStore {
    connection: Mutex<Connection>,
    limits: CohortLimits,
}

impl CohortStore {
    pub fn open(path: &Path, limits: CohortLimits) -> rusqlite::Result<Self> {
        Self::with(Connection::open(path)?, limits)
    }

    pub fn in_memory(limits: CohortLimits) -> rusqlite::Result<Self> {
        Self::with(Connection::open_in_memory()?, limits)
    }

    fn with(connection: Connection, limits: CohortLimits) -> rusqlite::Result<Self> {
        // An erased record is overwritten, not only unlinked: a copy of the
        // file taken after expiry must not hold write history past retention.
        // It covers what is erased from now on, not pages a file freed before
        // it was set: no store is deployed and e2e runs `memory`, so no file
        // is cleaned up, and the first deployment starts from a new file.
        // The two indexes let the sweep reach expired rows and their devices
        // without reading every record under the store's lock.
        connection.execute_batch(
            "PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS cohort_devices (
                 cohort INTEGER NOT NULL, device BLOB NOT NULL, enrolled INTEGER,
                 PRIMARY KEY (cohort, device));
             CREATE TABLE IF NOT EXISTS cohort_slots (
                 cohort INTEGER NOT NULL, tier INTEGER NOT NULL,
                 class INTEGER NOT NULL, period INTEGER NOT NULL,
                 device BLOB NOT NULL, slot INTEGER NOT NULL,
                 record BLOB NOT NULL, replaced INTEGER NOT NULL,
                 PRIMARY KEY (cohort, tier, class, period, device, slot));
             CREATE INDEX IF NOT EXISTS cohort_slots_by_age
                 ON cohort_slots (tier, period, cohort, device);
             CREATE INDEX IF NOT EXISTS cohort_slots_by_device
                 ON cohort_slots (cohort, device, tier, period);",
        )?;
        // A file from before enrolment times gains the column with its rows
        // kept; their NULL is stamped by the next sweep (`sweep::sweep_statements`).
        let enrolled: i64 = connection.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('cohort_devices') WHERE name = 'enrolled'",
            [],
            |row| row.get(0),
        )?;
        if enrolled == 0 {
            connection.execute_batch("ALTER TABLE cohort_devices ADD COLUMN enrolled INTEGER")?;
        }
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS cohort_devices_by_enrolled
                 ON cohort_devices (enrolled);",
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
            limits,
        })
    }

    pub fn period_seconds(&self, tier: Tier) -> u64 {
        tier.period_seconds(&self.limits)
    }

    /// Enrols `device` in `cohort` at `now` on the relay's clock. Enrolling
    /// again costs nothing and keeps the first time, so that enrolling
    /// alone cannot hold a membership past retention.
    pub fn register(&self, cohort: u32, device: &DeviceKey, now: u64) -> Result<(), Refused> {
        let connection = self.connection.lock();
        if member(&connection, cohort, device)? {
            return Ok(());
        }
        let members: i64 = connection.query_row(
            "SELECT COUNT(*) FROM cohort_devices WHERE cohort = ?1",
            params![cohort],
            |row| row.get(0),
        )?;
        if usize::try_from(members).unwrap_or(usize::MAX) >= self.limits.devices {
            return Err(Refused::CohortFull);
        }
        connection.execute(
            "INSERT INTO cohort_devices (cohort, device, enrolled) VALUES (?1, ?2, ?3)",
            params![cohort, device.0.as_slice(), self.minute(now)],
        )?;
        Ok(())
    }

    /// Writes `record` into the first free period at `now` or the next one,
    /// preserving records already acknowledged instead of replacing them.
    #[allow(clippy::too_many_arguments)]
    pub fn write(
        &self,
        cohort: u32,
        device: &DeviceKey,
        tier: Tier,
        class: SizeClass,
        slot: u16,
        record: &[u8],
        now: u64,
    ) -> Result<Written, Refused> {
        if record.len() != class.record_bytes() {
            return Err(Refused::WrongSize);
        }
        if slot >= self.limits.slots(tier, class) {
            return Err(Refused::NoSuchSlot);
        }
        let connection = self.connection.lock();
        if !member(&connection, cohort, device)? {
            return Err(Refused::NotInCohort);
        }
        let already_written = connection
            .query_row(
                "SELECT 1 FROM cohort_slots WHERE cohort = ?1 AND tier = ?2 AND class = ?3
                 AND device = ?4 AND slot = ?5 AND record = ?6 LIMIT 1",
                params![
                    cohort,
                    tier.code(),
                    class.code(),
                    device.0.as_slice(),
                    slot,
                    record
                ],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some();
        if already_written {
            return Ok(Written::Again);
        }
        let first_period = now / tier.period_seconds(&self.limits);
        for offset in 0..=1 {
            let Some(period) = first_period.checked_add(offset) else {
                return Err(Refused::SlotUsed);
            };
            let period = to_sql(period);
            let key = params![
                cohort,
                tier.code(),
                class.code(),
                period,
                device.0.as_slice(),
                slot
            ];
            let held: Option<(Vec<u8>, bool)> = connection
                .query_row(
                    "SELECT record, replaced FROM cohort_slots WHERE cohort = ?1 AND tier = ?2
                     AND class = ?3 AND period = ?4 AND device = ?5 AND slot = ?6",
                    key,
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            match held {
                None => {
                    connection.execute(
                        "INSERT INTO cohort_slots VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
                        params![
                            cohort,
                            tier.code(),
                            class.code(),
                            period,
                            device.0.as_slice(),
                            slot,
                            record
                        ],
                    )?;
                    return Ok(Written::Stored);
                }
                Some((held, _)) if held == record => return Ok(Written::Again),
                Some((_, true)) => return Err(Refused::SlotUsed),
                // The next period has no distinct key once the signed
                // SQLite index reaches its limit.
                Some((_, false)) if offset == 1 => return Err(Refused::SlotUsed),
                Some((_, false)) => {}
            }
        }
        unreachable!()
    }

    /// The batch of the period that holds `at`, once that period has ended.
    pub fn batch(
        &self,
        cohort: u32,
        tier: Tier,
        class: SizeClass,
        at: u64,
        now: u64,
    ) -> Result<Batch, Refused> {
        let length = tier.period_seconds(&self.limits);
        let period = at / length;
        let connection = self.connection.lock();
        self.published(period, length, now)?;
        let records = records_in(&connection, cohort, tier, class, period)?;
        let next_non_empty = if records == 0 {
            let next = connection
                .query_row(
                    "SELECT MIN(period) FROM cohort_slots WHERE cohort = ?1 AND tier = ?2
                     AND class = ?3 AND period > ?4 AND period < ?5",
                    params![
                        cohort,
                        tier.code(),
                        class.code(),
                        to_sql(period),
                        to_sql(now / length)
                    ],
                    |row| row.get::<_, Option<i64>>(0),
                )?
                .and_then(|next| u64::try_from(next).ok());
            if next.is_some() {
                next
            } else {
                let current = now / length;
                (records_in(&connection, cohort, tier, class, current)? == 0).then_some(current)
            }
        } else {
            None
        };
        Ok(Batch {
            cohort,
            tier,
            class,
            period,
            records,
            chunks: (records * class.record_bytes()).div_ceil(CHUNK_BYTES),
            next_non_empty,
        })
    }

    /// Chunk `index` of `batch`, zero-padded to `CHUNK_BYTES`. Records are
    /// in the order of their bytes, which says nothing of who wrote them
    /// or when.
    pub fn chunk(&self, batch: &Batch, index: usize, now: u64) -> Result<Vec<u8>, Refused> {
        let connection = self.connection.lock();
        self.published(batch.period, batch.tier.period_seconds(&self.limits), now)?;
        if index >= batch.chunks {
            return Err(Refused::NoSuchChunk);
        }
        // A published batch loses records only to expiry, which takes them
        // all: fewer than `batch` counted means a sweep ran since, whatever
        // clock this read was given, and padding would pass them off as empty.
        if records_in(
            &connection,
            batch.cohort,
            batch.tier,
            batch.class,
            batch.period,
        )? < batch.records
        {
            return Err(Refused::Expired);
        }
        let per_chunk = CHUNK_BYTES / batch.class.record_bytes();
        let mut statement = connection.prepare(
            "SELECT record FROM cohort_slots WHERE cohort = ?1 AND tier = ?2 AND class = ?3
             AND period = ?4 ORDER BY record LIMIT ?5 OFFSET ?6",
        )?;
        let rows = statement.query_map(
            params![
                batch.cohort,
                batch.tier.code(),
                batch.class.code(),
                to_sql(batch.period),
                to_sql(per_chunk as u64),
                to_sql((index * per_chunk) as u64)
            ],
            |row| row.get::<_, Vec<u8>>(0),
        )?;
        let mut bytes = Vec::with_capacity(CHUNK_BYTES);
        for record in rows {
            bytes.extend(record?);
        }
        bytes.resize(CHUNK_BYTES, 0);
        Ok(bytes)
    }

    /// The fast-tier period that holds `now`: an enrolment is kept as long
    /// as a record written in that minute would be.
    fn minute(&self, now: u64) -> i64 {
        to_sql(now / Tier::Fast.period_seconds(&self.limits))
    }

    fn published(&self, period: u64, length: u64, now: u64) -> Result<(), Refused> {
        let end = period.saturating_add(1).saturating_mul(length);
        if now < end {
            return Err(Refused::NotPublished);
        }
        if period < first_kept_period(length, now) {
            return Err(Refused::Expired);
        }
        Ok(())
    }
}

fn records_in(
    connection: &Connection,
    cohort: u32,
    tier: Tier,
    class: SizeClass,
    period: u64,
) -> rusqlite::Result<usize> {
    let records: i64 = connection.query_row(
        "SELECT COUNT(*) FROM cohort_slots WHERE cohort = ?1 AND tier = ?2 AND class = ?3
         AND period = ?4",
        params![cohort, tier.code(), class.code(), to_sql(period)],
        |row| row.get(0),
    )?;
    Ok(usize::try_from(records).unwrap_or(0))
}

fn member(connection: &Connection, cohort: u32, device: &DeviceKey) -> rusqlite::Result<bool> {
    connection
        .query_row(
            "SELECT 1 FROM cohort_devices WHERE cohort = ?1 AND device = ?2",
            params![cohort, device.0.as_slice()],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
}

/// The oldest period of `length` seconds still kept at `now`, the one
/// boundary of both the read refusal and the erasure. Period p ends at
/// (p + 1) * length, so it has been over for 120 days once
/// p < floor((now - 120 days) / length). Capped at `i64::MAX`, where
/// `to_sql` stores every later period, so that the sweep's `period < ?`
/// and the read's comparison agree there too.
fn first_kept_period(length: u64, now: u64) -> u64 {
    (now.saturating_sub(RETENTION_SECONDS) / length).min(i64::MAX.unsigned_abs())
}

fn to_sql(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}
