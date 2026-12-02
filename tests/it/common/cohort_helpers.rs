// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared arrange steps of the cohort expiry tests: stores, devices,
//! writes, a settable relay clock, and what the store's files hold.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use vauchi_relay::cohort::{CohortLimits, CohortStore, DeviceKey, Refused, SizeClass, Tier};
use vauchi_relay::maintenance;
use vauchi_relay::ohttp_gateway::UnixClock;

pub const START: u64 = 1_800_000_000;
pub const COHORT: u32 = 3;
pub const DAY: u64 = 86_400;

pub fn limits() -> CohortLimits {
    CohortLimits::alpha()
}

pub fn device(index: usize) -> DeviceKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
    DeviceKey::from_bytes(bytes)
}

pub fn end_of_period(tier: Tier, now: u64) -> u64 {
    let length = tier.period_seconds(&limits());
    now - now % length + length
}

pub fn write(store: &CohortStore, tier: Tier, class: SizeClass, slot: u16, byte: u8, now: u64) {
    store
        .write(
            COHORT,
            &device(0),
            tier,
            class,
            slot,
            &vec![byte; class.record_bytes()],
            now,
        )
        .expect("stored");
}

/// What a copy of the store's file holds, as anyone who takes it reads it.
pub fn records_on_disk(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .expect("store file")
        .query_row("SELECT COUNT(*) FROM cohort_slots", [], |row| row.get(0))
        .expect("count")
}

pub fn file_store(dir: &tempfile::TempDir) -> (Arc<CohortStore>, std::path::PathBuf) {
    let path = dir.path().join("cohorts.sqlite3");
    let store = CohortStore::open(&path, limits()).expect("file store");
    store
        .register(COHORT, &device(0), START)
        .expect("registered");
    (Arc::new(store), path)
}

pub fn settable_clock(at: u64) -> (Arc<AtomicU64>, UnixClock) {
    let now = Arc::new(AtomicU64::new(at));
    let reading = now.clone();
    (now, Arc::new(move || reading.load(Ordering::SeqCst)))
}

/// Past one interval of the sweep, so that its run at the interval has
/// happened whichever of the two timers fires first.
pub async fn after_the_next_sweep() {
    tokio::time::sleep(maintenance::COHORT_SWEEP_INTERVAL + Duration::from_secs(1)).await;
}

/// The files in `dir` (the store's file and whatever SQLite leaves beside
/// it) that hold `needle` anywhere in their bytes.
pub fn files_holding(dir: &Path, needle: &[u8]) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("store directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| {
            std::fs::read(path)
                .expect("store file")
                .windows(needle.len())
                .any(|window| window == needle)
        })
        .map(|path| path.display().to_string())
        .collect()
}

/// A device key whose bytes are recognisable in the store's files.
pub fn marked_device() -> DeviceKey {
    DeviceKey::from_bytes([0x5A; 32])
}

pub fn write_as(
    store: &CohortStore,
    who: &DeviceKey,
    tier: Tier,
    byte: u8,
    now: u64,
) -> Result<vauchi_relay::cohort::Written, Refused> {
    store.write(
        COHORT,
        who,
        tier,
        SizeClass::Notice,
        0,
        &vec![byte; SizeClass::Notice.record_bytes()],
        now,
    )
}

pub fn members_on_disk(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .expect("store file")
        .query_row("SELECT COUNT(*) FROM cohort_devices", [], |row| row.get(0))
        .expect("count")
}

/// A store holding only the marked device, enrolled at `at`.
pub fn enrolled_store(dir: &tempfile::TempDir, at: u64) -> (Arc<CohortStore>, std::path::PathBuf) {
    let path = dir.path().join("cohorts.sqlite3");
    let store = CohortStore::open(&path, limits()).expect("file store");
    store
        .register(COHORT, &marked_device(), at)
        .expect("registered");
    (Arc::new(store), path)
}

/// The store keeps the minute of enrolment, the fast period of the relay
/// clock, which SQLite writes as a 32-bit big-endian integer.
pub fn enrolment_bytes(at: u64) -> [u8; 4] {
    u32::try_from(at / Tier::Fast.period_seconds(&limits()))
        .expect("a 32-bit period")
        .to_be_bytes()
}

pub const ENROLLED: u64 = START + 4_321;
