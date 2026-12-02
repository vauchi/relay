// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cohort batches leave the relay's store once they are past the 120 days
//! the read path keeps them (ADR-081, proposed; vauchi/private#1480), by
//! the sweep `main` runs, on the relay's own clock.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vauchi_relay::cohort::{
    CohortLimits, CohortStore, DeviceKey, RETENTION_SECONDS, Refused, SizeClass, Tier,
};
use vauchi_relay::maintenance;
use vauchi_relay::ohttp_gateway::UnixClock;

const START: u64 = 1_800_000_000;
const COHORT: u32 = 3;
const DAY: u64 = 86_400;

fn limits() -> CohortLimits {
    CohortLimits::alpha()
}

fn device(index: usize) -> DeviceKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
    DeviceKey::from_bytes(bytes)
}

fn end_of_period(tier: Tier, now: u64) -> u64 {
    let length = tier.period_seconds(&limits());
    now - now % length + length
}

fn write(store: &CohortStore, tier: Tier, class: SizeClass, slot: u16, byte: u8, now: u64) {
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
fn records_on_disk(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .expect("store file")
        .query_row("SELECT COUNT(*) FROM cohort_slots", [], |row| row.get(0))
        .expect("count")
}

fn file_store(dir: &tempfile::TempDir) -> (Arc<CohortStore>, std::path::PathBuf) {
    let path = dir.path().join("cohorts.sqlite3");
    let store = CohortStore::open(&path, limits()).expect("file store");
    store
        .register(COHORT, &device(0), START)
        .expect("registered");
    (Arc::new(store), path)
}

fn settable_clock(at: u64) -> (Arc<AtomicU64>, UnixClock) {
    let now = Arc::new(AtomicU64::new(at));
    let reading = now.clone();
    (now, Arc::new(move || reading.load(Ordering::SeqCst)))
}

/// Past one interval of the sweep, so that its run at the interval has
/// happened whichever of the two timers fires first.
async fn after_the_next_sweep() {
    tokio::time::sleep(maintenance::COHORT_SWEEP_INTERVAL + Duration::from_secs(1)).await;
}

// @internal
#[tokio::test(start_paused = true)]
async fn the_cohort_sweep_main_runs_erases_a_batch_once_the_relay_clock_passes_retention() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xA1, START);
    let end = end_of_period(Tier::Fast, START);
    let (clock, unix_clock) = settable_clock(end);

    let task = tokio::spawn(maintenance::expire_cohorts(store.clone(), unix_clock));
    tokio::task::yield_now().await;
    let at_start = records_on_disk(&path);

    clock.store(end + RETENTION_SECONDS - 1, Ordering::SeqCst);
    after_the_next_sweep().await;
    let on_the_last_day = records_on_disk(&path);
    let read_on_the_last_day = store.batch(
        COHORT,
        Tier::Fast,
        SizeClass::Notice,
        START,
        end + RETENTION_SECONDS - 1,
    );

    clock.store(end + RETENTION_SECONDS, Ordering::SeqCst);
    after_the_next_sweep().await;
    let past_retention = records_on_disk(&path);
    task.abort();

    assert_eq!(at_start, 1);
    assert_eq!(on_the_last_day, 1, "the read path still serves it");
    assert_eq!(read_on_the_last_day.map(|batch| batch.records), Ok(1));
    assert_eq!(
        past_retention, 0,
        "the expired period's records stay on disk"
    );
}

/// A relay restarted after an outage sweeps its backlog at once, as the
/// blob sweep does (vauchi/private#691).
// @internal
#[tokio::test(start_paused = true)]
async fn the_cohort_sweep_runs_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    write(&store, Tier::Background, SizeClass::Content, 0, 0xB1, START);
    let (_clock, unix_clock) =
        settable_clock(end_of_period(Tier::Background, START) + RETENTION_SECONDS);

    let task = tokio::spawn(maintenance::expire_cohorts(store, unix_clock));
    tokio::task::yield_now().await;
    let after_startup = records_on_disk(&path);
    task.abort();

    assert_eq!(after_startup, 0);
}

/// The sweep and the read refusal draw one boundary: at every second
/// around it, for each tier, a batch the read path serves keeps its
/// records through a sweep, and one it refuses as expired loses them.
// @internal
#[test]
fn the_sweep_erases_exactly_what_the_read_path_refuses_as_expired() {
    for tier in [Tier::Fast, Tier::Background] {
        let dir = tempfile::tempdir().unwrap();
        let (store, path) = file_store(&dir);
        write(&store, tier, SizeClass::Notice, 0, 0xC1, START);
        let boundary = end_of_period(tier, START) + RETENTION_SECONDS;

        for now in boundary - 3..=boundary + 3 {
            let read = store.batch(COHORT, tier, SizeClass::Notice, START, now);
            maintenance::sweep_cohorts(&store, now);
            let held = records_on_disk(&path);
            match read {
                Ok(batch) => {
                    assert_eq!(batch.records, 1, "{tier:?} at {now}");
                    assert_eq!(held, 1, "{tier:?}: served at {now}, then erased");
                    assert_eq!(
                        store.batch(COHORT, tier, SizeClass::Notice, START, now),
                        Ok(batch),
                        "{tier:?}: the sweep changed what a read at {now} returns"
                    );
                }
                Err(refused) => {
                    assert_eq!(refused, Refused::Expired, "{tier:?} at {now}");
                    assert_eq!(held, 0, "{tier:?}: refused at {now}, still held");
                }
            }
        }
    }
}

/// The e2e clock jumps months ahead in one set: the sweep then erases
/// what is past retention, keeps what a read still serves, and the store
/// goes on taking writes and reads.
// @internal
#[test]
fn a_clock_jump_far_ahead_erases_only_what_is_past_retention() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xD1, START);
    let later = START + 10 * DAY;
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xD2, later);
    let jumped = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;

    let erased = maintenance::sweep_cohorts(&store, jumped);

    assert_eq!(erased, 1);
    assert_eq!(records_on_disk(&path), 1);
    assert_eq!(
        store
            .batch(COHORT, Tier::Fast, SizeClass::Notice, later, jumped)
            .map(|batch| batch.records),
        Ok(1)
    );
    write(&store, Tier::Fast, SizeClass::Notice, 1, 0xD3, jumped);
    assert_eq!(
        records_on_disk(&path),
        2,
        "the store takes writes after a sweep"
    );
}

// @internal
#[test]
fn a_sweep_at_the_end_of_time_erases_everything_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xE1, START);
    write(&store, Tier::Background, SizeClass::Content, 0, 0xE2, START);

    let erased = maintenance::sweep_cohorts(&store, u64::MAX);

    assert_eq!(erased, 2);
    assert_eq!(records_on_disk(&path), 0);
}

// @internal
#[test]
fn a_sweep_of_an_empty_store_erases_nothing() {
    let store = CohortStore::in_memory(limits()).expect("in-memory store");

    assert_eq!(maintenance::sweep_cohorts(&store, 0), 0);
    assert_eq!(maintenance::sweep_cohorts(&store, START), 0);
    assert_eq!(maintenance::sweep_cohorts(&store, u64::MAX), 0);
}

/// A full cohort, every device writing every slot of a one-minute tick,
/// on the in-memory store `RELAY_COHORT_STORE=memory` runs: the sweep
/// erases the whole period and nothing of the next.
// @internal
#[test]
fn a_full_cohort_period_is_erased_whole_from_the_in_memory_store() {
    let limits = limits();
    let store = CohortStore::in_memory(limits.clone()).expect("in-memory store");
    let mut written = 0;
    for index in 0..limits.devices {
        let who = device(index);
        store
            .register(COHORT, &who, START)
            .expect("room in the cohort");
        for class in [SizeClass::Notice, SizeClass::Content] {
            for slot in 0..limits.slots(Tier::Fast, class) {
                store
                    .write(
                        COHORT,
                        &who,
                        Tier::Fast,
                        class,
                        slot,
                        &vec![0xF1; class.record_bytes()],
                        START,
                    )
                    .expect("within quota");
                written += 1;
            }
        }
    }
    assert_eq!(
        store.register(COHORT, &device(limits.devices), START),
        Err(Refused::CohortFull)
    );
    let next = end_of_period(Tier::Fast, START);
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xF2, next);
    let boundary = next + RETENTION_SECONDS;

    let erased = maintenance::sweep_cohorts(&store, boundary);

    assert_eq!(erased, written);
    assert_eq!(
        store
            .batch(COHORT, Tier::Fast, SizeClass::Notice, next, boundary)
            .map(|batch| batch.records),
        Ok(1)
    );
}

/// The files in `dir` (the store's file and whatever SQLite leaves beside
/// it) that hold `needle` anywhere in their bytes.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<String> {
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

/// A taken host reads the store's files, not its tables: an erased
/// record's bytes are overwritten, in the database file and in any file
/// SQLite keeps beside it, while a kept record's stay.
// @internal
#[test]
fn an_erased_record_leaves_no_bytes_in_the_store_files() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _path) = file_store(&dir);
    let erased = vec![0xA7; SizeClass::Notice.record_bytes()];
    let kept = vec![0xA8; SizeClass::Notice.record_bytes()];
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xA7, START);
    let later = START + 10 * DAY;
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xA8, later);
    let before = files_holding(dir.path(), &erased);

    maintenance::sweep_cohorts(&store, end_of_period(Tier::Fast, START) + RETENTION_SECONDS);
    drop(store);

    assert!(!before.is_empty(), "the record is on disk before the sweep");
    assert_eq!(files_holding(dir.path(), &erased), Vec::<String>::new());
    assert!(!files_holding(dir.path(), &kept).is_empty());
}

/// A device key whose bytes are recognisable in the store's files.
fn marked_device() -> DeviceKey {
    DeviceKey::from_bytes([0x5A; 32])
}

fn write_as(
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

fn members_on_disk(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .expect("store file")
        .query_row("SELECT COUNT(*) FROM cohort_devices", [], |row| row.get(0))
        .expect("count")
}

/// Maintainer decision (2026-12-02): a membership goes when the device's
/// last record expires. One record still inside retention, in either
/// tier, keeps it.
// @internal
#[test]
fn a_membership_is_kept_while_any_of_its_records_is_inside_retention() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    let who = marked_device();
    store.register(COHORT, &who, START).expect("registered");
    write_as(&store, &who, Tier::Fast, 0x61, START).expect("stored");
    let later = START + 10 * DAY;
    write_as(&store, &who, Tier::Background, 0x62, later).expect("stored");
    let boundary = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;

    assert_eq!(maintenance::sweep_cohorts(&store, boundary), 1);

    assert_eq!(
        members_on_disk(&path),
        1,
        "the marked one; device 0 enrolled at START and never wrote"
    );
    assert_eq!(
        write_as(&store, &who, Tier::Fast, 0x63, boundary),
        Ok(vauchi_relay::cohort::Written::Stored)
    );
}

// @internal
#[test]
fn a_membership_goes_with_the_last_record_of_its_device() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = file_store(&dir);
    let who = marked_device();
    store.register(COHORT, &who, START).expect("registered");
    write_as(&store, &who, Tier::Fast, 0x71, START).expect("stored");
    let later = START + 10 * DAY;
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0x72, later);
    let boundary = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;

    maintenance::sweep_cohorts(&store, boundary - 1);
    let on_the_last_day = members_on_disk(&path);
    maintenance::sweep_cohorts(&store, boundary);
    let past_retention = members_on_disk(&path);
    let write_after = write_as(&store, &who, Tier::Fast, 0x73, boundary);
    drop(store);

    assert_eq!(on_the_last_day, 2);
    assert_eq!(
        past_retention, 1,
        "device 0 still has a record inside retention"
    );
    assert_eq!(write_after, Err(Refused::NotInCohort));
    assert_eq!(
        files_holding(dir.path(), &[0x5A; 32]),
        Vec::<String>::new(),
        "the device key outlives its last record on disk"
    );
}

// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: GPL-3.0-or-later

/// A store holding only the marked device, enrolled at `at`.
fn enrolled_store(dir: &tempfile::TempDir, at: u64) -> (Arc<CohortStore>, std::path::PathBuf) {
    let path = dir.path().join("cohorts.sqlite3");
    let store = CohortStore::open(&path, limits()).expect("file store");
    store
        .register(COHORT, &marked_device(), at)
        .expect("registered");
    (Arc::new(store), path)
}

/// The store keeps the minute of enrolment, the fast period of the relay
/// clock, which SQLite writes as a 32-bit big-endian integer.
fn enrolment_bytes(at: u64) -> [u8; 4] {
    u32::try_from(at / Tier::Fast.period_seconds(&limits()))
        .expect("a 32-bit period")
        .to_be_bytes()
}

const ENROLLED: u64 = START + 4_321;

/// Maintainer decision (2026-12-02): a membership keeps its enrolment
/// time, and a device that enrolled and never wrote goes once that time
/// is past retention, where a record written in the same minute would
/// go. Driven by the sweep `main` runs, on the relay's clock.
// @internal
#[tokio::test(start_paused = true)]
async fn a_device_that_enrolled_and_never_wrote_goes_once_its_enrolment_is_past_retention() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = enrolled_store(&dir, ENROLLED);
    let boundary = end_of_period(Tier::Fast, ENROLLED) + RETENTION_SECONDS;
    let stamp_on_disk = !files_holding(dir.path(), &enrolment_bytes(ENROLLED)).is_empty();
    let (clock, unix_clock) = settable_clock(boundary - 1);

    let task = tokio::spawn(maintenance::expire_cohorts(store.clone(), unix_clock));
    tokio::task::yield_now().await;
    let on_the_last_second = members_on_disk(&path);
    clock.store(boundary, Ordering::SeqCst);
    after_the_next_sweep().await;
    let past_retention = members_on_disk(&path);
    task.abort();

    assert!(stamp_on_disk, "the enrolment time is stored");
    assert_eq!(on_the_last_second, 1);
    assert_eq!(past_retention, 0);
    assert_eq!(
        files_holding(dir.path(), &enrolment_bytes(ENROLLED)),
        Vec::<String>::new(),
        "the enrolment time outlives its membership on disk"
    );
    assert_eq!(files_holding(dir.path(), &[0x5A; 32]), Vec::<String>::new());
}

/// A repeat enrolment is free and keeps the first time, so registering
/// alone cannot hold a membership past retention without writing.
// @internal
#[test]
fn enrolling_again_does_not_move_the_enrolment_time() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = enrolled_store(&dir, ENROLLED);
    let boundary = end_of_period(Tier::Fast, ENROLLED) + RETENTION_SECONDS;

    assert_eq!(
        store.register(COHORT, &marked_device(), boundary - 10),
        Ok(())
    );
    maintenance::sweep_cohorts(&store, boundary);

    assert_eq!(members_on_disk(&path), 0);
}

/// Erased for want of writes, a device enrols again as a new one would,
/// writes, and is then kept by its record.
// @internal
#[test]
fn a_device_erased_for_never_writing_enrols_again_and_writes() {
    let dir = tempfile::tempdir().unwrap();
    let (store, path) = enrolled_store(&dir, ENROLLED);
    let boundary = end_of_period(Tier::Fast, ENROLLED) + RETENTION_SECONDS;
    maintenance::sweep_cohorts(&store, boundary);
    let who = marked_device();
    let refused = write_as(&store, &who, Tier::Fast, 0x51, boundary);

    assert_eq!(store.register(COHORT, &who, boundary), Ok(()));
    let written = write_as(&store, &who, Tier::Fast, 0x52, boundary);
    maintenance::sweep_cohorts(&store, boundary + DAY);

    assert_eq!(refused, Err(Refused::NotInCohort));
    assert_eq!(written, Ok(vauchi_relay::cohort::Written::Stored));
    assert_eq!(members_on_disk(&path), 1);
}

/// A file written before memberships kept a time opens with its rows,
/// and an old row is not erased at once: the first sweep after the open
/// takes its clock as the row's enrolment time.
// @internal
#[test]
fn a_store_file_from_before_enrolment_times_keeps_its_members_for_a_full_retention() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cohorts.sqlite3");
    let old = rusqlite::Connection::open(&path).expect("old file");
    old.execute_batch(
        "CREATE TABLE cohort_devices (
             cohort INTEGER NOT NULL, device BLOB NOT NULL,
             PRIMARY KEY (cohort, device));
         CREATE TABLE cohort_slots (
             cohort INTEGER NOT NULL, tier INTEGER NOT NULL,
             class INTEGER NOT NULL, period INTEGER NOT NULL,
             device BLOB NOT NULL, slot INTEGER NOT NULL,
             record BLOB NOT NULL, replaced INTEGER NOT NULL,
             PRIMARY KEY (cohort, tier, class, period, device, slot));",
    )
    .expect("old schema");
    old.execute(
        "INSERT INTO cohort_devices (cohort, device) VALUES (?1, ?2)",
        rusqlite::params![COHORT, [0x5Au8; 32].as_slice()],
    )
    .expect("old member");
    drop(old);
    let store = CohortStore::open(&path, limits()).expect("opens the old file");
    let opened = START + 365 * DAY;
    let boundary = end_of_period(Tier::Fast, opened) + RETENTION_SECONDS;

    maintenance::sweep_cohorts(&store, opened);
    let after_the_first_sweep = members_on_disk(&path);
    maintenance::sweep_cohorts(&store, boundary - 1);
    let on_the_last_second = members_on_disk(&path);
    maintenance::sweep_cohorts(&store, boundary);

    assert_eq!(after_the_first_sweep, 1);
    assert_eq!(on_the_last_second, 1);
    assert_eq!(members_on_disk(&path), 0);
    drop(store);
    assert!(CohortStore::open(&path, limits()).is_ok(), "opens again");
}

/// What an operator reads of a sweep is made from its two counts alone:
/// the function is given nothing else, and says nothing of an empty sweep.
// @internal
#[test]
fn the_sweep_log_line_is_made_of_its_counts_alone() {
    let line: fn(usize, usize) -> Option<String> = maintenance::cohort_sweep_log;

    assert_eq!(line(0, 0), None);
    assert_eq!(
        line(3, 1).as_deref(),
        Some("Cleaned up 3 expired cohort records and 1 expired cohort memberships")
    );
    assert!(line(0, 2).is_some());
    assert!(line(2, 0).is_some());
}

/// A sweep of a store marked with a distinctive cohort, key and enrolment
/// time: its log line's only numbers are what it erased.
// @internal
#[test]
fn the_sweep_log_line_of_a_marked_store_names_no_cohort_key_or_time() {
    let marked_cohort: u32 = 987_654_321;
    let store = CohortStore::in_memory(limits()).expect("in-memory store");
    let who = marked_device();
    store
        .register(marked_cohort, &who, ENROLLED)
        .expect("registered");
    store
        .write(
            marked_cohort,
            &who,
            Tier::Fast,
            SizeClass::Notice,
            0,
            &vec![0x5A; SizeClass::Notice.record_bytes()],
            ENROLLED,
        )
        .expect("stored");
    store
        .register(COHORT, &device(0), ENROLLED)
        .expect("registered");
    let boundary = end_of_period(Tier::Fast, ENROLLED) + RETENTION_SECONDS;

    let erased = store.expire(boundary).expect("swept");
    let line = maintenance::cohort_sweep_log(erased.records, erased.memberships).expect("a line");

    assert_eq!((erased.records, erased.memberships), (1, 2));
    let numbers: Vec<&str> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .collect();
    assert_eq!(numbers, vec!["1", "2"], "{line}");
    assert!(
        line.chars().all(|c| c.is_ascii_alphanumeric() || c == ' '),
        "{line}"
    );
}

/// Core enrols before every round of writes, so a device back after its
/// records expired enrols again as a new one would, and the places an
/// expired cohort held go back to it.
// @internal
#[test]
fn a_returning_device_enrols_again_and_an_expired_cohort_has_its_places_back() {
    let limits = limits();
    let store = CohortStore::in_memory(limits.clone()).expect("in-memory store");
    for index in 0..limits.devices {
        store.register(COHORT, &device(index), START).expect("room");
        write_as(&store, &device(index), Tier::Fast, 0x91, START).expect("stored");
    }
    assert_eq!(
        store.register(COHORT, &marked_device(), START),
        Err(Refused::CohortFull)
    );
    let boundary = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;

    maintenance::sweep_cohorts(&store, boundary);

    assert_eq!(store.register(COHORT, &marked_device(), boundary), Ok(()));
    assert_eq!(
        write_as(&store, &device(0), Tier::Fast, 0x92, boundary),
        Err(Refused::NotInCohort)
    );
    assert_eq!(store.register(COHORT, &device(0), boundary), Ok(()));
    assert_eq!(
        write_as(&store, &device(0), Tier::Fast, 0x92, boundary),
        Ok(vauchi_relay::cohort::Written::Stored)
    );
    let published = end_of_period(Tier::Fast, boundary);
    assert_eq!(
        store
            .batch(COHORT, Tier::Fast, SizeClass::Notice, boundary, published)
            .map(|batch| batch.records),
        Ok(1)
    );
}

/// A `Batch` held across a sweep (a chunk request that read its clock
/// before the sweep ran) must not turn into zero-filled chunks: the chunk
/// is the record or a refusal, never silent padding.
// @internal
#[test]
fn a_chunk_of_a_batch_whose_records_were_erased_is_refused_as_expired() {
    let store = CohortStore::in_memory(limits()).expect("in-memory store");
    store
        .register(COHORT, &device(0), START)
        .expect("registered");
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xA1, START);
    let end = end_of_period(Tier::Fast, START);
    let batch = store
        .batch(
            COHORT,
            Tier::Fast,
            SizeClass::Notice,
            START,
            end + RETENTION_SECONDS - 1,
        )
        .expect("served on its last second");

    maintenance::sweep_cohorts(&store, end + RETENTION_SECONDS);
    let chunk = store.chunk(&batch, 0, end + RETENTION_SECONDS - 1);

    assert_eq!(
        chunk.map(|bytes| bytes[..4].to_vec()),
        Err(Refused::Expired)
    );
}

/// A write and a sweep racing on a device whose only record expires: the
/// write either lands with the membership kept, or is refused and leaves
/// nothing; never a record whose device has lost its membership.
// @internal
#[test]
fn a_write_racing_the_sweep_never_leaves_a_record_without_its_membership() {
    let boundary = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;
    let who = marked_device();
    for _ in 0..200 {
        let store = CohortStore::in_memory(limits()).expect("in-memory store");
        store.register(COHORT, &who, START).expect("registered");
        write_as(&store, &who, Tier::Fast, 0xB1, START).expect("stored");
        let start = std::sync::Barrier::new(2);

        let written = std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                maintenance::sweep_cohorts(&store, boundary);
            });
            let writer = scope.spawn(|| {
                start.wait();
                write_as(&store, &who, Tier::Fast, 0xB2, boundary)
            });
            writer.join().expect("writer")
        });
        maintenance::sweep_cohorts(&store, boundary);

        let held = store
            .batch(
                COHORT,
                Tier::Fast,
                SizeClass::Notice,
                boundary,
                end_of_period(Tier::Fast, boundary),
            )
            .map(|batch| batch.records);
        let still_member = store.write(
            COHORT,
            &who,
            Tier::Fast,
            SizeClass::Notice,
            1,
            &vec![0xB3; SizeClass::Notice.record_bytes()],
            boundary,
        );
        match written {
            Ok(_) => {
                assert_eq!(held, Ok(1));
                assert_eq!(still_member, Ok(vauchi_relay::cohort::Written::Stored));
            }
            Err(refused) => {
                assert_eq!(refused, Refused::NotInCohort);
                assert_eq!(held, Ok(0));
                assert_eq!(still_member, Err(Refused::NotInCohort));
            }
        }
    }
}

/// The sweep runs under the store's one lock, so it must reach the
/// expired rows and their devices through indexes, not by reading every
/// record the store holds; a schema edit that drops an index fails here.
// @internal
#[test]
fn the_sweep_reaches_expired_rows_without_scanning_the_records() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _path) = file_store(&dir);
    let boundary = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;

    let plans = store.sweep_plan(boundary).expect("query plans");

    assert!(!plans.is_empty());
    for plan in &plans {
        assert!(
            plan.iter().all(|step| !step.starts_with("SCAN ")),
            "{plan:?}"
        );
    }
}

/// A store full of expired rows still answers an unexpired cohort's
/// batch and chunks exactly, before the sweep and after it.
// @internal
#[test]
fn an_unexpired_cohort_reads_right_among_many_expired_rows() {
    let limits = limits();
    let store = CohortStore::in_memory(limits.clone()).expect("in-memory store");
    for index in 0..limits.devices {
        store.register(COHORT, &device(index), START).expect("room");
        for slot in 0..limits.slots(Tier::Fast, SizeClass::Notice) {
            store
                .write(
                    COHORT,
                    &device(index),
                    Tier::Fast,
                    SizeClass::Notice,
                    slot,
                    &vec![0xC1; SizeClass::Notice.record_bytes()],
                    START,
                )
                .expect("within quota");
        }
    }
    let other = COHORT + 1;
    let later = START + 10 * DAY;
    let mut kept = Vec::new();
    for byte in [0xD3u8, 0xD1, 0xD2] {
        let who = DeviceKey::from_bytes([byte; 32]);
        store.register(other, &who, START).expect("room");
        let record = vec![byte; SizeClass::Notice.record_bytes()];
        store
            .write(
                other,
                &who,
                Tier::Fast,
                SizeClass::Notice,
                0,
                &record,
                later,
            )
            .expect("stored");
        kept.push(record);
    }
    kept.sort();
    let boundary = end_of_period(Tier::Fast, START) + RETENTION_SECONDS;
    let read = |store: &CohortStore| {
        let batch = store
            .batch(other, Tier::Fast, SizeClass::Notice, later, boundary)
            .expect("served");
        let chunk = store.chunk(&batch, 0, boundary).expect("a chunk");
        let records: Vec<Vec<u8>> = chunk
            .chunks(SizeClass::Notice.record_bytes())
            .take(batch.records)
            .map(<[u8]>::to_vec)
            .collect();
        (batch.records, batch.chunks, records)
    };

    let before = read(&store);
    maintenance::sweep_cohorts(&store, boundary);
    let after = read(&store);

    assert_eq!(before, (3, 1, kept.clone()));
    assert_eq!(after, (3, 1, kept));
}

/// Periods are stored as SQLite integers, which top out at `i64::MAX`:
/// with one-second periods at the end of `u64` time, the read path and
/// the sweep must still draw the same line. No real clock reaches it.
// @internal
#[test]
fn the_sweep_and_the_read_agree_on_a_period_at_the_sqlite_integer_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cohorts.sqlite3");
    let mut one_second = limits();
    one_second.fast_period_seconds = 1;
    let store = CohortStore::open(&path, one_second).expect("file store");
    store
        .register(COHORT, &device(0), START)
        .expect("registered");
    let at = i64::MAX as u64;
    write(&store, Tier::Fast, SizeClass::Notice, 0, 0xE7, at);

    let read = store.batch(COHORT, Tier::Fast, SizeClass::Notice, at, u64::MAX);
    maintenance::sweep_cohorts(&store, u64::MAX);
    let held = records_on_disk(&path);

    match read {
        Ok(batch) => assert_eq!((batch.records, held), (1, 1), "served, so kept"),
        Err(refused) => assert_eq!((refused, held), (Refused::Expired, 0), "refused, so erased"),
    }
}
