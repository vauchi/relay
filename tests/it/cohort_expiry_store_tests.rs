// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the cohort sweep leaves in the store's files and logs, and how it
//! reaches the rows it erases (vauchi/private#1480).

use vauchi_relay::cohort::{CohortStore, DeviceKey, RETENTION_SECONDS, SizeClass, Tier};
use vauchi_relay::maintenance;

use crate::common::cohort_helpers::{
    COHORT, DAY, ENROLLED, START, device, end_of_period, file_store, files_holding, limits,
    marked_device, members_on_disk, write,
};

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
