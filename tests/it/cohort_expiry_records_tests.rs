// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cohort records leave the relay's store once they are past the 120
//! days the read path keeps them (ADR-081, proposed; vauchi/private#1480),
//! by the sweep `main` runs, on the relay's own clock.

use std::sync::atomic::Ordering;
use vauchi_relay::cohort::{CohortStore, RETENTION_SECONDS, Refused, SizeClass, Tier};
use vauchi_relay::maintenance;

use crate::common::cohort_helpers::{
    COHORT, DAY, START, after_the_next_sweep, device, end_of_period, file_store, limits,
    records_on_disk, settable_clock, write,
};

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
