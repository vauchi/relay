// SPDX-FileCopyrightText: 2026 Mattia Egloff <mattia.egloff@pm.me>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cohort memberships leave the relay's store with their device's last
//! record, or, for a device that never wrote, once its enrolment is past
//! retention (vauchi/private#1480).

use std::sync::atomic::Ordering;
use vauchi_relay::cohort::{CohortStore, RETENTION_SECONDS, Refused, SizeClass, Tier};
use vauchi_relay::maintenance;

use crate::common::cohort_helpers::{
    COHORT, DAY, ENROLLED, START, after_the_next_sweep, device, end_of_period, enrolled_store,
    enrolment_bytes, file_store, files_holding, limits, marked_device, members_on_disk,
    settable_clock, write, write_as,
};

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
// SPDX-License-Identifier: AGPL-3.0-or-later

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
