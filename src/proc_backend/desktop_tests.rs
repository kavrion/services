use super::*;
use kernel_core::KernelError;
use kernel_core::sync::SpinLock;

static TEST_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn task_name_table_roundtrips_and_rejects_nul() {
    let _guard = TEST_LOCK.lock();
    assert_eq!(task_comm(31337), None);
    assert_eq!(set_task_comm(31337, b"worker"), Ok(()));
    assert_eq!(task_comm(31337), Some(b"worker".to_vec()));
    assert_eq!(
        set_task_comm(31337, b"abc\0def"),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(task_comm(31337), Some(b"worker".to_vec()));
}

#[test]
fn task_name_is_bounded_by_the_neutral_capacity() {
    let _guard = TEST_LOCK.lock();
    let long = [b'x'; TASK_NAME_MAX + 8];
    set_task_comm(31338, &long).unwrap();
    assert_eq!(task_comm(31338), Some([b'x'; TASK_NAME_MAX].to_vec()));
}

#[test]
fn heap_stats_hook_is_optional_and_installed() {
    fn stats() -> (u64, u64) {
        (4096, 1024)
    }
    let previous = heap_stats();
    set_heap_stats_hook(stats);
    assert_eq!(heap_stats(), (4096, 1024));
    let _ = previous;
}
