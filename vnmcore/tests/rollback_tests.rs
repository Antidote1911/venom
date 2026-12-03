//! Anti-rollback state file: locked updates, corrupt file is an error.
//! Own test binary: it points VENOM_CONFIG_DIR at a temporary directory.

use vnmcore::error::VnmError;
use vnmcore::rollback::RollbackState;

#[test]
fn rollback_state_file() {
    let dir = std::env::temp_dir().join(format!("vnm_rb_cfg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::env::set_var("VENOM_CONFIG_DIR", &dir);
    assert_eq!(vnmcore::paths::config_dir(), dir);

    // Missing file: empty state.
    assert_eq!(RollbackState::load().unwrap().last_generation(&[0; 16]), None);

    // Concurrent updates of different containers, each from a state loaded
    // before the others wrote: no entry is lost.
    let threads: Vec<_> = (0..16u8).map(|i| std::thread::spawn(move || {
        let mut st = RollbackState::load().unwrap();
        for g in 1..=5 { st.update(&[i; 16], g).unwrap(); }
    })).collect();
    for t in threads { t.join().unwrap(); }
    let st = RollbackState::load().unwrap();
    for i in 0..16u8 { assert_eq!(st.last_generation(&[i; 16]), Some(5)); }
    let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
    assert!(leftovers.is_empty());

    // Corrupt file: an error, not a silent reset.
    std::fs::write(dir.join("rollback.json"), b"{ not json").unwrap();
    assert!(matches!(RollbackState::load(), Err(VnmError::RollbackStateUnreadable(_))));

    std::fs::remove_dir_all(&dir).ok();
}
