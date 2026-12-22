//! A failed unpack is written to the error log file.

use navia_core::ffi::interface::DidComInterface;
use std::fs;
use tempfile::{NamedTempFile, TempDir};

#[test]
fn failed_unpack_is_logged_to_file() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.db");

    let interface = DidComInterface::new(db_path.to_str().unwrap().to_string());

    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap().to_string();
    interface.init_error_logging(log_path.clone()).unwrap();
    interface.set_error_logging_enabled(true).unwrap();

    let seed = vec![0u8; 32];
    futures::executor::block_on(async {
        interface
            .open(db_path.to_str().unwrap().to_string(), seed)
            .await
            .unwrap();
    });

    // Try to unpack an invalid message - this should error and log
    let result = futures::executor::block_on(async {
        interface
            .unpack("invalid json not a didcomm message".to_string())
            .await
    });

    assert!(result.is_err());

    let contents = fs::read_to_string(&log_path).unwrap();

    assert!(contents.contains("unpacking"));
}
