//! Export and clear of the error log through the FFI interface.

use navia_core::ffi::interface::DidComInterface;
use serde_json::Value;
use tempfile::NamedTempFile;

#[test]
fn a_cleared_log_exports_an_empty_array_whether_or_not_logging_is_on() {
    let interface = DidComInterface::new("unused".to_string());
    let file = NamedTempFile::new().unwrap();
    interface
        .init_error_logging(file.path().to_str().unwrap().to_string())
        .unwrap();

    for enabled in [true, false] {
        interface.set_error_logging_enabled(enabled).unwrap();
        interface.clear_error_logs().unwrap();

        let exported: Vec<Value> =
            serde_json::from_str(&interface.export_error_logs().unwrap()).unwrap();
        assert!(exported.is_empty());
    }
}
