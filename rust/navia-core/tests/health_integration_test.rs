//! Integration tests for health check functionality

use navia_core::ffi::interface::DidComInterface;
use tempfile::TempDir;

#[test]
fn a_store_is_unhealthy_until_opened_then_reports_healthy() {
    use futures::executor::block_on;

    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir
        .path()
        .join("test.db")
        .to_string_lossy()
        .to_string();

    let interface = DidComInterface::new(db_path.clone());

    assert!(!block_on(interface.is_healthy()));

    let seed = vec![0u8; 32];
    block_on(interface.open(db_path.clone(), seed)).unwrap();

    assert!(block_on(interface.is_healthy()));

    let health_json = block_on(interface.check_health()).unwrap();
    let health: serde_json::Value = serde_json::from_str(&health_json).unwrap();

    // Verify the structure
    assert_eq!(health["status"], "Healthy");
    assert!(health["components"].is_array());

    let components = health["components"].as_array().unwrap();
    assert!(components.len() >= 2); // Storage, Cryptography

    for component in components {
        let name = component["name"].as_str().unwrap();
        let status = &component["status"];

        println!("Component {name}: {status:?}");

        // All should be healthy or degraded (rate limiter might be degraded)
        assert!(status == "Healthy" || status.as_object().unwrap().contains_key("Degraded"));
    }

    println!(
        "Health check JSON: {}",
        serde_json::to_string_pretty(&health).unwrap()
    );
}

#[test]
fn the_detailed_health_check_before_open_is_an_error() {
    use futures::executor::block_on;

    let interface = DidComInterface::new("unused_path".to_string());

    assert!(!block_on(interface.is_healthy()));

    // Detailed check should return an error
    let result = block_on(interface.check_health());
    assert!(result.is_err());

    if let Err(e) = result {
        println!("Expected error: {e:?}");
    }
}
