// =============================================================================
// File: crates/nexus-swarm/tests/manager_kill.rs
// Purpose: The kill switch stops a running swarm manager (peer swarm plan SWM-9): no adverts, no fetches, the
//          endpoint closes, and a new manager refuses to start until the switch is released. Kept in its own test
//          binary because the kill switch is process-wide.
// Inputs:  loopback UDP only.
// Security controls exercised: SWM-D3 / SWM-SR-7 (kill switch), NIST SC-24 (fail in a known safe state).
// =============================================================================

use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
use nexus_swarm::settings::{kill, SwarmSettings, CONSENT_VERSION};

fn cfg(tag: &str) -> ManagerConfig {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: false,
        ..Default::default()
    };
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let mut c = ManagerConfig::new(
        s,
        id,
        std::env::temp_dir().join(format!("nexus_mgr_kill_{tag}_{}", std::process::id())),
    );
    c.bind = "127.0.0.1:0".parse().unwrap();
    c.lan = None;
    c.lab = true;
    c
}

#[tokio::test]
async fn kill_stops_the_manager_and_blocks_a_restart() {
    let a = SwarmManager::start(cfg("a")).await.unwrap();
    let b = SwarmManager::start(cfg("b")).await.unwrap();
    assert!(a.advert().is_some());
    let addr = a.endpoint().local_addr().unwrap();
    let key = hex::decode(a.endpoint().node_id())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(b.endpoint().connect(addr, key).await.is_ok());
    kill::engage();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(a.advert().is_none(), "no advert under the kill switch");
    assert!(!a.status().running);
    assert_eq!(
        b.fetch(
            [1; 32],
            &std::env::temp_dir(),
            vec!["x".into()],
            Duration::from_millis(300)
        )
        .await
        .unwrap_err(),
        ManagerError::Killed
    );
    assert!(
        b.endpoint().connect(addr, key).await.is_err(),
        "the endpoint stops under the kill switch"
    );
    assert_eq!(
        SwarmManager::start(cfg("c")).await.unwrap_err(),
        ManagerError::Killed
    );
    kill::release();
    assert!(SwarmManager::start(cfg("d")).await.is_ok());
}
