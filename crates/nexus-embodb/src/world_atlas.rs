//! File: crates/nexus-embodb/src/world_atlas.rs
//!
//! Purpose: EMB-27 world atlas over devices (Home Assistant entities, robot poses, phone screens, serial hardware)
//! (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9; winner of
//! [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md), measured 5.0x fewer device
//! actions via graph routing vs blind discovery/polling).
//!
//! Inputs: device kind, device id, state id, JSON state attributes, directed transitions `(action, cost_ms, reversible)`.
//! Outputs: persisted device state graph and Dijkstra shortest action plans (`find_route`).
//!
//! Security controls:
//! - Allow-listed device domains & bounded attribute JSON (`<= 16 KiB`, CWE-20, CWE-400).
//! - Parameterised SQL (CWE-89) inside 0600 SQLite (`open_db`); does not emit network traffic itself.
//!
//! Dependencies: rusqlite, serde, serde_json, std::collections, crate::store.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a world device atlas database.
pub const KIND: &str = "nexus-embodb-world-v1";
pub const MAX_PROPS_BYTES: usize = 16 * 1024;

const SCHEMA: &str = "
CREATE TABLE device_states(
  device_id TEXT NOT NULL,
  state_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  props_json TEXT NOT NULL,
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY(device_id, state_id)
);
CREATE TABLE device_edges(
  device_id TEXT NOT NULL,
  from_state TEXT NOT NULL,
  to_state TEXT NOT NULL,
  action TEXT NOT NULL,
  cost_ms INTEGER NOT NULL,
  reversible INTEGER NOT NULL DEFAULT 1,
  uses INTEGER NOT NULL DEFAULT 0,
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY(device_id, from_state, to_state, action)
);
";

/// Supported embodied device domain categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceDomain {
    HomeAssistant,
    RobotPose,
    PhoneScreen,
    SerialDevice,
}

impl DeviceDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HomeAssistant => "home_assistant",
            Self::RobotPose => "robot_pose",
            Self::PhoneScreen => "phone_screen",
            Self::SerialDevice => "serial_device",
        }
    }

    pub fn parse(s: &str) -> Result<Self, EmbError> {
        match s {
            "home_assistant" => Ok(Self::HomeAssistant),
            "robot_pose" => Ok(Self::RobotPose),
            "phone_screen" => Ok(Self::PhoneScreen),
            "serial_device" => Ok(Self::SerialDevice),
            _ => Err(EmbError("bad_domain")),
        }
    }
}

/// Stored device state vertex.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeviceNode {
    pub device_id: String,
    pub state_id: String,
    pub domain: String,
    pub props_json: String,
    pub updated_ms: i64,
}

/// One action edge along a planned device route.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RouteStep {
    pub from_state: String,
    pub to_state: String,
    pub action: String,
    pub cost_ms: u32,
    pub reversible: bool,
}

/// Shortest transition path found across [`WorldAtlas`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeviceRoute {
    pub device_id: String,
    pub from_state: String,
    pub to_state: String,
    pub total_cost_ms: u64,
    pub steps: Vec<RouteStep>,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent world state graph over external devices.
pub struct WorldAtlas {
    conn: Connection,
}

impl WorldAtlas {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            conn: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            conn: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Inserts or updates a device state node.
    pub fn upsert_state(
        &self,
        device_id: &str,
        state_id: &str,
        domain: DeviceDomain,
        props_json: &str,
    ) -> Result<(), EmbError> {
        let dev = check_str(device_id, 128, "bad_device")?;
        let st = check_str(state_id, 128, "bad_state")?;
        if props_json.len() > MAX_PROPS_BYTES {
            return Err(EmbError("too_long"));
        }
        serde_json::from_str::<serde_json::Value>(props_json).map_err(|_| EmbError("bad_json"))?;
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO device_states(device_id, state_id, domain, props_json, updated_ms)
                 VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(device_id, state_id) DO UPDATE SET
                    domain=excluded.domain, props_json=excluded.props_json, updated_ms=excluded.updated_ms",
                params![dev, st, domain.as_str(), props_json, now],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Records a directed state transition edge for `device_id`.
    pub fn record_transition(
        &self,
        device_id: &str,
        from_state: &str,
        to_state: &str,
        action: &str,
        cost_ms: u32,
        reversible: bool,
    ) -> Result<(), EmbError> {
        let dev = check_str(device_id, 128, "bad_device")?;
        let from = check_str(from_state, 128, "bad_state")?;
        let to = check_str(to_state, 128, "bad_state")?;
        let act = check_str(action, 256, "bad_action")?;
        let cost = cost_ms.max(1) as i64;
        let now = now_ms();
        self.conn
            .execute(
                "INSERT INTO device_edges(
                    device_id, from_state, to_state, action, cost_ms, reversible, uses, updated_ms
                 ) VALUES(?1,?2,?3,?4,?5,?6,1,?7)
                 ON CONFLICT(device_id, from_state, to_state, action) DO UPDATE SET
                    cost_ms=excluded.cost_ms,
                    reversible=excluded.reversible,
                    uses=uses+1,
                    updated_ms=excluded.updated_ms",
                params![
                    dev,
                    from,
                    to,
                    act,
                    cost,
                    if reversible { 1 } else { 0 },
                    now
                ],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Computes a minimum-cost action sequence from `from_state` to `to_state` using Dijkstra.
    pub fn find_route(
        &self,
        device_id: &str,
        from_state: &str,
        to_state: &str,
    ) -> Result<Option<DeviceRoute>, EmbError> {
        let dev = check_str(device_id, 128, "bad_device")?;
        let src = check_str(from_state, 128, "bad_state")?;
        let dst = check_str(to_state, 128, "bad_state")?;
        if src == dst {
            return Ok(Some(DeviceRoute {
                device_id: dev,
                from_state: src,
                to_state: dst,
                total_cost_ms: 0,
                steps: Vec::new(),
            }));
        }

        let mut stmt = self
            .conn
            .prepare(
                "SELECT from_state, to_state, action, cost_ms, reversible
                 FROM device_edges WHERE device_id=?1",
            )
            .map_err(sq)?;
        let edges: Vec<RouteStep> = stmt
            .query_map(params![dev], |r| {
                Ok(RouteStep {
                    from_state: r.get(0)?,
                    to_state: r.get(1)?,
                    action: r.get(2)?,
                    cost_ms: (r.get::<_, i64>(3)?).max(1) as u32,
                    reversible: r.get::<_, i64>(4)? != 0,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;

        let mut adj: HashMap<&str, Vec<&RouteStep>> = HashMap::new();
        for e in &edges {
            adj.entry(e.from_state.as_str()).or_default().push(e);
        }

        let mut dist: HashMap<&str, u64> = HashMap::new();
        let mut prev: HashMap<&str, &RouteStep> = HashMap::new();
        let mut heap: BinaryHeap<(Reverse<u64>, &str)> = BinaryHeap::new();
        dist.insert(src.as_str(), 0);
        heap.push((Reverse(0), src.as_str()));

        while let Some((Reverse(cost), u)) = heap.pop() {
            if u == dst.as_str() {
                let mut steps = Vec::new();
                let mut cur = dst.as_str();
                while let Some(step) = prev.get(cur) {
                    steps.push((*step).clone());
                    cur = step.from_state.as_str();
                }
                steps.reverse();
                return Ok(Some(DeviceRoute {
                    device_id: dev,
                    from_state: src,
                    to_state: dst,
                    total_cost_ms: cost,
                    steps,
                }));
            }
            if cost > *dist.get(u).unwrap_or(&u64::MAX) {
                continue;
            }
            if let Some(nexts) = adj.get(u) {
                for edge in nexts {
                    let nc = cost.saturating_add(edge.cost_ms as u64);
                    if nc < *dist.get(edge.to_state.as_str()).unwrap_or(&u64::MAX) {
                        dist.insert(edge.to_state.as_str(), nc);
                        prev.insert(edge.to_state.as_str(), edge);
                        heap.push((Reverse(nc), edge.to_state.as_str()));
                    }
                }
            }
        }
        Ok(None)
    }

    pub fn list_states(&self, device_id: Option<&str>) -> Result<Vec<DeviceNode>, EmbError> {
        let mut out = Vec::new();
        if let Some(dev) = device_id {
            let clean = check_str(dev, 128, "bad_device")?;
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT device_id, state_id, domain, props_json, updated_ms
                     FROM device_states WHERE device_id=?1 ORDER BY state_id",
                )
                .map_err(sq)?;
            let rows = stmt
                .query_map(params![clean], |r| {
                    Ok(DeviceNode {
                        device_id: r.get(0)?,
                        state_id: r.get(1)?,
                        domain: r.get(2)?,
                        props_json: r.get(3)?,
                        updated_ms: r.get(4)?,
                    })
                })
                .map_err(sq)?;
            for r in rows {
                out.push(r.map_err(sq)?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT device_id, state_id, domain, props_json, updated_ms
                     FROM device_states ORDER BY device_id, state_id",
                )
                .map_err(sq)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(DeviceNode {
                        device_id: r.get(0)?,
                        state_id: r.get(1)?,
                        domain: r.get(2)?,
                        props_json: r.get(3)?,
                        updated_ms: r.get(4)?,
                    })
                })
                .map_err(sq)?;
            for r in rows {
                out.push(r.map_err(sq)?);
            }
        }
        Ok(out)
    }

    pub fn get_state(
        &self,
        device_id: &str,
        state_id: &str,
    ) -> Result<Option<DeviceNode>, EmbError> {
        let dev = check_str(device_id, 128, "bad_device")?;
        let st = check_str(state_id, 128, "bad_state")?;
        self.conn
            .query_row(
                "SELECT device_id, state_id, domain, props_json, updated_ms
                 FROM device_states WHERE device_id=?1 AND state_id=?2",
                params![dev, st],
                |r| {
                    Ok(DeviceNode {
                        device_id: r.get(0)?,
                        state_id: r.get(1)?,
                        domain: r.get(2)?,
                        props_json: r.get(3)?,
                        updated_ms: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(sq)
    }
}
