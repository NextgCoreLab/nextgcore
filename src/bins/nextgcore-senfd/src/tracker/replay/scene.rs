//! A mirror of the gNB's S2b scene source (nextgsim#469 S2b), for one
//! drone. The gNB never sees the UE's true position: it sees the RLS
//! heartbeat's position, to the millimetre per axis (nextgcore#2582).
//!
//! - Each heartbeat delivers one Echo at its time, with that position.
//! - **Velocity** is `Δposition / Δt` from the latest Echo at least 500 ms
//!   older than the newest, else from the oldest kept. One Echo alone gives no
//!   velocity, so its detections carry no Doppler.
//! - **At a report's time `tMs`,** the scene point is the last Echo's
//!   position moved on at that velocity to `tMs`.
//! - **A source with no Echo for 3 s is dropped:** the scene is empty.

use std::collections::VecDeque;

use super::stage::ScenePoint;
use crate::tracker::linalg::V3;

/// The Echoes a source keeps for its velocity.
pub const VELOCITY_WINDOW: usize = 5;
/// The least time between the two Echoes that make a velocity, if one that
/// old is kept, ms.
pub const MIN_VELOCITY_SPAN_MS: u64 = 500;
/// A source with no Echo for this long is dropped, ms.
pub const SOURCE_TIMEOUT_MS: u64 = 3_000;

/// The UE's heartbeat position: each axis to the millimetre.
pub fn sim_coord(p: &V3) -> V3 {
    p.map(|v| (v * 1000.0).round() / 1000.0)
}

#[derive(Debug, Clone, Default)]
pub struct EchoSource {
    echoes: VecDeque<(u64, V3)>,
    /// The velocity the last heartbeat carried, if it carried one.
    carried: Option<V3>,
}

impl EchoSource {
    /// A heartbeat that carries the UE's velocity (nextgsim#825).
    pub fn echo_moving(&mut self, t_ms: u64, position: V3, velocity: V3) {
        self.echo(t_ms, position);
        self.carried = Some(velocity);
    }

    /// A heartbeat that carries the position only.
    pub fn echo(&mut self, t_ms: u64, position: V3) {
        self.carried = None;
        self.echoes.push_back((t_ms, position));
        while self.echoes.len() > VELOCITY_WINDOW {
            self.echoes.pop_front();
        }
    }

    /// The velocity, m/s: the carried one, else the one over the window
    /// (`None` with fewer than two Echoes).
    pub fn velocity(&self) -> Option<V3> {
        if self.carried.is_some() {
            return self.carried;
        }
        let &(t1, p1) = self.echoes.back()?;
        let &(t0, p0) = self
            .echoes
            .iter()
            .rev()
            .find(|(t, _)| t1.saturating_sub(*t) >= MIN_VELOCITY_SPAN_MS)
            .or(self.echoes.front())?;
        if t1 <= t0 {
            return None;
        }
        let dt = (t1 - t0) as f64 / 1000.0;
        Some([
            (p1[0] - p0[0]) / dt,
            (p1[1] - p0[1]) / dt,
            (p1[2] - p0[2]) / dt,
        ])
    }

    /// The scene at `t_ms`: the one moved-on point, or nothing when there is
    /// no Echo yet or the source timed out.
    pub fn scene_at(&self, t_ms: u64) -> Vec<ScenePoint> {
        let Some(&(t_last, p)) = self.echoes.back() else {
            return Vec::new();
        };
        if t_ms.saturating_sub(t_last) > SOURCE_TIMEOUT_MS {
            return Vec::new();
        }
        let velocity = self.velocity();
        let position = match velocity {
            Some(v) => {
                let dt = (t_ms as f64 - t_last as f64) / 1000.0;
                [p[0] + v[0] * dt, p[1] + v[1] * dt, p[2] + v[2] * dt]
            }
            None => p,
        };
        vec![ScenePoint { position, velocity }]
    }
}
