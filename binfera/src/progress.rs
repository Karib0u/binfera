//! Coarse progress through the long phases of an analysis, for front ends that show it.
//!
//! Nothing is reported unless a front end installs a [`Hook`] (the CLI does with `--progress`);
//! without one, [`report`] and [`Counter::tick`] cost an atomic load. Reports carry a phase name
//! and, where the phase walks a known list, how far along that list it is. Phases are:
//!
//! - `recover`: code recovery, before any function is listed (no count);
//! - `decompiler`: building the decompiler session over the recovered program (no count);
//! - `extract`: capability feature extraction, per function;
//! - `match`: capability rule matching, per function.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// Receives `(phase, done, total)`. A total of zero means the phase has no count.
pub type Hook = fn(&str, usize, usize);

static HOOK: OnceLock<Hook> = OnceLock::new();

/// Installs the process's progress hook. Only the first call takes effect.
pub fn set_hook(hook: Hook) {
    let _ = HOOK.set(hook);
}

/// Reports that `phase` is at `done` of `total` (zero total: started, no count).
pub fn report(phase: &str, done: usize, total: usize) {
    if let Some(hook) = HOOK.get() {
        hook(phase, done, total);
    }
}

/// Counts items through a phase, from any thread.
pub struct Counter {
    phase: &'static str,
    total: usize,
    done: AtomicUsize,
}

impl Counter {
    /// Starts `phase` over `total` items and reports it at zero.
    pub fn start(phase: &'static str, total: usize) -> Counter {
        report(phase, 0, total);
        Counter {
            phase,
            total,
            done: AtomicUsize::new(0),
        }
    }

    /// One more item finished.
    pub fn tick(&self) {
        if HOOK.get().is_some() {
            let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
            report(self.phase, done, self.total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static SEEN: Mutex<Vec<(String, usize, usize)>> = Mutex::new(Vec::new());

    fn record(phase: &str, done: usize, total: usize) {
        SEEN.lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((phase.into(), done, total));
    }

    #[test]
    fn counter_reports_each_item_once_a_hook_is_set() {
        set_hook(record);
        let counter = Counter::start("match", 2);
        counter.tick();
        counter.tick();
        report("recover", 0, 0);
        let seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
        let tail: Vec<_> = seen.iter().rev().take(4).rev().cloned().collect();
        assert_eq!(
            tail,
            vec![
                ("match".into(), 0, 2),
                ("match".into(), 1, 2),
                ("match".into(), 2, 2),
                ("recover".into(), 0, 0),
            ]
        );
    }
}
