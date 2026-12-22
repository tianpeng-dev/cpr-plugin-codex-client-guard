//! Aggregates only. Raw client headers never enter this store.
use crate::state_store::{AuditAction, AuditEvent, now_ms, state_get, state_put};
use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{STATE_DELETE, StateDeleteRequest, StateDeleteResult},
    client::{HostClient, SessionError},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Mutex as Sync};
use tokio::sync::Mutex;
pub(crate) const NAMES: [&str; 10] = [
    "desktop",
    "cli",
    "ide",
    "remote",
    "sdk",
    "custom_allowlist",
    "unknown",
    "exec",
    "app_server",
    "mcp",
];
const NS: &str = "insights5";
const KEY: &str = "current";
const MINUTE: u64 = 60_000;
// Keep v0.3/v0.4 counters intact. Three new counters per client begin at 45.
const WIDTH: usize = 75;
type Counts = [u64; WIDTH];
fn add(to: &mut Counts, from: &Counts) {
    for (n, v) in to.iter_mut().zip(from) {
        *n = n.saturating_add(*v);
    }
}
fn since(now: u64) -> u64 {
    (now / MINUTE).saturating_sub(1439)
}
fn details(data: Counts) -> Value {
    let mut total = [0u64; 4];
    let mut rows = BTreeMap::new();
    for (name, row) in NAMES.iter().zip(data.as_chunks::<4>().0) {
        for (n, v) in total.iter_mut().zip(row) {
            *n = n.saturating_add(*v);
        }
        rows.insert(*name, row);
    }
    let by_client: BTreeMap<_, _> = NAMES.iter().zip(data[45..].as_chunks::<3>().0).collect();
    let [a, d, b, r] = total;
    json!({"totalChecked":a.saturating_add(b).saturating_add(d),"totalAllowed":a,"totalDryRun":d,"totalBlocked":b,"review":r,"clients":rows,"fingerprints":{"byClient":by_client,"samples":data[40],"matched":data[41],"codex":data[42],"session":data[43],"thread":data[44]}})
}
fn index(category: &str) -> usize {
    NAMES.iter().position(|&v| v == category).unwrap_or(6)
}
pub fn review(e: &AuditEvent) -> bool {
    matches!(index(&e.category), 0..=4 | 7..=9)
        || (e.category == "unknown"
            && [&e.user_agent[..], e.originator.as_deref().unwrap_or("")]
                .iter()
                .any(|s| {
                    let s = s.trim().to_ascii_lowercase();
                    [
                        "codex desktop",
                        "codex_desktop",
                        "codex_cli",
                        "codex-cli",
                        "codex-tui",
                        "codex_vscode",
                        "codex_chatgpt_",
                        "codex-app-server",
                        "codex_mcp_server",
                        "codex_exec",
                        "codex_sdk_ts",
                        "codex_python_sdk",
                    ]
                    .iter()
                    .any(|p| s.starts_with(p))
                }))
}
#[derive(Clone)]
struct Series {
    start: u64,
    last: u64,
    total: Counts,
    minutes: BTreeMap<u64, Counts>,
}
impl Default for Series {
    fn default() -> Self {
        Self {
            start: 0,
            last: 0,
            total: [0; WIDTH],
            minutes: BTreeMap::new(),
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Checkpoint {
    start: u64,
    last: u64,
    total: Vec<u64>,
    minutes: Vec<Vec<u64>>,
}
impl Series {
    fn record(&mut self, ms: u64, category: &str, action: Option<AuditAction>, check: bool) {
        let off = index(category) * 4;
        let i = off
            + match action {
                None => 0,
                Some(AuditAction::DryRun) => 1,
                Some(AuditAction::Blocked) => 2,
            };
        self.last = self.last.max(ms);
        let key = ms / MINUTE;
        while self
            .minutes
            .first_key_value()
            .is_some_and(|(&k, _)| k < since(ms))
        {
            self.minutes.pop_first();
        }
        let bucket = self.minutes.entry(key).or_insert([0; WIDTH]);
        for row in [&mut self.total, bucket] {
            row[i] += 1;
            if check {
                row[off + 3] += 1;
            }
        }
    }
    fn combined(&self, new: &Self, ms: u64) -> Self {
        let mut combined = Self {
            start: if self.start == 0 {
                new.start
            } else {
                self.start
            },
            last: self.last.max(new.last),
            total: self.total,
            ..Default::default()
        };
        add(&mut combined.total, &new.total);
        for (k, row) in self
            .minutes
            .range(since(ms)..=ms / MINUTE)
            .chain(new.minutes.range(since(ms)..=ms / MINUTE))
        {
            add(combined.minutes.entry(*k).or_insert([0; WIDTH]), row);
        }
        combined
    }
    fn day(&self) -> Counts {
        let mut sum = [0; WIDTH];
        for row in self.minutes.values() {
            add(&mut sum, row);
        }
        sum
    }
    fn packed(&self) -> Checkpoint {
        Checkpoint {
            start: self.start,
            last: self.last,
            total: self.total.to_vec(),
            minutes: self
                .minutes
                .iter()
                .map(|(k, row)| {
                    // Two presence masks followed by nonzero counters in index order.
                    let mut v = vec![*k, 0, 0];
                    for (i, &value) in row.iter().enumerate() {
                        if value > 0 {
                            v[1 + i / 40] |= 1 << (i % 40);
                            v.push(value)
                        }
                    }
                    v
                })
                .collect(),
        }
    }
}
impl TryFrom<Checkpoint> for Series {
    type Error = PluginFault;
    fn try_from(p: Checkpoint) -> Result<Self, PluginFault> {
        let len = p.total.len();
        if !matches!(len, 28 | 45 | WIDTH) {
            return Err(invalid());
        }
        let mut data = Self {
            start: p.start,
            last: p.last,
            ..Default::default()
        };
        data.total[..len].copy_from_slice(&p.total);
        for v in p.minutes {
            let mut row = [0; WIDTH];
            if len == WIDTH {
                if v.len() < 3 || v[1] >> 40 != 0 || v[2] >> 35 != 0 {
                    return Err(invalid());
                }
                let mut values = v[3..].iter();
                for (i, n) in row.iter_mut().enumerate() {
                    if v[1 + i / 40] & (1 << (i % 40)) != 0 {
                        *n = *values.next().ok_or_else(invalid)?;
                    }
                }
                if values.next().is_some() {
                    return Err(invalid());
                }
            } else if v.len() == len + 1 {
                row[..len].copy_from_slice(&v[1..])
            } else {
                return Err(invalid());
            }
            if data.minutes.insert(v[0], row).is_some() {
                return Err(invalid());
            }
        }
        Ok(data)
    }
}
impl Default for Archive {
    fn default() -> Self {
        Self {
            previous: None,
            version: None,
            saved: [0; WIDTH],
            paused: false,
            next: 0,
        }
    }
}
struct Archive {
    previous: Option<Series>,
    version: Option<u64>,
    saved: Counts,
    paused: bool,
    next: u64,
}
fn invalid() -> PluginFault {
    PluginFault::new(ErrorCode::Fault, "分类统计读写异常")
}
impl Archive {
    async fn load(&mut self, host: &HostClient) -> Result<(), PluginFault> {
        if self.previous.is_some() {
            return Ok(());
        }
        let mut previous = Series::default();
        let record = state_get(host, NS, KEY).await?.record;
        self.version = record.as_ref().map(|r| r.version);
        let record = if record.is_none() {
            match state_get(host, "insights4", KEY).await?.record {
                Some(r) => Some(r),
                None => state_get(host, "insights", KEY).await?.record,
            }
        } else {
            record
        };
        if let Some(r) = record {
            previous = serde_json::from_value::<Checkpoint>(r.value)
                .map_err(|_| invalid())?
                .try_into()?;
        }
        self.previous = Some(previous);
        Ok(())
    }
    async fn save(
        &mut self,
        host: &HostClient,
        all: &Series,
        current: Counts,
    ) -> Result<(), PluginFault> {
        if self.paused || self.saved == current {
            return Ok(());
        }
        let value = serde_json::to_value(all.packed()).map_err(|_| invalid())?;
        let reply = state_put(host, NS, KEY, value, self.version).await?;
        self.version = Some(reply.version);
        self.saved = current;
        Ok(())
    }
    async fn remove(&mut self, host: &HostClient) -> Result<(), PluginFault> {
        self.load(host).await?;
        Self::delete(host, NS, self.version).await
    }
    async fn delete(host: &HostClient, ns: &str, version: Option<u64>) -> Result<(), PluginFault> {
        if let Some(expected_version) = version {
            let req = StateDeleteRequest {
                namespace: ns.into(),
                key: KEY.into(),
                expected_version,
            };
            let reply = host
                .call(
                    STATE_DELETE,
                    serde_json::to_value(req).map_err(|_| invalid())?,
                    Vec::new(),
                )
                .await
                .map_err(SessionError::into_plugin_fault)?;
            let res: StateDeleteResult =
                serde_json::from_value(reply.result).map_err(|_| invalid())?;
            if !res.deleted {
                return Err(invalid());
            }
        }
        Ok(())
    }
}
pub struct Insights {
    boot: u64,
    current: Sync<Series>,
    archive: Mutex<Archive>,
}
impl Default for Insights {
    fn default() -> Self {
        let boot = now_ms();
        Self {
            boot,
            current: Sync::new(Series {
                start: boot,
                ..Default::default()
            }),
            archive: Mutex::default(),
        }
    }
}
impl Insights {
    fn current(&self) -> std::sync::MutexGuard<'_, Series> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn fingerprint(
        &self,
        fp: crate::detector::Fingerprint,
        matched: bool,
        category: &str,
        extra: bool,
    ) {
        let mut current = self.current();
        let minute = now_ms() / MINUTE;
        for (i, hit) in [true, matched, extra].into_iter().enumerate() {
            if hit {
                let slot = 45 + index(category) * 3 + i;
                current.total[slot] += 1;
                current.minutes.entry(minute).or_insert([0; WIDTH])[slot] += 1;
            }
        }
        for (i, hit) in [true, matched, fp.codex, fp.session, fp.thread]
            .into_iter()
            .enumerate()
        {
            if hit {
                current.total[40 + i] += 1;
                current.minutes.entry(minute).or_insert([0; WIDTH])[40 + i] += 1;
            }
        }
    }
    pub fn record(&self, category: &str, action: Option<AuditAction>, check: bool) {
        self.current().record(now_ms(), category, action, check);
    }
    // Only checkpoint on terminal observations or management reads, never in the scheduler.
    pub async fn checkpoint(&self, host: &HostClient) {
        let Ok(mut a) = self.archive.try_lock() else {
            return;
        };
        let ms = now_ms();
        if a.paused || ms < a.next {
            return;
        }
        a.next = ms + 30_000;
        let _ = tokio::time::timeout(std::time::Duration::from_millis(60), async {
            a.load(host).await?;
            let session = self.current().clone();
            let all = a.previous.as_ref().unwrap().combined(&session, ms);
            a.save(host, &all, session.total).await
        })
        .await;
    }
    pub async fn snapshot(&self, host: &HostClient) -> Value {
        let mut a = self.archive.lock().await;
        let ms = now_ms();
        let loaded = a.load(host).await.is_ok();
        let current = self.current().clone();
        let all = a
            .previous
            .as_ref()
            .unwrap_or(&Series::default())
            .combined(&current, ms);
        let healthy = loaded && a.save(host, &all, current.total).await.is_ok();
        json!({"boot":self.boot,"start":current.start,"last":all.last,"now":ms,"since":all.start,"dayStart":since(ms)*MINUTE,
            "healthy":healthy,"paused":a.paused,"session":details(current.total),"day":details(all.day()),"history":details(all.total)})
    }
    pub async fn prepare_downgrade(&self, host: &HostClient) -> Result<(), PluginFault> {
        let mut a = self.archive.lock().await;
        a.remove(host).await?;
        a.paused = true;
        a.version = None;
        Ok(())
    }
    pub async fn reset(
        &self,
        host: &HostClient,
        reset_audit: impl std::future::Future<Output = Result<(), PluginFault>>,
    ) -> Result<(), PluginFault> {
        let mut a = self.archive.lock().await;
        let old = state_get(host, "insights4", KEY)
            .await?
            .record
            .map(|r| r.version);
        Archive::delete(host, "insights4", old).await?;
        let legacy = state_get(host, "insights", KEY)
            .await?
            .record
            .map(|r| r.version);
        a.load(host).await?;
        Archive::delete(host, "insights", legacy).await?;
        a.remove(host).await?;
        a.version = None;
        let old = std::mem::replace(
            &mut *self.current(),
            Series {
                start: now_ms(),
                ..Default::default()
            },
        );
        if let Err(e) = reset_audit.await {
            let mut cur = self.current();
            *cur = old.combined(&cur, now_ms());
            a.saved = [0; WIDTH];
            return Err(e);
        }
        let paused = a.paused;
        *a = Archive {
            previous: Some(Series::default()),
            paused,
            ..Default::default()
        };
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rolling_window_restart_and_bounds() {
        let mut data = Series {
            start: MINUTE,
            ..Default::default()
        };
        for n in 1..=1441 {
            data.record(n * MINUTE, "desktop", None, false);
        }
        assert_eq!(data.minutes.len(), 1440);
        let archived = Series::try_from(data.packed()).unwrap();
        let mut new = Series::default();
        new.record(1442 * MINUTE, "ide", Some(AuditAction::DryRun), true);
        let all = archived.combined(&new, 1442 * MINUTE);
        assert_eq!(all.day()[0], 1439);
        assert_eq!(all.total[0], 1441);
        assert_eq!(details(all.day())["review"], 1);
        assert_eq!(details(all.total)["clients"]["ide"], json!([0, 1, 0, 1]));
        assert_eq!(
            all.combined(&Series::default(), 2882 * MINUTE).day(),
            [0; WIDTH]
        );
    }
}
