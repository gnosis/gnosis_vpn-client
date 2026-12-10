use std::{
    fmt::Write,
    io::Write as _,
    net::Ipv4Addr,
    path::Path,
    time::{Duration, Instant},
};

use gnosis_vpn_ipc::{Address, Balance, Balances, PixChunkStats, PixCounters, WxHopr, XDai};

use crate::fixtures::control_client::{ConnectOutcome, ConnectReport};

const EXPLORER: &str = "https://gnosisscan.io/address";

/// What the test identity holds at one point of the run.
#[derive(Debug, Clone, Copy)]
pub struct Funds {
    pub node_xdai: Balance<XDai>,
    pub safe: Balance<WxHopr>,
    /// None when the worker could not read the pool.
    pub pix_pool: Option<Balance<WxHopr>>,
    pub channels: Balance<WxHopr>,
}

impl Funds {
    pub fn from_balances(balances: &Balances) -> Self {
        Self {
            node_xdai: balances.node,
            safe: balances.safe,
            pix_pool: balances.pix_pool,
            channels: balances.channels_out.iter().map(|channel| channel.balance).sum(),
        }
    }

    fn wxhopr(&self) -> Option<Balance<WxHopr>> {
        self.pix_pool
            .map(|pool| [self.safe, pool, self.channels].into_iter().sum())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunsLeft {
    runs: u128,
    limited_by: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    StartService,
    StartNode,
    CheckFunds,
    DiscoverExits,
    RankExits,
    ProbeExits,
    Connect,
    SmokeTest,
    PixPayment,
    Disconnect,
}

impl Step {
    fn label(self) -> &'static str {
        match self {
            Step::StartService => "start service",
            Step::StartNode => "start node",
            Step::CheckFunds => "check funds",
            Step::DiscoverExits => "discover exits",
            Step::RankExits => "rank exits",
            Step::ProbeExits => "probe exits",
            Step::Connect => "connect",
            Step::SmokeTest => "smoke test",
            Step::PixPayment => "PIX payment",
            Step::Disconnect => "disconnect",
        }
    }
}

#[derive(Debug)]
struct StepRecord {
    step: Step,
    started: Instant,
    took: Option<Duration>,
}

#[derive(Debug)]
struct Section {
    title: String,
    body: String,
}

/// The GitHub job summary: which identity ran, what it holds, and what each step saw.
#[derive(Debug, Default)]
pub struct JobSummary {
    pub node: Option<Address>,
    pub safe: Option<Address>,
    pub start: Option<Funds>,
    pub end: Option<Funds>,
    pub pix: Option<PixCounters>,
    steps: Vec<StepRecord>,
    sections: Vec<Section>,
}

impl JobSummary {
    /// Ends the running step; on failure the last begun step is the one that failed.
    pub fn begin(&mut self, step: Step) {
        self.finish_step();
        self.steps.push(StepRecord {
            step,
            started: Instant::now(),
            took: None,
        });
    }

    pub fn finish_step(&mut self) {
        if let Some(last) = self.steps.last_mut()
            && last.took.is_none()
        {
            last.took = Some(last.started.elapsed());
        }
    }

    /// Markdown shown below the steps, in the order the run added it.
    pub fn add_section(&mut self, title: &str, body: String) {
        self.sections.push(Section {
            title: title.to_string(),
            body,
        });
    }

    pub fn record_start(&mut self, balances: &Balances) {
        self.node = Some(balances.info.node_address);
        self.safe = Some(balances.info.safe_address);
        self.start = Some(Funds::from_balances(balances));
    }

    /// Appends, because GitHub collects every step's summary in one file.
    pub fn append_to(&self, path: &Path, outcome: &anyhow::Result<()>) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path)?;
        file.write_all(self.render(outcome).as_bytes())
    }

    fn render(&self, outcome: &anyhow::Result<()>) -> String {
        let mut out = String::new();
        let failed_step = self
            .steps
            .last()
            .map_or("before the first step", |last| last.step.label());
        match outcome {
            Ok(()) => out.push_str("## ✅ System test passed\n\n"),
            Err(error) => {
                let _ = write!(
                    out,
                    "## ❌ System test failed at step: {failed_step}\n\n```\n{error:#}\n```\n\n"
                );
            }
        }

        self.write_funds(&mut out);
        self.write_steps(&mut out, outcome.is_err());
        for section in &self.sections {
            let _ = write!(out, "### {}\n\n{}\n\n", section.title, section.body);
        }
        out
    }

    fn write_steps(&self, out: &mut String, run_failed: bool) {
        if self.steps.is_empty() {
            return;
        }
        out.push_str("### Steps\n\n| step | duration | result |\n| --- | --- | --- |\n");
        let last_index = self.steps.len() - 1;
        for (index, record) in self.steps.iter().enumerate() {
            let took = record.took.unwrap_or_else(|| record.started.elapsed());
            let is_failed = run_failed && index == last_index;
            let result = if is_failed { "❌ failed" } else { "✅ ok" };
            let _ = writeln!(out, "| {} | {} | {result} |", record.step.label(), secs(took));
        }
        out.push('\n');
    }

    fn write_funds(&self, out: &mut String) {
        out.push_str("### Test identity\n\n| | address |\n| --- | --- |\n");
        let _ = writeln!(out, "| node | {} |", address_link(self.node));
        let _ = writeln!(out, "| Safe | {} |", address_link(self.safe));
        out.push('\n');

        let Some(start) = self.start else {
            out.push_str("Funds not read: the run failed before the worker reported balances.\n\n");
            return;
        };

        out.push_str("### Funds\n\n| | start | end | change |\n| --- | --- | --- | --- |\n");
        let end = self.end;
        write_funds_row(out, "node gas", Some(start.node_xdai), end.map(|e| e.node_xdai));
        write_funds_row(out, "Safe", Some(start.safe), end.map(|e| e.safe));
        write_funds_row(out, "PIX pool", start.pix_pool, end.and_then(|e| e.pix_pool));
        write_funds_row(out, "channel stakes", Some(start.channels), end.map(|e| e.channels));
        write_funds_row(out, "wxHOPR total", start.wxhopr(), end.and_then(|e| e.wxhopr()));
        out.push('\n');

        if let Some(pix) = &self.pix {
            let _ = writeln!(
                out,
                "PIX chunks: {} committed, {} paid, {} failed (cost of committed chunks: {})\n",
                pix.chunks_committed, pix.chunks_paid, pix.chunks_failed, pix.cost
            );
        }

        let runs_left = match end {
            None => "unknown, no end figures".to_string(),
            Some(end) => describe_runs_left(&start, &end),
        };
        // Spend lags (tickets redeem later, pool top-ups move Safe funds), so one run's delta is only a rough rate.
        let _ = writeln!(out, "**Runs left:** {runs_left} (from this run's spend).\n");
    }
}

pub fn connect_section(report: &ConnectReport) -> String {
    let mut out = String::new();
    let (connected, tunnel_ping) = match report.outcome {
        ConnectOutcome::Connected { after, tunnel_ping_rtt } => {
            (secs(after), tunnel_ping_rtt.map_or("-".to_string(), ms))
        }
        ConnectOutcome::TimedOut => ("not connected".to_string(), "-".to_string()),
    };
    let metrics = [
        ("time to connect", connected),
        ("in-place retries", report.retries.to_string()),
        ("tunnel ping RTT", tunnel_ping),
    ];
    out.push_str(&metric_table(&metrics));
    out.push_str("\n| after | step (phase), issue |\n| --- | --- |\n");
    for (offset, label) in &report.timeline {
        let _ = writeln!(out, "| {} | {label} |", secs(*offset));
    }
    out
}

pub fn smoke_section(passed: bool, baseline_ip: Ipv4Addr, output: &str) -> String {
    let verdict = if passed { "✅ passed" } else { "❌ failed" };
    format!(
        "{verdict} (`vpn-smoke-test.sh --quick` through the tunnel)\n\n**Baseline IP:** `{baseline_ip}`, egress must differ.\n\n<details><summary>Script output</summary>\n\n```\n{}\n```\n\n</details>",
        output.trim_end()
    )
}

pub fn pix_section(stats: Option<&PixChunkStats>, counters: Option<&PixCounters>) -> String {
    let Some(stats) = stats else {
        return "No PIX session on the connection.".to_string();
    };
    let counter = |read: fn(&PixCounters) -> String| counters.map_or("-".to_string(), read);
    let metrics = [
        ("phase", format!("{:?}", stats.phase)),
        ("chunk size", mb(stats.chunk_bytes)),
        ("bought", mb(stats.bytes_bought)),
        ("left", stats.bytes_left.map_or("-".to_string(), mb)),
        ("chunks committed", counter(|c| c.chunks_committed.to_string())),
        ("chunks paid", counter(|c| c.chunks_paid.to_string())),
        ("chunks failed", counter(|c| c.chunks_failed.to_string())),
        ("cost", counter(|c| c.cost.to_string())),
        ("spent", counter(|c| c.bytes_spent.map_or("-".to_string(), mb))),
        ("received", counter(|c| c.bytes_received.map_or("-".to_string(), mb))),
    ];
    metric_table(&metrics)
}

fn metric_table(rows: &[(&str, String)]) -> String {
    let mut out = "| metric | value |\n| --- | --- |\n".to_string();
    for (name, value) in rows {
        let _ = writeln!(out, "| {name} | {value} |");
    }
    out
}

pub fn secs(duration: Duration) -> String {
    format!("{:.1} s", duration.as_secs_f64())
}

pub fn ms(duration: Duration) -> String {
    format!("{} ms", duration.as_millis())
}

fn mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_000_000.0)
}

fn address_link(address: Option<Address>) -> String {
    match address {
        Some(address) => format!("[`{address}`]({EXPLORER}/{address})"),
        None => "not known".to_string(),
    }
}

fn write_funds_row<C: gnosis_vpn_ipc::Currency>(
    out: &mut String,
    label: &str,
    start: Option<Balance<C>>,
    end: Option<Balance<C>>,
) {
    let (Some(start), Some(end)) = (start, end) else {
        let _ = writeln!(out, "| {label} | {} | {} | - |", figure(start), figure(end));
        return;
    };
    let change = if end.wei() == start.wei() {
        "0".to_string()
    } else if end.wei() > start.wei() {
        format!("+{}", Balance::<C>::from_wei(end.wei() - start.wei()))
    } else {
        format!("-{}", Balance::<C>::from_wei(start.wei() - end.wei()))
    };
    let _ = writeln!(out, "| {label} | {start} | {end} | {change} |");
}

fn figure<C: gnosis_vpn_ipc::Currency>(balance: Option<Balance<C>>) -> String {
    match balance {
        Some(balance) => balance.to_string(),
        None => "not read".to_string(),
    }
}

fn describe_runs_left(start: &Funds, end: &Funds) -> String {
    // An xDAI-only estimate would wrongly name xDAI as the limit.
    let pool_known = start.pix_pool.is_some() && end.pix_pool.is_some();
    if !pool_known {
        return "unknown, PIX pool not read".to_string();
    }
    match runs_left(start, end) {
        Some(left) => format!("at most {} more runs, {} runs out first", left.runs, left.limited_by),
        None => "unknown, this run spent nothing measurable".to_string(),
    }
}

/// Runs the remaining funds cover at this run's spend; none when nothing was spent.
fn runs_left(start: &Funds, end: &Funds) -> Option<RunsLeft> {
    let by_wxhopr = runs_covered(start.wxhopr()?.wei(), end.wxhopr()?.wei()).map(|runs| RunsLeft {
        runs,
        limited_by: "wxHOPR",
    });
    let by_xdai = runs_covered(start.node_xdai.wei(), end.node_xdai.wei()).map(|runs| RunsLeft {
        runs,
        limited_by: "node xDAI",
    });
    [by_wxhopr, by_xdai].into_iter().flatten().min_by_key(|left| left.runs)
}

fn runs_covered(start_wei: u128, end_wei: u128) -> Option<u128> {
    let spent = start_wei.saturating_sub(end_wei);
    if spent == 0 {
        return None;
    }
    Some(end_wei / spent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn funds(node_xdai: u128, safe: u128, pix_pool: u128) -> Funds {
        Funds {
            node_xdai: Balance::from_wei(node_xdai),
            safe: Balance::from_wei(safe),
            pix_pool: Some(Balance::from_wei(pix_pool)),
            channels: Balance::zero(),
        }
    }

    #[test]
    fn the_scarcer_currency_limits_the_runs_left() {
        let start = funds(100, 1000, 0);
        let end = funds(90, 990, 0);
        let left = runs_left(&start, &end).expect("spend measured");
        assert_eq!(
            left,
            RunsLeft {
                runs: 9,
                limited_by: "node xDAI"
            }
        );
    }

    #[test]
    fn a_top_up_from_the_safe_to_the_pool_is_not_spend() {
        let start = funds(100, 50, 0);
        let end = funds(100, 10, 40);
        assert_eq!(runs_left(&start, &end), None);
    }

    #[test]
    fn an_unread_pool_gives_no_runs_left() {
        let start = funds(100, 50, 40);
        let end = Funds {
            pix_pool: None,
            ..funds(90, 50, 40)
        };
        assert_eq!(describe_runs_left(&start, &end), "unknown, PIX pool not read");
    }

    #[test]
    fn a_failure_names_the_step_and_keeps_funds_above_the_steps() {
        let mut summary = JobSummary {
            start: Some(funds(100, 50, 40)),
            ..Default::default()
        };
        summary.begin(Step::Connect);
        summary.begin(Step::SmokeTest);
        summary.add_section("Exit ranking", "ranking table".to_string());
        summary.add_section("Connect", "connect table".to_string());
        let rendered = summary.render(&Err(anyhow::anyhow!("smoke test failed")));

        assert!(rendered.contains("failed at step: smoke test"), "{rendered}");
        assert!(rendered.contains("| connect | "), "{rendered}");
        let funds_at = rendered.find("### Funds").expect("funds rendered");
        let steps_at = rendered.find("### Steps").expect("steps rendered");
        let ranking_at = rendered.find("### Exit ranking").expect("ranking rendered");
        let connect_at = rendered.find("### Connect").expect("connect rendered");
        assert!(
            funds_at < steps_at && steps_at < ranking_at && ranking_at < connect_at,
            "{rendered}"
        );
    }

    #[test]
    fn a_failure_before_balances_still_names_the_cause() {
        let summary = JobSummary::default();
        let rendered = summary.render(&Err(anyhow::anyhow!("timeout on safe created")));
        assert!(rendered.contains("timeout on safe created"), "{rendered}");
        assert!(rendered.contains("Funds not read"), "{rendered}");
    }
}
