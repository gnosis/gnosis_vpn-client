use std::{fmt::Write, io::Write as _, path::Path};

use gnosis_vpn_ipc::{Address, Balance, Balances, WxHopr, XDai};

const EXPLORER: &str = "https://gnosisscan.io/address";

/// What the test identity holds at one point of the run.
#[derive(Debug, Clone, Copy)]
pub struct Funds {
    pub node_xdai: Balance<XDai>,
    pub safe: Balance<WxHopr>,
    pub pix_pool: Balance<WxHopr>,
    pub channels: Balance<WxHopr>,
}

impl Funds {
    pub fn from_balances(balances: &Balances) -> Self {
        Self {
            node_xdai: balances.node,
            safe: balances.safe,
            pix_pool: balances.pix_pool.unwrap_or_default(),
            channels: balances.channels_out.iter().map(|channel| channel.balance).sum(),
        }
    }

    fn wxhopr(&self) -> Balance<WxHopr> {
        [self.safe, self.pix_pool, self.channels].into_iter().sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunsLeft {
    runs: u128,
    limited_by: &'static str,
}

/// The GitHub job summary: which identity ran, what it holds and how long that lasts.
#[derive(Debug, Default)]
pub struct JobSummary {
    pub node: Option<Address>,
    pub safe: Option<Address>,
    pub start: Option<Funds>,
    pub end: Option<Funds>,
    pub pix_cost: Option<Balance<WxHopr>>,
}

impl JobSummary {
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
        match outcome {
            Ok(()) => out.push_str("## ✅ System test passed\n\n"),
            Err(error) => {
                let _ = write!(out, "## ❌ System test failed\n\n```\n{error:#}\n```\n\n");
            }
        }

        out.push_str("### Test identity\n\n| | address |\n| --- | --- |\n");
        let _ = writeln!(out, "| node | {} |", address_link(self.node));
        let _ = writeln!(out, "| Safe | {} |", address_link(self.safe));
        out.push('\n');

        let Some(start) = self.start else {
            out.push_str("Funds not read: the run failed before the worker reported balances.\n");
            return out;
        };

        out.push_str("### Funds\n\n| | start | end | change |\n| --- | --- | --- | --- |\n");
        let end = self.end;
        write_funds_row(&mut out, "node gas", start.node_xdai, end.map(|e| e.node_xdai));
        write_funds_row(&mut out, "Safe", start.safe, end.map(|e| e.safe));
        write_funds_row(&mut out, "PIX pool", start.pix_pool, end.map(|e| e.pix_pool));
        write_funds_row(&mut out, "channel stakes", start.channels, end.map(|e| e.channels));
        write_funds_row(&mut out, "wxHOPR total", start.wxhopr(), end.map(|e| e.wxhopr()));
        out.push('\n');

        if let Some(cost) = self.pix_cost {
            let _ = writeln!(out, "PIX chunks paid this run: {cost}\n");
        }

        let runs_left = match end.and_then(|end| runs_left(&start, &end)) {
            Some(left) => format!("at most {} more runs, {} runs out first", left.runs, left.limited_by),
            None => "unknown, this run spent nothing measurable".to_string(),
        };
        // Spend lags (tickets redeem later, pool top-ups move Safe funds), so one run's delta is only a rough rate.
        let _ = writeln!(out, "**Runs left:** {runs_left} (from this run's spend).");
        out
    }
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
    start: Balance<C>,
    end: Option<Balance<C>>,
) {
    let Some(end) = end else {
        let _ = writeln!(out, "| {label} | {start} | - | - |");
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

/// Runs the remaining funds cover at this run's spend; none when nothing was spent.
fn runs_left(start: &Funds, end: &Funds) -> Option<RunsLeft> {
    let by_wxhopr = runs_covered(start.wxhopr().wei(), end.wxhopr().wei()).map(|runs| RunsLeft {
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
            pix_pool: Balance::from_wei(pix_pool),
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
    fn a_failure_before_balances_still_names_the_cause() {
        let summary = JobSummary::default();
        let rendered = summary.render(&Err(anyhow::anyhow!("timeout on safe created")));
        assert!(rendered.contains("timeout on safe created"), "{rendered}");
        assert!(rendered.contains("Funds not read"), "{rendered}");
    }
}
