use anyhow::{Context, Result, anyhow};
use std::{
    net::Ipv4Addr,
    time::{Duration, SystemTime},
};
use tracing::{info, warn};

use crate::{
    cli::Cli,
    fixtures::{
        control_client::{self, ConnectOutcome, ControlClient, RankedDestination},
        lib,
        service::{Service, ServiceGuard},
    },
    report::{ReportTable, RowStatus},
    summary::{self, Funds, JobSummary, Step},
};
use gnosis_vpn_ipc::{Destination, PixChunkStats, PixPhase};

const SERVICE_TIMEOUT: Duration = Duration::from_secs(30);
const SAFE_TIMEOUT: Duration = Duration::from_mins(1);
const NODE_RUNNING_TIMEOUT: Duration = Duration::from_mins(30);
// Up to a minute of channel-list loading after Running, then a few node-to-Safe wxHOPR shifts.
const RUN_FUNDING_TIMEOUT: Duration = Duration::from_mins(4);
const DISCOVERY_TIMEOUT: Duration = Duration::from_mins(5);
const PATH_SETTLE_TIME: Duration = Duration::from_mins(1);
const READY_DESTINATIONS_TIMEOUT: Duration = Duration::from_mins(10);
const QUICK_PROBE_TIMEOUT: Duration = Duration::from_mins(1);
const QUICK_PROBE_BATCH: usize = 3;
const CONNECTION_TIMEOUT: Duration = Duration::from_mins(10);
const DISCONNECTION_TIMEOUT: Duration = Duration::from_secs(15);
const PIX_FUNDED_TIMEOUT: Duration = Duration::from_mins(10);

pub struct SystemTestWorkflow {
    cli: Cli,
    client: ControlClient,
    _service: ServiceGuard,
}

impl SystemTestWorkflow {
    pub async fn new(cli: Cli) -> Result<Self> {
        let (gnosis_bin_root, socket_path) = lib::prepare_configs().await?;
        let ctl_binary = lib::find_binary("gnosis_vpn-ctl")?;
        let client = ControlClient::new(socket_path.clone(), ctl_binary, &cli.shared.worker_user)?;

        let service = Service::spawn(&gnosis_bin_root, &cli.shared, &socket_path)?;

        Ok(Self {
            cli,
            client,
            _service: service,
        })
    }

    pub async fn run(self, mut summary: JobSummary) -> Result<()> {
        let outcome = self.run_steps(&mut summary).await;
        summary.finish_step();

        let Some(path) = &self.cli.shared.summary_file else {
            return outcome;
        };
        // A run that failed early still reports what it held and paid.
        let has_end_funds = summary.end.is_some();
        if !has_end_funds && let Ok(balances) = self.client.balance().await {
            // Nothing is spent before the funding check, so without a start this read is the start.
            if summary.start.is_none() {
                summary.record_start(&balances);
            } else {
                summary.end = Some(Funds::from_balances(&balances));
            }
        }
        if summary.pix.is_none() {
            summary.pix = self.client.pix_counters().await.ok().flatten();
        }
        if let Err(error) = summary.append_to(path, &outcome) {
            warn!(%error, path = %path.display(), "cannot write the job summary");
        }
        outcome
    }

    async fn run_steps(&self, summary: &mut JobSummary) -> Result<()> {
        self.ensure_daemon_ready(summary).await?;

        summary.begin(Step::DiscoverExits);
        self.verify_exit_discovery(summary).await?;

        summary.begin(Step::RankExits);
        let readiness = self
            .client
            .wait_for_ready_destinations(PATH_SETTLE_TIME, READY_DESTINATIONS_TIMEOUT)
            .await?;

        info!(
            ready = readiness.ready().len(),
            not_ready = readiness.not_ready().len(),
            "destinations ready to be used",
        );

        let mut readiness_report = ReportTable::new("destination", &["quality"]);
        for ranked in readiness.ready() {
            readiness_report.add_row(
                ranked.destination.id.to_string(),
                RowStatus::Ready,
                vec![ranked.quality.to_string()],
            );
        }
        for destination in readiness.not_ready() {
            readiness_report.add_row(destination.id.to_string(), RowStatus::NotReady, vec!["-".to_string()]);
        }
        info!("\n\n{}", readiness_report.render());
        summary.add_section("Exit ranking (quality 0-100)", readiness_report.render());

        summary.begin(Step::ProbeExits);
        let destination = self.select_best_probed(summary).await?;

        summary.begin(Step::Connect);
        let baseline_ip = lib::public_ipv4().await.context("no public ip before connecting")?;
        self.establish_connection(&destination, summary).await?;

        summary.begin(Step::SmokeTest);
        if let Err(error) = self.run_smoke_test(baseline_ip, summary).await {
            let stats = self.client.pix_stats(&destination).await;
            self.record_pix(&destination, stats, summary).await;
            return Err(error);
        }

        summary.begin(Step::PixPayment);
        self.verify_pix_funded(&destination, summary).await?;

        summary.begin(Step::Disconnect);
        self.close_connection(DISCONNECTION_TIMEOUT).await?;
        match self.client.balance().await {
            Ok(balances) => summary.end = Some(Funds::from_balances(&balances)),
            Err(error) => warn!(%error, "no balances after the run"),
        }
        self.client.stop().await?;

        Ok(())
    }

    async fn ensure_daemon_ready(&self, summary: &mut JobSummary) -> Result<()> {
        self.client.wait_for_service_running(SERVICE_TIMEOUT).await?;

        summary.begin(Step::StartNode);
        self.client.start().await?;

        self.client.wait_for_safe_created(SAFE_TIMEOUT).await?;
        self.client.wait_for_node_running(NODE_RUNNING_TIMEOUT).await?;

        summary.begin(Step::CheckFunds);
        let balances = self.client.wait_for_run_funded(RUN_FUNDING_TIMEOUT).await?;
        summary.record_start(&balances);
        control_client::ensure_run_funded(&balances)?;

        Ok(())
    }

    /// The registry must yield exits, and each must geolocate to some country.
    async fn verify_exit_discovery(&self, summary: &mut JobSummary) -> Result<()> {
        let exits = self.client.wait_for_geolocated_exits(DISCOVERY_TIMEOUT).await?;
        if exits.is_empty() {
            return Err(anyhow!("no exits discovered from the registry"));
        }

        let mut report = ReportTable::new("exit", &["country"]);
        let mut unresolved = 0;
        for exit in &exits {
            match &exit.geo {
                Some(geo) => report.add_row(
                    exit.address.to_string(),
                    RowStatus::Success,
                    vec![geo.country.to_string()],
                ),
                None => {
                    unresolved += 1;
                    report.add_row(
                        exit.address.to_string(),
                        RowStatus::Failure("no country".to_string()),
                        vec!["-".to_string()],
                    );
                }
            }
        }
        info!("\n\n{}", report.render());
        summary.add_section("Exit discovery", report.render());
        if unresolved > 0 {
            return Err(anyhow!(
                "{unresolved} of {} discovered exits have no country",
                exits.len()
            ));
        }

        Ok(())
    }

    async fn verify_pix_funded(&self, destination: &Destination, summary: &mut JobSummary) -> Result<()> {
        let stats = self.client.wait_for_pix_funded(destination, PIX_FUNDED_TIMEOUT).await?;
        let phase = stats.as_ref().map(|s| s.phase);
        self.record_pix(destination, stats, summary).await;
        match phase {
            Some(PixPhase::Funded) => Ok(()),
            Some(PixPhase::PaymentFailed) => Err(anyhow!("pix payment failed")),
            _ => Err(anyhow!("pix chunks not paid within {PIX_FUNDED_TIMEOUT:?}")),
        }
    }

    /// Adds the PIX section; counters are best effort.
    async fn record_pix(&self, destination: &Destination, stats: Option<PixChunkStats>, summary: &mut JobSummary) {
        let counters = self
            .client
            .pix_counters()
            .await
            .inspect_err(|error| warn!(dest_id = %destination.id, %error, "no pix counters"))
            .ok()
            .flatten();
        summary.pix = counters.clone();

        let section = summary::pix_section(stats.as_ref(), counters.as_ref());
        info!("\n\n{section}");
        summary.add_section("PIX", section);
    }

    /// Quick-probes the client's top unprobed exits until its leader is one that answered, since a probe can reorder the ranking.
    async fn select_best_probed(&self, summary: &mut JobSummary) -> Result<Destination> {
        // (destination, status rtt or failure, score before the probe), in probe order
        let mut probed: Vec<(Destination, Result<Duration, String>, u8)> = Vec::new();
        let chosen = loop {
            let readiness = self.client.readiness().await?;
            let ready = readiness.ready();
            let answered = |dest: &Destination| {
                probed
                    .iter()
                    .any(|(probed_dest, rtt, _)| probed_dest.id == dest.id && rtt.is_ok())
            };
            let Some(leader) = ready.first() else {
                break None;
            };
            if answered(&leader.destination) {
                break Some(leader.clone());
            }
            let unprobed: Vec<&RankedDestination> = ready
                .iter()
                .filter(|ranked| !probed.iter().any(|(dest, _, _)| dest.id == ranked.destination.id))
                .take(QUICK_PROBE_BATCH)
                .collect();
            if unprobed.is_empty() {
                // Every ready exit was tried and the leader refused one: the best that answered.
                break ready.iter().find(|ranked| answered(&ranked.destination)).cloned();
            }
            for ranked in unprobed {
                let destination = &ranked.destination;
                let rtt = match self.client.quick_probe(destination, QUICK_PROBE_TIMEOUT).await {
                    Ok(check) => {
                        info!(dest = %destination, rtt = ?check.status_rtt, "quick probe succeeded");
                        Ok(check.status_rtt)
                    }
                    Err(error) => {
                        warn!(dest = %destination, %error, "quick probe failed");
                        Err(error.to_string())
                    }
                };
                probed.push((destination.clone(), rtt, ranked.quality));
            }
        };

        let after = self.client.readiness().await?;
        let score_now = |dest: &Destination| {
            after
                .ready()
                .iter()
                .find(|ranked| ranked.destination.id == dest.id)
                .map_or("-".to_string(), |ranked| ranked.quality.to_string())
        };
        let mut report = ReportTable::new("destination", &["status rtt", "quality before", "quality after"]);
        for (destination, rtt, before) in &probed {
            let (status, rtt) = match rtt {
                Ok(rtt) => (RowStatus::Success, summary::ms(*rtt)),
                Err(error) => (RowStatus::Failure(error.clone()), "-".to_string()),
            };
            report.add_row(
                destination.id.to_string(),
                status,
                vec![rtt, before.to_string(), score_now(destination)],
            );
        }
        info!("\n\n{}", report.render());

        let Some(chosen) = chosen else {
            summary.add_section("Quick probes", report.render());
            return Err(anyhow!(
                "no quick probe succeeded on any of {} probed destinations",
                probed.len()
            ));
        };
        let line = format!(
            "**Chosen:** `{}`, the client's top-ranked exit among those that answered (quality {}).",
            chosen.destination.id, chosen.quality
        );
        summary.add_section("Quick probes", format!("{}\n{line}", report.render()));
        Ok(chosen.destination)
    }

    async fn establish_connection(&self, destination: &Destination, summary: &mut JobSummary) -> Result<()> {
        info!(dest = %destination, "establishing primary connection");
        let requested_at = SystemTime::now();
        let state = self.client.connect(destination.id.clone()).await?;
        info!(dest = %destination, ?state, "initiated connection");

        let report = self
            .client
            .wait_for_connection_established(destination, requested_at, CONNECTION_TIMEOUT)
            .await;
        let section = summary::connect_section(&report);
        info!("\n\n{section}");
        summary.add_section(&format!("Connect to `{}`", destination.id), section);

        match report.outcome {
            ConnectOutcome::Connected { .. } => Ok(()),
            ConnectOutcome::TimedOut => Err(anyhow!(
                "not connected within {CONNECTION_TIMEOUT:?}, last step: {}",
                report.last_step()
            )),
        }
    }

    /// Fails on any FAIL check; WARNs, like an unblocked IPv6 egress, only show in the output.
    async fn run_smoke_test(&self, baseline_ip: Ipv4Addr, summary: &mut JobSummary) -> Result<()> {
        let script = &self.cli.shared.smoke_test;
        info!(script = %script.display(), %baseline_ip, "running the smoke test through the tunnel");
        let output = tokio::process::Command::new(script)
            .args(["--quick", "--no-color", "--baseline-ip", &baseline_ip.to_string()])
            .output()
            .await
            .map_err(|error| anyhow!("cannot run {}: {error}", script.display()))?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        info!("\n\n{text}");

        let passed = output.status.success();
        summary.add_section("Smoke test", summary::smoke_section(passed, baseline_ip, &text));
        if passed {
            return Ok(());
        }
        let failed_checks = text
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("FAIL"))
            .collect::<Vec<_>>()
            .join("\n");
        Err(anyhow!("smoke test failed ({}):\n{failed_checks}", output.status))
    }

    async fn close_connection(&self, timeout: Duration) -> Result<()> {
        info!("closing connection");
        self.client.wait_for_disconnection(timeout).await
    }
}
