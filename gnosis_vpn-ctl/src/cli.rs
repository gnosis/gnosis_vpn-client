use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use gnosis_vpn_ipc::{self as ipc, Request};
use std::io::Write;
use std::path::PathBuf;

/// The modes `mode` switches between.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ModeArg {
    /// Configured and discovered exits
    Normal,
    /// Only the configuration's bootstrap exits and relayers
    Bootstrap,
}

impl From<ModeArg> for ipc::Mode {
    fn from(val: ModeArg) -> Self {
        match val {
            ModeArg::Normal => ipc::Mode::Normal,
            ModeArg::Bootstrap => ipc::Mode::Bootstrap,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

impl From<Switch> for bool {
    fn from(val: Switch) -> Self {
        val == Switch::On
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    Plain,
    Json,
    Yaml,
}

/// Gnosis VPN client control interface for Gnosis VPN service
#[derive(Debug, Parser)]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Specify socket path
    #[arg(
        short,
        long,
        env = ipc::ENV_VAR,
        default_value = ipc::DEFAULT_PATH
    )]
    pub socket_path: PathBuf,

    /// Output format applied to every command
    #[arg(short = 'o', long = "output", value_name = "FORMAT", value_enum)]
    pub output: Option<OutputFormat>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Query current service status: one line per exit, or every detail of one exit
    #[command()]
    Status {
        /// Show only this exit, by id or address
        id: Option<String>,
    },

    /// Connect to this exit location; its probe opens first and the connect waits until the exit is ready
    #[command()]
    Connect {
        /// Endpoint node address
        id: String,
    },

    /// Disconnect from current exit location
    #[command()]
    Disconnect {},

    /// Open a long-lived probe session to this exit and keep checking its version, latency and load; replaces an earlier probe, never the connection's
    #[command()]
    Probe {
        /// Endpoint node address
        id: String,
    },

    /// Close the probe session opened by `probe`; the connection's own probe ends only with disconnect
    #[command()]
    Unprobe {},

    /// Start a short-lived check of one exit; see its API versions, load and round trip time in `status`
    #[command(name = "quickprobe")]
    QuickProbe {
        /// Endpoint node address
        id: String,
    },

    /// Step network probing up one level; route readiness steps it back down
    #[command(name = "probing-boost")]
    ProbingBoost {},

    /// Query balance information
    #[command()]
    Balance {},

    /// Shield wxHOPR from the Safe into the PIX pool, e.g. `fundpixpool 10`
    #[command(name = "fundpixpool")]
    FundPixPool {
        /// wxHOPR amount, decimals allowed
        amount: ipc::Balance<ipc::WxHopr>,
    },

    /// Top up the node's gas now by selling Safe wxHOPR; trades only while node xDAI is below the refuel target
    #[command()]
    Refuel {
        /// Also refuel without a VPN connection; the orderbook then sees your IP next to your Safe and node addresses
        #[arg(short, long)]
        force: bool,
    },

    /// Solicit a ping response ("pong") from the service and it's worker process to check if it is alive
    #[command()]
    Ping {},

    /// Trigger telemetry gathering from underlying edge client
    #[command()]
    Telemetry {},

    /// Query some nerd stats for connecting/connected destination
    #[command()]
    NerdStats {},

    /// Display service information, such as versions and file locations
    #[command()]
    Info {},

    /// Start worker process that runs main connection loop
    /// Needs a keep alive timeout to determine how long to wait for commands before stopping
    /// worker and returning to idle mode
    /// This timeout will be reset on every worker command.
    /// Commands not resetting the timeout are: Info, StopClient, Ping
    #[command()]
    StartClient {
        /// Keep alive timeout - stops worker when expired
        keep_alive: humantime::Duration,
    },

    /// Stop worker process to return to idle mode
    #[command()]
    StopClient {},

    /// Switch between normal and bootstrap mode; a switch restarts the worker and ends the connection
    #[command()]
    Mode {
        /// The mode to run in
        mode: ModeArg,
    },

    /// Show the killswitch settings, or change only the ones given
    #[command()]
    Killswitch {
        /// Keep the killswitch up while disconnected
        #[arg(long, value_name = "ON|OFF")]
        lockdown: Option<Switch>,
        /// Block the local network outside the tunnel while the killswitch is up
        #[arg(long, value_name = "ON|OFF")]
        lan_lockdown: Option<Switch>,
        /// Let tailnet traffic pass next to the tunnel
        #[arg(long, value_name = "ON|OFF")]
        allow_tailnet: Option<Switch>,
    },

    /// Print shell completion script for the given shell to stdout
    #[command(hide = true)]
    Completions { shell: clap_complete::Shell },

    /// List destination IDs, configured and discovered alike, one per line
    #[command(hide = true)]
    Destinations {},
}

impl From<Command> for Request {
    fn from(val: Command) -> Self {
        match val {
            Command::Status { .. } => Request::Status,
            Command::Connect { id } => Request::Connect { destination: id.into() },
            Command::Disconnect {} => Request::Disconnect,
            Command::Probe { id } => Request::Probe { destination: id.into() },
            Command::Unprobe {} => Request::Unprobe,
            Command::QuickProbe { id } => Request::QuickProbe { destination: id.into() },
            Command::ProbingBoost {} => Request::ProbingBoost,
            Command::Balance {} => Request::Balance,
            Command::FundPixPool { amount } => Request::FundPixPool { amount },
            Command::Refuel { force } => Request::Refuel { force },
            Command::Ping {} => Request::Ping,
            Command::Telemetry {} => Request::Telemetry,
            Command::NerdStats {} => Request::NerdStats,
            Command::Info {} => Request::Info,
            Command::StartClient { keep_alive } => Request::StartClient {
                timeout: keep_alive.into(),
            },
            Command::StopClient {} => Request::StopClient,
            Command::Mode { mode } => Request::SetMode { mode: mode.into() },
            Command::Killswitch {
                lockdown,
                lan_lockdown,
                allow_tailnet,
            } => Request::SetKillswitch {
                lockdown: lockdown.map(bool::from),
                lan_lockdown: lan_lockdown.map(bool::from),
                allow_tailnet: allow_tailnet.map(bool::from),
            },
            Command::Destinations {} => Request::Destinations,
            Command::Completions { .. } => unreachable!("Completions is handled before socket dispatch"),
        }
    }
}

pub fn parse() -> Cli {
    Cli::parse()
}

pub fn generate_completions(shell: clap_complete::Shell, out: &mut impl Write) -> std::io::Result<()> {
    clap_complete::generate(shell, &mut Cli::command(), "gnosis_vpn-ctl", out);

    match shell {
        clap_complete::Shell::Fish => {
            // Adds a dynamic exit-id rule per subcommand on top of clap's static ones.
            for subcommand in ["status", "connect", "probe", "quickprobe"] {
                write!(
                    out,
                    "\ncomplete -c gnosis_vpn-ctl \
                    -n '__fish_gnosis_vpn_ctl_using_subcommand {subcommand}' \
                    -a '(gnosis_vpn-ctl destinations 2>/dev/null)' \
                    --no-files\n"
                )?;
            }
        }
        clap_complete::Shell::Bash => {
            // Wrap clap's _gnosis_vpn__ctl (hyphen escaped) for dynamic ids; scan COMP_WORDS as global flags may precede the subcommand.
            write!(
                out,
                r#"
eval "_gnosis_vpn_ctl_clap() $(declare -f _gnosis_vpn__ctl | tail -n +2)"
_gnosis_vpn__ctl() {{
    local cur="${{COMP_WORDS[COMP_CWORD]}}"

    local id_index=0
    local i
    for (( i=1; i<${{#COMP_WORDS[@]}}; i++ )); do
        if [[ "${{COMP_WORDS[i]}}" == "status" || "${{COMP_WORDS[i]}}" == "connect" || "${{COMP_WORDS[i]}}" == "probe" || "${{COMP_WORDS[i]}}" == "quickprobe" ]]; then
            id_index=$i
            break
        fi
    done

    if [[ $id_index -gt 0 && $COMP_CWORD -eq $((id_index+1)) && "$cur" != -* ]]; then
        local socket_args=()
        for (( i=1; i<id_index; i++ )); do
            case "${{COMP_WORDS[i]}}" in
                --socket-path=*)
                    socket_args=(--socket-path "${{COMP_WORDS[i]#*=}}")
                    ;;
                --socket-path|-s)
                    if (( i+1 < id_index )); then
                        socket_args=(--socket-path "${{COMP_WORDS[i+1]}}")
                    fi
                    ;;
            esac
        done
        local dests
        dests=$(gnosis_vpn-ctl "${{socket_args[@]}}" destinations 2>/dev/null)
        COMPREPLY=($(compgen -W "$dests" -- "$cur"))
        return
    fi
    _gnosis_vpn_ctl_clap "$@"
}}
"#
            )?;
        }
        clap_complete::Shell::Zsh => {
            // (S) matches shortest: greedy would run from the first id spec to the last and drop the subcommands between.
            write!(
                out,
                r#"
_gnosis_vpn_ctl_destinations() {{
    local -a dests
    dests=("${{(@f)$(gnosis_vpn-ctl destinations 2>/dev/null)}}")
    _describe 'destination' dests
}}
functions[_gnosis_vpn-ctl]=${{(S)functions[_gnosis_vpn-ctl]//:id*:_default/:id:_gnosis_vpn_ctl_destinations}}
"#
            )?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_sends_set_mode() {
        let cli = Cli::try_parse_from(["gnosis_vpn-ctl", "mode", "bootstrap"]).expect("valid command line");

        assert_eq!(
            Request::SetMode {
                mode: ipc::Mode::Bootstrap
            },
            Request::from(cli.command)
        );
        assert!(Cli::try_parse_from(["gnosis_vpn-ctl", "mode", "turbo"]).is_err());
    }

    #[test]
    fn killswitch_sends_only_the_given_settings() {
        let cli =
            Cli::try_parse_from(["gnosis_vpn-ctl", "killswitch", "--lockdown", "on"]).expect("valid command line");
        assert_eq!(
            Request::SetKillswitch {
                lockdown: Some(true),
                lan_lockdown: None,
                allow_tailnet: None,
            },
            Request::from(cli.command)
        );

        let cli =
            Cli::try_parse_from(["gnosis_vpn-ctl", "killswitch", "--lan-lockdown", "off"]).expect("valid command line");
        assert_eq!(
            Request::SetKillswitch {
                lockdown: None,
                lan_lockdown: Some(false),
                allow_tailnet: None,
            },
            Request::from(cli.command)
        );

        let cli =
            Cli::try_parse_from(["gnosis_vpn-ctl", "killswitch", "--allow-tailnet", "on"]).expect("valid command line");
        assert_eq!(
            Request::SetKillswitch {
                lockdown: None,
                lan_lockdown: None,
                allow_tailnet: Some(true),
            },
            Request::from(cli.command)
        );
        assert!(Cli::try_parse_from(["gnosis_vpn-ctl", "killswitch", "--lockdown", "yes"]).is_err());
    }

    #[test]
    fn bash_wrapper_targets_clap_function_name() {
        let mut out = Vec::new();
        generate_completions(clap_complete::Shell::Bash, &mut out).unwrap();
        let script = String::from_utf8(out).unwrap();
        // Our bash wrapper hardcodes this clap-generated name; a rename breaks sourcing.
        assert!(script.contains("complete -F _gnosis_vpn__ctl "), "{script}");
    }
}
