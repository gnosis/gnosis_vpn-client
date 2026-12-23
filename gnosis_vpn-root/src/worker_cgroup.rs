//! The worker's egress identity on Linux: a sub-cgroup whose sockets a BPF program marks.

use aya::programs::{CgroupAttachMode, CgroupSock};
use aya::{Ebpf, EbpfLoader};
use thiserror::Error;

use std::path::{Path, PathBuf};

use gnosis_vpn_lib::worker_identity::{self, WORKER_MARK};

static WORKER_MARK_PROGRAM: &[u8] = aya::include_bytes_aligned!(env!("GNOSISVPN_WORKER_MARK_BPF"));
const PROGRAM_NAME: &str = "worker_mark";
const MARK_GLOBAL: &str = "WORKER_MARK";

#[derive(Debug, Error)]
pub enum Error {
    #[error("reading /proc/self/cgroup: {0}")]
    ReadOwnCgroup(std::io::Error),
    #[error(transparent)]
    Identity(#[from] worker_identity::Error),
    #[error("creating {}: {source}", path.display())]
    Create { path: PathBuf, source: std::io::Error },
    #[error("loading the worker mark program: {0}")]
    Load(#[from] aya::EbpfError),
    #[error("worker mark program {PROGRAM_NAME} missing from the object")]
    ProgramMissing,
    #[error("worker mark program: {0}")]
    Program(#[from] aya::programs::ProgramError),
    #[error("moving pid {pid} into {}: {source}", path.display())]
    Adopt {
        pid: u32,
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Holds the attached program; dropping it detaches the mark.
pub struct WorkerCgroup {
    dir: PathBuf,
    _ebpf: Ebpf,
}

impl WorkerCgroup {
    /// Creates `<service cgroup>/worker` and attaches the mark program; a restart gets a new cgroup, so this runs at every start.
    pub fn install() -> Result<Self, Error> {
        let own = std::fs::read_to_string("/proc/self/cgroup").map_err(Error::ReadOwnCgroup)?;
        let dir = worker_identity::worker_cgroup_dir(&own)?;
        create_dir(&dir)?;

        let mut ebpf = EbpfLoader::new()
            .override_global(MARK_GLOBAL, &WORKER_MARK, true)
            .load(WORKER_MARK_PROGRAM)?;
        let program: &mut CgroupSock = ebpf
            .program_mut(PROGRAM_NAME)
            .ok_or(Error::ProgramMissing)?
            .try_into()?;
        program.load()?;
        let cgroup = std::fs::File::open(&dir).map_err(|source| Error::Create {
            path: dir.clone(),
            source,
        })?;
        program.attach(cgroup, CgroupAttachMode::Single)?;
        tracing::info!(cgroup = %dir.display(), mark = WORKER_MARK, "worker mark program attached");
        Ok(Self { dir, _ebpf: ebpf })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Before the worker gets its startup params, so it opens no socket outside the cgroup.
pub fn adopt(dir: &Path, pid: u32) -> Result<(), Error> {
    let path = dir.join("cgroup.procs");
    std::fs::write(&path, pid.to_string()).map_err(|source| Error::Adopt { pid, path, source })
}

fn create_dir(dir: &Path) -> Result<(), Error> {
    match std::fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(source) => Err(Error::Create {
            path: dir.to_path_buf(),
            source,
        }),
    }
}
