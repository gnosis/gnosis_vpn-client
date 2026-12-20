//! The identity the killswitch lets out: the worker cgroup on Linux, the worker gid on macOS.

use thiserror::Error;

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use crate::shell_command_ext::{self, Logs, ShellCommandExt};
#[cfg(target_os = "macos")]
use crate::worker::WorkerOwner;

#[derive(Debug, Error)]
pub enum Error {
    #[cfg(target_os = "macos")]
    #[error("egid {egid} differs from gid {gid}")]
    EgidMismatch { gid: u32, egid: u32 },
    #[cfg(target_os = "macos")]
    #[error("supplementary groups {groups:?} besides gid {gid}")]
    ForeignGroups { gid: u32, groups: Vec<u32> },
    #[cfg(target_os = "macos")]
    #[error("egid 0 can be regained")]
    RootGidRegainable,
    #[cfg(target_os = "macos")]
    #[error("euid 0 can be regained")]
    RootUidRegainable,
    #[cfg(target_os = "macos")]
    #[error("resetting the gids to {gid}: {source}")]
    SetGid { gid: u32, source: std::io::Error },
    #[cfg(target_os = "macos")]
    #[error("reading the supplementary groups: {0}")]
    GetGroups(std::io::Error),
    #[cfg(target_os = "macos")]
    #[error("worker gid {gid} is claimed by group {group} with members")]
    GidClaimedByGroup { gid: u32, group: String },
    #[cfg(target_os = "macos")]
    #[error("worker gid {gid} is the primary group of user {user}")]
    GidIsPrimaryGroup { gid: u32, user: String },
    #[cfg(target_os = "macos")]
    #[error("reading directory records: {0}")]
    Directory(#[from] shell_command_ext::Error),
    #[cfg(target_os = "linux")]
    #[error("not on a cgroup v2 unified hierarchy")]
    NoUnifiedCgroup,
    #[cfg(target_os = "linux")]
    #[error("running in the root cgroup, which cannot hold a worker cgroup")]
    RootCgroup,
    #[cfg(target_os = "linux")]
    #[error("PR_SET_DUMPABLE: {0}")]
    Dumpable(std::io::Error),
}

/// Mark the BPF program sets on every worker socket; also the routing table and rule priority it selects.
#[cfg(target_os = "linux")]
pub const WORKER_MARK: u32 = 0x6776;

#[cfg(target_os = "macos")]
pub const ENV_VAR_WORKER_GID: &str = "GNOSISVPN_WORKER_GID";

#[cfg(target_os = "linux")]
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

/// Makes the worker's memory and sockets unreachable for other processes of the same user.
#[cfg(target_os = "linux")]
pub fn deny_process_access() -> Result<(), Error> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|error| Error::Dumpable(error.into()))
}

/// `<service cgroup>/worker` under `/sys/fs/cgroup`, from the content of `/proc/self/cgroup`.
#[cfg(target_os = "linux")]
pub fn worker_cgroup_dir(proc_self_cgroup: &str) -> Result<PathBuf, Error> {
    let lines: Vec<&str> = proc_self_cgroup.lines().filter(|line| !line.is_empty()).collect();
    // Hybrid hosts list v1 controllers next to `0::`; the v2 tree there holds no controllers to delegate.
    let [only_line] = lines.as_slice() else {
        return Err(Error::NoUnifiedCgroup);
    };
    let service = only_line.strip_prefix("0::").ok_or(Error::NoUnifiedCgroup)?;
    let service = service.trim_start_matches('/');
    if service.is_empty() {
        return Err(Error::RootCgroup);
    }
    Ok(Path::new(CGROUP_MOUNT).join(service).join("worker"))
}

/// The worker's ids after it reset its gids, as the kernel reports them.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct ObservedIds {
    pub gid: u32,
    pub egid: u32,
    pub groups: Vec<u32>,
    /// Whether `setegid(0)` succeeded.
    pub regains_root_gid: bool,
    /// Whether `seteuid(0)` succeeded.
    pub regains_root_uid: bool,
}

/// The worker runs only on its spawn gid, with no way back to root.
#[cfg(target_os = "macos")]
pub fn check_settled_ids(observed: &ObservedIds) -> Result<(), Error> {
    let gid = observed.gid;
    if observed.egid != gid {
        return Err(Error::EgidMismatch {
            gid,
            egid: observed.egid,
        });
    }
    let foreign: Vec<u32> = observed.groups.iter().copied().filter(|group| *group != gid).collect();
    if !foreign.is_empty() {
        return Err(Error::ForeignGroups { gid, groups: foreign });
    }
    if observed.regains_root_gid {
        return Err(Error::RootGidRegainable);
    }
    if observed.regains_root_uid {
        return Err(Error::RootUidRegainable);
    }
    Ok(())
}

/// Sets real, effective and saved gid to the spawn gid, then proves nothing else is left.
#[cfg(target_os = "macos")]
pub fn settle_worker_ids() -> Result<(), Error> {
    let gid = rustix::process::getgid().as_raw();
    // An explicit rgid makes setregid reset the saved gid as well.
    uzers::switch::set_both_gid(gid, gid).map_err(|source| Error::SetGid { gid, source })?;
    let groups = rustix::process::getgroups().map_err(|error| Error::GetGroups(error.into()))?;
    let observed = ObservedIds {
        gid,
        egid: rustix::process::getegid().as_raw(),
        groups: groups.iter().map(|group| group.as_raw()).collect(),
        // Only a real or saved id of 0 lets these succeed.
        regains_root_gid: uzers::switch::set_effective_gid(0).is_ok(),
        regains_root_uid: uzers::switch::set_effective_uid(0).is_ok(),
    };
    check_settled_ids(&observed)
}

/// A Directory Services group record.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct GroupRecord {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// A Directory Services user record.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub name: String,
    pub primary_gid: u32,
}

/// Anyone who can take the worker gid as effective gid would pass the killswitch.
#[cfg(target_os = "macos")]
pub fn check_gid_unclaimed(gid: u32, groups: &[GroupRecord], users: &[UserRecord]) -> Result<(), Error> {
    let claiming_group = groups
        .iter()
        .find(|group| group.gid == gid && !group.members.is_empty());
    if let Some(group) = claiming_group {
        return Err(Error::GidClaimedByGroup {
            gid,
            group: group.name.clone(),
        });
    }
    if let Some(user) = users.iter().find(|user| user.primary_gid == gid) {
        return Err(Error::GidIsPrimaryGroup {
            gid,
            user: user.name.clone(),
        });
    }
    Ok(())
}

/// Checks the worker gid against every directory node on the search path.
#[cfg(target_os = "macos")]
pub async fn check_gid_unclaimed_in_directory(gid: u32) -> Result<(), Error> {
    let group_gids = dscl_list("/Groups", "PrimaryGroupID").await?;
    let group_members = dscl_list("/Groups", "GroupMembership").await?;
    let nested_groups = dscl_list("/Groups", "NestedGroups").await?;
    let user_gids = dscl_list("/Users", "PrimaryGroupID").await?;
    let groups = group_records(&group_gids, &group_members, &nested_groups);
    let users = user_records(&user_gids);
    check_gid_unclaimed(gid, &groups, &users)
}

#[cfg(target_os = "macos")]
async fn dscl_list(path: &str, attribute: &str) -> Result<String, Error> {
    let output = tokio::process::Command::new("dscl")
        .args(["/Search", "-list", path, attribute])
        .run_stdout(Logs::Suppress)
        .await?;
    Ok(output)
}

/// `dscl -list` prints one record per line: its name, then the attribute's values.
#[cfg(target_os = "macos")]
fn dscl_rows(output: &str) -> impl Iterator<Item = (&str, Vec<&str>)> {
    output.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        let name = words.next()?;
        Some((name, words.collect()))
    })
}

#[cfg(target_os = "macos")]
fn group_records(gids: &str, members: &str, nested: &str) -> Vec<GroupRecord> {
    let members_of = |name: &str| -> Vec<String> {
        dscl_rows(members)
            .chain(dscl_rows(nested))
            .filter(|(row, _)| *row == name)
            .flat_map(|(_, values)| values.into_iter().map(String::from))
            .collect()
    };
    dscl_rows(gids)
        .filter_map(|(name, values)| {
            let gid = values.first()?.parse().ok()?;
            Some(GroupRecord {
                name: name.to_string(),
                gid,
                members: members_of(name),
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn user_records(gids: &str) -> Vec<UserRecord> {
    dscl_rows(gids)
        .filter_map(|(name, values)| {
            let primary_gid = values.first()?.parse().ok()?;
            Some(UserRecord {
                name: name.to_string(),
                primary_gid,
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnIds {
    pub uid: u32,
    pub gid: u32,
}

/// The worker runs as its owner but on the worker gid, the only thing pf passes.
#[cfg(target_os = "macos")]
pub fn spawn_ids(owner: &WorkerOwner, worker_gid: u32) -> SpawnIds {
    SpawnIds {
        uid: owner.uid,
        gid: worker_gid,
    }
}

#[cfg(all(test, target_os = "macos"))]
mod settle_tests {
    use super::*;

    const GID: u32 = 20;

    fn settled() -> ObservedIds {
        ObservedIds {
            gid: GID,
            egid: GID,
            groups: vec![GID],
            regains_root_gid: false,
            regains_root_uid: false,
        }
    }

    #[test]
    fn settled_ids_pass() {
        assert!(check_settled_ids(&settled()).is_ok());
    }

    #[test]
    fn settled_ids_may_list_no_groups() {
        let observed = ObservedIds {
            groups: vec![],
            ..settled()
        };
        assert!(check_settled_ids(&observed).is_ok());
    }

    #[test]
    fn an_egid_other_than_the_gid_is_refused() {
        let observed = ObservedIds { egid: 0, ..settled() };
        let result = check_settled_ids(&observed);
        assert!(
            matches!(result, Err(Error::EgidMismatch { gid: GID, egid: 0 })),
            "{result:?}"
        );
    }

    #[test]
    fn a_foreign_supplementary_group_is_refused() {
        let observed = ObservedIds {
            groups: vec![GID, 80],
            ..settled()
        };
        let result = check_settled_ids(&observed);
        assert!(matches!(result, Err(Error::ForeignGroups { .. })), "{result:?}");
    }

    #[test]
    fn a_regainable_root_gid_is_refused() {
        let observed = ObservedIds {
            regains_root_gid: true,
            ..settled()
        };
        let result = check_settled_ids(&observed);
        assert!(matches!(result, Err(Error::RootGidRegainable)), "{result:?}");
    }

    #[test]
    fn a_regainable_root_uid_is_refused() {
        let observed = ObservedIds {
            regains_root_uid: true,
            ..settled()
        };
        let result = check_settled_ids(&observed);
        assert!(matches!(result, Err(Error::RootUidRegainable)), "{result:?}");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn denying_process_access_makes_the_process_undumpable() {
        deny_process_access().expect("deny process access");
        let behavior = rustix::process::dumpable_behavior().expect("read dumpable");
        assert_eq!(behavior, rustix::process::DumpableBehavior::NotDumpable);
    }

    #[test]
    fn worker_cgroup_is_a_child_of_the_service_cgroup() {
        let dir = worker_cgroup_dir("0::/system.slice/gnosisvpn.service\n").expect("worker cgroup");
        assert_eq!(
            dir,
            PathBuf::from("/sys/fs/cgroup/system.slice/gnosisvpn.service/worker")
        );
    }

    #[test]
    fn worker_cgroup_refuses_a_hybrid_hierarchy() {
        let hybrid = "12:pids:/system.slice/gnosisvpn.service\n1:name=systemd:/system.slice/gnosisvpn.service\n0::/system.slice/gnosisvpn.service\n";
        let result = worker_cgroup_dir(hybrid);
        assert!(matches!(result, Err(Error::NoUnifiedCgroup)), "{result:?}");
    }

    #[test]
    fn worker_cgroup_refuses_a_cgroup_v1_hierarchy() {
        let v1 = "12:pids:/system.slice/gnosisvpn.service\n1:name=systemd:/system.slice/gnosisvpn.service\n";
        let result = worker_cgroup_dir(v1);
        assert!(matches!(result, Err(Error::NoUnifiedCgroup)), "{result:?}");
    }

    #[test]
    fn worker_cgroup_refuses_the_root_cgroup() {
        let result = worker_cgroup_dir("0::/\n");
        assert!(matches!(result, Err(Error::RootCgroup)), "{result:?}");
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    const WORKER_GID: u32 = 401;

    fn group(gid: u32, members: &[&str]) -> GroupRecord {
        GroupRecord {
            name: "somegroup".into(),
            gid,
            members: members.iter().map(|m| m.to_string()).collect(),
        }
    }

    fn user(primary_gid: u32) -> UserRecord {
        UserRecord {
            name: "someone".into(),
            primary_gid,
        }
    }

    #[test]
    fn gid_without_records_is_unclaimed() {
        let groups = [group(20, &["someone"])];
        let users = [user(20)];
        assert!(check_gid_unclaimed(WORKER_GID, &groups, &users).is_ok());
    }

    #[test]
    fn gid_of_a_memberless_group_record_is_unclaimed() {
        let groups = [group(WORKER_GID, &[])];
        assert!(check_gid_unclaimed(WORKER_GID, &groups, &[]).is_ok());
    }

    #[test]
    fn gid_of_a_group_with_members_is_refused() {
        let groups = [group(WORKER_GID, &["someone"])];
        let result = check_gid_unclaimed(WORKER_GID, &groups, &[]);
        assert!(matches!(result, Err(Error::GidClaimedByGroup { .. })), "{result:?}");
    }

    #[test]
    fn gid_used_as_a_primary_group_is_refused() {
        let users = [user(WORKER_GID)];
        let result = check_gid_unclaimed(WORKER_GID, &[], &users);
        assert!(matches!(result, Err(Error::GidIsPrimaryGroup { .. })), "{result:?}");
    }

    #[test]
    fn directory_listings_become_records() {
        let gids = "staff                20\nworkers              401\nempty                402\n";
        let members = "staff                root someone\nworkers              someone\n";
        let groups = group_records(gids, members, "");
        let workers = groups.iter().find(|group| group.name == "workers").expect("workers");
        assert_eq!(
            (workers.gid, workers.members.clone()),
            (401, vec!["someone".to_string()])
        );
        let empty = groups.iter().find(|group| group.name == "empty").expect("empty");
        assert!(empty.members.is_empty());

        let users = user_records("someone             20\n_spotlight          89\n");
        assert_eq!(users.len(), 2);
        assert_eq!(users[1].primary_gid, 89);
    }

    #[test]
    fn spawn_ids_use_the_worker_gid() {
        let home = tempfile::tempdir().expect("tempdir");
        let owner = WorkerOwner {
            uid: 501,
            gid: 20,
            name: "someone".into(),
            home: home.path().to_path_buf(),
            dirs: crate::dirs::user_dirs(home.path()),
        };
        assert_eq!(
            spawn_ids(&owner, WORKER_GID),
            SpawnIds {
                uid: 501,
                gid: WORKER_GID
            }
        );
    }
}
