//! The identity the killswitch lets out: the worker cgroup on Linux, the worker gid on macOS.

use thiserror::Error;

#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(target_os = "macos")]
use crate::worker::WorkerOwner;

#[derive(Debug, Error)]
pub enum Error {
    #[error("egid {egid} differs from gid {gid}")]
    EgidMismatch { gid: u32, egid: u32 },
    #[error("supplementary groups {groups:?} besides gid {gid}")]
    ForeignGroups { gid: u32, groups: Vec<u32> },
    #[error("egid 0 can be regained")]
    RootGidRegainable,
    #[error("euid 0 can be regained")]
    RootUidRegainable,
    #[cfg(target_os = "linux")]
    #[error("not on a cgroup v2 unified hierarchy")]
    NoUnifiedCgroup,
    #[cfg(target_os = "linux")]
    #[error("running in the root cgroup, which cannot hold a worker cgroup")]
    RootCgroup,
    #[cfg(target_os = "linux")]
    #[error("PR_SET_DUMPABLE: {0}")]
    Dumpable(std::io::Error),
    #[cfg(target_os = "macos")]
    #[error("worker gid {gid} is claimed by group {group} with members")]
    GidClaimedByGroup { gid: u32, group: String },
    #[cfg(target_os = "macos")]
    #[error("worker gid {gid} is the primary group of user {user}")]
    GidIsPrimaryGroup { gid: u32, user: String },
}

/// The worker's ids after it reset its gids, as the kernel reports them.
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
pub fn check_settled_ids(_observed: &ObservedIds) -> Result<(), Error> {
    Ok(())
}

/// Makes the worker's memory and sockets unreachable for other processes of the same user.
#[cfg(target_os = "linux")]
pub fn deny_process_access() -> Result<(), Error> {
    Ok(())
}

/// `<service cgroup>/worker` under `/sys/fs/cgroup`, from the content of `/proc/self/cgroup`.
#[cfg(target_os = "linux")]
pub fn worker_cgroup_dir(_proc_self_cgroup: &str) -> Result<PathBuf, Error> {
    todo!("derive the worker cgroup from the service cgroup")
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
pub fn check_gid_unclaimed(_gid: u32, _groups: &[GroupRecord], _users: &[UserRecord]) -> Result<(), Error> {
    Ok(())
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnIds {
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "macos")]
pub fn spawn_ids(owner: &WorkerOwner, _worker_gid: u32) -> SpawnIds {
    SpawnIds {
        uid: owner.uid,
        gid: owner.gid,
    }
}

#[cfg(test)]
mod tests {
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
