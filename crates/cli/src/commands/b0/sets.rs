//! The object sets in the kernel (B0-L3, design 1.6 and 3.2 to 3.5): the
//! compiled sets resolved against the host ([`prx_sd_trust::setmap`]) and
//! turned into the load plan of the self-protection object
//! ([`prx_sd_realtime::selfprot::SetPlan`]), which the service writes with
//! `SelfProtMaps::load_sets` and writes again when the sets or the homes
//! change.

use std::path::{Path, PathBuf};

use prx_sd_realtime::selfprot::{SetName, SetPlan};
use prx_sd_trust::ObjectSets;
use prx_sd_trust::setmap::{self, KernelPlan, Limits};

/// The kernel load plan of a resolved set plan.
pub fn load_plan(plan: &KernelPlan) -> SetPlan {
    SetPlan {
        members: plan.members.iter().map(|(p, b)| (p.clone(), *b)).collect(),
        dirs: plan.dirs.iter().map(|(p, v)| (p.clone(), v.subtree, v.flags)).collect(),
        names: plan
            .names
            .iter()
            .map(|(k, v)| SetName {
                anchor: k.anchor.clone(),
                depth: k.depth,
                chain: k.chain,
                name: k.name.hash(),
                value: *v,
            })
            .collect(),
        prefix_lens: plan.prefix_lens.clone(),
        suffix_lens: plan.suffix_lens.clone(),
        truncated: plan.truncated,
    }
}

/// `sets` resolved under `root` (`/` in service), with the configured extra
/// backup locations.
pub fn host_plan(sets: &ObjectSets, root: &Path, extra_backups: &[PathBuf]) -> (KernelPlan, SetPlan) {
    let plan = setmap::resolve(sets, root, Limits::default(), extra_backups);
    let load = load_plan(&plan);
    (plan, load)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use prx_sd_realtime::selfprot::{set_bits, set_op, set_rule};
    use prx_sd_trust::pattern::Homes;

    fn touch(root: &Path, rel: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    #[test]
    fn host_plan_carries_members_dirs_and_names() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        touch(r, "home/alice/.ssh/id_ed25519");
        touch(r, "etc/cron.d/job");
        touch(r, "var/lib/dpkg/status");
        std::fs::create_dir_all(r.join("home/alice/.config")).unwrap();
        let homes = Homes {
            homes: vec!["/root".to_owned(), "/home/alice".to_owned()],
        };
        let (plan, load) = host_plan(&ObjectSets::compiled(&homes), r, &[]);
        assert_eq!(load.members.len(), plan.members.len());
        assert_eq!(load.dirs.len(), plan.dirs.len());
        assert_eq!(load.names.len(), plan.names.len());
        let key = r.join("home/alice/.ssh/id_ed25519");
        let bits = load.members.iter().find(|(p, _)| *p == key).map(|(_, b)| *b).unwrap();
        assert_eq!(
            set_rule(bits, set_op::READ, false, false, false, false),
            1,
            "a credential store read by a governed process is A1"
        );
        // A name not created yet: the persistence names under ~/.config
        // carry PERSIST, so a create there is A3.
        let autostart = load.names.iter().filter(|n| n.value & set_bits::PERSIST != 0).count();
        assert!(autostart > 0);
        assert!(load.prefix_lens.len() <= prx_sd_realtime::selfprot::SETS_LENS);
        assert!(!load.truncated);
    }
}
