//! Configuration changes, shared by the daemon and the GUI's demo mode.

use crate::model::{Config, Peer, Policy, Target};
use crate::proto::{Assignment, Change, Request};

impl Config {
    /// Apply a request that changes the configuration. On error the configuration may be half
    /// changed, so work on a copy.
    pub fn update(&mut self, request: Request) -> Result<(), String> {
        match request {
            Request::PutPolicy { policy } => self.put_policy(policy),
            Request::DeletePolicy { id } => {
                let users = self.users_of(&id);
                if !users.is_empty() {
                    return Err(format!("this policy is still used by {}", users.join(", ")));
                }
                self.policies.retain(|p| p.id != id);
            }
            Request::PutApp { app } => match self.apps.iter_mut().find(|a| a.id == app.id) {
                Some(slot) => *slot = app,
                None => self.apps.push(app),
            },
            Request::DeleteApp { id } => self.apps.retain(|a| a.id != id),
            Request::PutTunnel { mut tunnel } => match self.tunnels.iter_mut().find(|t| t.id == tunnel.id) {
                Some(slot) => {
                    tunnel.restore_secrets(slot);
                    *slot = tunnel;
                }
                None => self.tunnels.push(tunnel),
            },
            Request::DeleteTunnel { id } => {
                let uses = |p: &&Policy| p.rules.iter().any(|r| matches!(&r.peer, Peer::Tunnel { id: i } if *i == id));
                let users: Vec<&str> = self.policies.iter().filter(uses).map(|p| p.name.as_str()).collect();
                if !users.is_empty() {
                    return Err(format!("this tunnel is still used by {}", users.join(", ")));
                }
                self.tunnels.retain(|t| t.id != id);
            }
            Request::AssignContainer { name, policy } => {
                let to = policy.map_or(Assignment::Unfenced, |policy| Assignment::Shared { policy });
                self.assign(Change { target: Target::Container(name), to })?;
            }
            Request::Apply { changes } | Request::Try { changes, .. } => changes.into_iter().try_for_each(|change| self.assign(change))?,
            _ => return Err("this request does not change the configuration".into()),
        }
        // A target's own policy goes when the target moves on to another one.
        let in_use: Vec<(Target, String)> = self.assignments().map(|(t, p)| (t, p.to_string())).collect();
        self.policies.retain(|p| match &p.owner {
            Some(owner) => in_use.iter().any(|(target, policy)| target == owner && *policy == p.id),
            None => true,
        });
        self.validate()
    }

    fn put_policy(&mut self, policy: Policy) {
        match self.policies.iter_mut().find(|p| p.id == policy.id) {
            Some(slot) => *slot = policy,
            None => self.policies.push(policy),
        }
    }

    fn assign(&mut self, change: Change) -> Result<(), String> {
        let id = match change.to {
            Assignment::Unfenced => None,
            Assignment::Shared { policy } => Some(policy),
            Assignment::Own { policy } => {
                let taken = self.policy(&policy.id).is_some_and(|p| p.owner.as_ref() != Some(&change.target));
                if taken || policy.owner.as_ref() != Some(&change.target) {
                    return Err(format!("policy id \"{}\" belongs to something else", policy.id));
                }
                let id = policy.id.clone();
                self.put_policy(policy);
                Some(id)
            }
        };
        match (change.target, id) {
            (Target::Container(name), Some(id)) => drop(self.containers.insert(name, id)),
            (Target::Container(name), None) => drop(self.containers.remove(&name)),
            (Target::App(app), Some(id)) => {
                let app = self.apps.iter_mut().find(|a| a.id == app).ok_or("there is no such application")?;
                app.policy = id;
            }
            (Target::App(_), None) => return Err("an application always needs a policy".into()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(target: &Target, id: &str) -> Change {
        let mut policy = Config::default().policies.remove(0);
        (policy.id, policy.owner) = (id.into(), Some(target.clone()));
        Change { target: target.clone(), to: Assignment::Own { policy } }
    }

    #[test]
    fn own_policies_come_and_go_with_their_target() {
        let web = Target::Container("web".into());
        let mut c = Config::default();
        c.update(Request::Apply { changes: vec![own(&web, "web")] }).unwrap();
        assert_eq!(c.containers["web"], "web");
        c.update(Request::AssignContainer { name: "web".into(), policy: Some("offline".into()) }).unwrap();
        assert!(c.policy("web").is_none());
        assert!(c.policy("offline").is_some());
    }

    #[test]
    fn own_policies_cannot_be_borrowed_or_replace_shared_ones() {
        let (web, db) = (Target::Container("web".into()), Target::Container("db".into()));
        let mut c = Config::default();
        assert!(c.clone().update(Request::Apply { changes: vec![own(&web, "offline")] }).is_err());
        c.update(Request::Apply { changes: vec![own(&web, "web")] }).unwrap();
        assert!(c.clone().update(Request::Apply { changes: vec![own(&db, "web")] }).is_err());
        let borrow = Change { target: db, to: Assignment::Shared { policy: "web".into() } };
        assert!(c.update(Request::Apply { changes: vec![borrow] }).is_err());
    }
}
