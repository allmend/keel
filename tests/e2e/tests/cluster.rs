//! Three-node cluster: formation and voter promotion, config push through the
//! leader, remote control over mTLS on every node, stepdown and the quorum
//! probe, removing a member for good, and node identity — an ID generated once and kept, a node that moves
//! to a new address, and a copied state directory. node2 joins through the
//! bootstrap node and node3 through node2, so every stack admits one node
//! through a follower, which holds the replicated cluster CA.
//!
//! Each node's `node.hcl` names the member it joins through (node1 has none:
//! it starts the cluster). A node reads extra flags from `nodeN.args` (so a
//! test can restart it with `--force-new-cluster`), keeps `/var/lib/keel` on a
//! named volume (so a test can reach a stopped node's Raft store), and has its
//! config directory bind-mounted from `nodeN-config/` (so a test can read what
//! the node wrote, or edit it).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use keel_control::ControlRequest;
use keel_e2e::{
    http_get, pebble_root, pebble_service, served_certificate, wait_until, Control, Runtime, Stack, PEBBLE_ACME,
};
use serde_json::Value;

const NODES: [&str; 3] = ["node1", "node2", "node3"];
const SECRET: &str = "e2e-cluster-secret";
const NODE_ID_FILE: &str = "/var/lib/keel/node_id";
/// uid of `nobody` in the debian image.
const NOBODY: u32 = 65534;
const PEBBLE_IP: &str = "172.29.83.30";

fn ip(node: &str) -> String {
    format!("172.29.83.1{}", &node[4..])
}

/// The member a node joins through: node1 starts the cluster, node2 joins
/// through node1, node3 and node4 through node2.
fn joins_through(node: &str) -> Option<&'static str> {
    match node {
        "node1" => None,
        "node2" => Some("node1"),
        _ => Some("node2"),
    }
}

fn node_file(node: &str, advertise_ip: &str) -> String {
    node_hcl(advertise_ip, joins_through(node))
}

/// The stack; `extra` is appended to `services:`.
fn compose(extra: &str) -> String {
    let mut s = format!(
        r#"
networks:
  net:
    ipam:
      config:
        - subnet: 172.29.83.0/24
services:
  backend:
    image: traefik/whoami
    networks: {{ net: {{ ipv4_address: 172.29.83.20 }} }}
{extra}"#,
    );
    for node in NODES {
        s.push_str(&format!(
            r#"  {node}:
    image: {{image}}
    init: true
    entrypoint: ["sh", "-c", "exec /usr/local/bin/keel $$(cat /etc/keel/args)"]
    environment: [NO_COLOR=1]
    volumes: ["./{node}.hcl:/etc/keel/node.hcl:ro", "./{node}-config:/etc/keel/config", "./{node}.args:/etc/keel/args:ro", "{node}-state:/var/lib/keel"]
    ports: ["80", "443", "10789"]
    networks: {{ net: {{ ipv4_address: {ip} }} }}
"#,
            ip = ip(node)
        ));
    }
    // node4 waits for a node ID file before it starts keel, so a test can
    // give it a copy of another node's state first. It joins through node2.
    s.push_str(&format!(
        r#"  node4:
    image: {{image}}
    init: true
    entrypoint: ["sh", "-c", "while [ ! -s {NODE_ID_FILE} ]; do sleep 0.2; done; exec /usr/local/bin/keel"]
    environment: [NO_COLOR=1]
    volumes: ["./node4.hcl:/etc/keel/node.hcl:ro", "./node4-config:/etc/keel/config"]
    networks: {{ net: {{ ipv4_address: 172.29.83.14 }} }}
volumes:
  node1-state: {{}}
  node2-state: {{}}
  node3-state: {{}}
"#
    ));
    s
}

/// The node file: binds the unspecified address and announces the node's own
/// IP, so every test exercises the difference between `addr` and `advertise`.
fn node_hcl(advertise_ip: &str, join: Option<&str>) -> String {
    let join = join.map(|n| format!("  join      = [\"{}:7654\"]\n", ip(n))).unwrap_or_default();
    format!(
        r#"
keel {{
  workers = 2
  user    = "nobody"
  group   = "nogroup"
}}

control {{
  remote {{
    address = "0.0.0.0:10789"
  }}
}}

cluster {{
  addr      = "0.0.0.0:7654"
  advertise = "{advertise_ip}:7654"
  secret    = "{SECRET}"
{join}}}
"#
    )
}

/// The replicated config's `keel.hcl`, with `extra_vhosts` before the catch-all.
fn lb_config(extra_vhosts: &str) -> String {
    format!(
        r#"
listener "http" {{
  protocol  = "http"
  addresses = ["0.0.0.0"]
  port      = 80
}}

listener "https" {{
  protocol  = "https"
  addresses = ["0.0.0.0"]
  port      = 443
}}

pool "web" {{
  backend "172.29.83.20:80" {{}}
}}
{extra_vhosts}
vhost "*" {{
  pool = "web"
}}
"#
    )
}

/// A vhost serving `pool` "web" with `tls` as its tls block's body.
fn tls_vhost(host: &str, tls: &str) -> String {
    format!("\nvhost \"{host}\" {{\n  pool = \"web\"\n\n  tls {{\n{tls}  }}\n}}\n")
}

const MARKER_VHOST: &str =
    "\nvhost \"pushed.test\" {\n  default_action {\n    status = 418\n    body   = \"pushed\"\n  }\n}\n";

fn file_set(entries: &[(&str, String)]) -> keel_control::FileSet {
    entries.iter().map(|(p, t)| (p.to_string(), t.clone())).collect()
}

struct Cluster {
    stack: Stack,
    control: Control,
    /// Node name → node ID, as each node reports it.
    ids: BTreeMap<String, u64>,
}

impl Cluster {
    /// Three nodes up, every one a voter, and operator credentials that work
    /// against any node.
    fn up(name: &str) -> Result<Cluster> {
        Cluster::up_with(name, "", &[("keel.hcl", lb_config(""))])
    }

    /// [`Cluster::up`] with `extra` services and `config` as every node's
    /// config directory.
    fn up_with(name: &str, extra: &str, config: &[(&str, String)]) -> Result<Cluster> {
        let mut files: Vec<(String, String)> = vec![
            ("node4.hcl".into(), node_file("node4", "172.29.83.14")),
            ("node4-config/keel.hcl".into(), lb_config("")),
        ];
        for node in NODES {
            files.push((format!("{node}.hcl"), node_file(node, &ip(node))));
            files.push((format!("{node}.args"), String::new()));
            files.extend(config.iter().map(|(f, text)| (format!("{node}-config/{f}"), text.clone())));
        }
        let files: Vec<(&str, String)> = files.iter().map(|(f, text)| (f.as_str(), text.clone())).collect();
        let stack = Stack::up(name, &compose(extra), &files)?;

        // The control CA reaches every node through Raft and is written to
        // ca_dir; credentials must be signed by that CA, not a local one.
        wait_until("control CA on node1", Duration::from_secs(60), || {
            let out = stack.exec("node1", &["test", "-f", "/var/lib/keel/control/ca.crt"])?;
            Ok(out.status.success().then_some(()))
        })?;
        let out = stack.exec("node1", &["keel", "credentials", "create", "e2e", "--endpoint", "127.0.0.1:1"])?;
        anyhow::ensure!(out.status.success(), "credentials create: {}", String::from_utf8_lossy(&out.stderr));
        let control = Control::from_keelconfig(&String::from_utf8_lossy(&out.stdout))?;
        let mut cluster = Cluster { stack, control, ids: BTreeMap::new() };

        wait_until(
            "three voters",
            Duration::from_secs(90),
            || Ok((cluster.voters("node1")?.len() == 3).then_some(())),
        )?;
        // Followers adopt the cluster's control CA once the leader has
        // committed it; until then they reject these credentials.
        for node in NODES {
            let id = wait_until(&format!("{node} accepts the credentials"), Duration::from_secs(30), || {
                Ok(cluster.node_id(node).ok())
            })?;
            cluster.ids.insert(node.to_owned(), id);
        }
        // The control worker answers before its workers do: `status` right
        // after a join is "no worker answered" until their sockets exist.
        for node in NODES {
            wait_until(&format!("{node}'s workers answer"), Duration::from_secs(30), || {
                Ok(cluster.request(node, &ControlRequest::Status).ok())
            })?;
        }
        Ok(cluster)
    }

    fn control_addr(&self, node: &str) -> Result<SocketAddr> {
        self.stack.addr(node, 10789)
    }

    fn request(&self, node: &str, request: &ControlRequest) -> Result<Value> {
        self.control.request(self.control_addr(node)?, request)
    }

    fn status(&self, node: &str) -> Result<Value> {
        self.request(node, &ControlRequest::ClusterStatus)
    }

    fn node_id(&self, node: &str) -> Result<u64> {
        self.status(node)?["node_id"].as_u64().context("node_id in cluster status")
    }

    fn id(&self, node: &str) -> u64 {
        self.ids[node]
    }

    fn name(&self, id: u64) -> Result<String> {
        self.ids.iter().find(|(_, v)| **v == id).map(|(k, _)| k.clone()).with_context(|| format!("no node has ID {id}"))
    }

    fn leader(&self) -> Result<String> {
        let id = wait_until("a leader", Duration::from_secs(30), || {
            let status = self.status("node1").or_else(|_| self.status("node2"))?;
            Ok(status["leader_id"].as_u64())
        })?;
        self.name(id)
    }

    /// Members as `id → (role, addr)`, as `node` sees them.
    fn membership(&self, node: &str) -> Result<BTreeMap<u64, (String, String)>> {
        let status = self.status(node)?;
        let members = status["membership"].as_array().context("membership")?;
        Ok(members
            .iter()
            .filter_map(|m| {
                let id = m["id"].as_u64()?;
                Some((id, (m["role"].as_str()?.to_owned(), m["addr"].as_str()?.to_owned())))
            })
            .collect())
    }

    fn members(&self, node: &str) -> Result<Vec<u64>> {
        Ok(self.membership(node)?.into_keys().collect())
    }

    fn voters(&self, node: &str) -> Result<Vec<u64>> {
        Ok(self.membership(node)?.into_iter().filter(|(_, (role, _))| role == "voter").map(|(id, _)| id).collect())
    }

    fn all_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.ids.values().copied().collect();
        ids.sort();
        ids
    }

    /// Restart `node` with other start flags.
    fn restart_with(&self, node: &str, args: &str) -> Result<()> {
        self.stack.stop(node)?;
        // Written from inside Docker: a file written on the host side can
        // still read as its old content in the container that starts next.
        self.stack.write_node_file(&format!("{node}.args"), args)?;
        self.stack.start(node)
    }

    fn logged(&self, node: &str, text: &str) -> Result<bool> {
        Ok(self.stack.logs(node)?.contains(text))
    }

    /// Push a config with a `pushed.test` vhost answering 418, through the leader.
    fn push_marker(&self) -> Result<()> {
        let leader = self.leader()?;
        self.push(&leader, file_set(&[("keel.hcl", lb_config(MARKER_VHOST))]))?;
        Ok(())
    }

    fn push(&self, node: &str, files: keel_control::FileSet) -> Result<Value> {
        self.request(node, &ControlRequest::ConfigPush { files })
    }

    fn not_serving_marker(&self, node: &str) -> Result<()> {
        let addr = self.stack.addr(node, 80)?;
        wait_until(&format!("no pushed vhost on {node}"), Duration::from_secs(60), || {
            Ok(http_get(addr, "pushed.test", "/").ok().filter(|(s, _)| *s == 200))
        })?;
        Ok(())
    }

    fn serves_marker(&self, node: &str) -> Result<()> {
        let addr = self.stack.addr(node, 80)?;
        wait_until(&format!("pushed vhost on {node}"), Duration::from_secs(60), || {
            Ok(http_get(addr, "pushed.test", "/").ok().filter(|(s, _)| *s == 418))
        })?;
        Ok(())
    }

    fn wait_for_voters(&self, from: &str, ids: &[u64]) -> Result<()> {
        let mut want = ids.to_vec();
        want.sort();
        wait_until(&format!("voters {want:?}"), Duration::from_secs(90), || {
            Ok((self.voters(from).ok() == Some(want.clone())).then_some(()))
        })
    }

    /// A file of `node`'s config directory, read inside the node: the
    /// directory belongs to the node's user and is private to it.
    fn config_file(&self, node: &str, rel: &str) -> Result<Option<String>> {
        let path = format!("/etc/keel/config/{rel}");
        let out = self.stack.exec(node, &["sh", "-c", &format!("test -f {path} && cat {path}")])?;
        Ok(out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned()))
    }

    fn read_node_id_file(&self, node: &str) -> Result<String> {
        let out = self.stack.exec(node, &["cat", NODE_ID_FILE])?;
        anyhow::ensure!(out.status.success(), "cat {NODE_ID_FILE} on {node} failed");
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

#[test]
#[ignore = "needs Docker"]
fn three_nodes_form_a_cluster_of_voters() -> Result<()> {
    let cluster = Cluster::up("cluster-form")?;
    let mut distinct = cluster.all_ids();
    distinct.dedup();
    assert_eq!(distinct.len(), 3, "three different node IDs: {:?}", cluster.ids);
    for node in NODES {
        assert_eq!(cluster.members(node)?, cluster.all_ids(), "{node} sees all three members");
        let (status, _) = http_get(cluster.stack.addr(node, 80)?, "e2e.test", "/")?;
        assert_eq!(status, 200, "{node} serves traffic");
        // Bound on 0.0.0.0, announced on its own address.
        let (_, addr) = &cluster.membership("node1")?[&cluster.id(node)];
        assert_eq!(addr, &format!("{}:7654", ip(node)), "{node} is registered at its advertised address");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn config_pushed_to_the_leader_reaches_every_node() -> Result<()> {
    let cluster = Cluster::up("cluster-push")?;
    let leader = cluster.leader()?;

    cluster.push(&leader, file_set(&[("keel.hcl", lb_config(MARKER_VHOST))]))?;

    for node in NODES {
        let addr = cluster.stack.addr(node, 80)?;
        wait_until(&format!("pushed vhost on {node}"), Duration::from_secs(30), || {
            Ok(http_get(addr, "pushed.test", "/").ok().filter(|(s, _)| *s == 418))
        })?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn remote_control_answers_on_every_node_and_requires_a_client_certificate() -> Result<()> {
    let cluster = Cluster::up("cluster-control")?;
    for node in NODES {
        let status = cluster.request(node, &ControlRequest::Status)?;
        assert!(status["pools"].is_array(), "{node} answers status: {status}");

        let refused = cluster.control.request_without_client_cert(cluster.control_addr(node)?, &ControlRequest::Status);
        assert!(refused.is_err(), "{node} accepted a client without a certificate");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn every_node_runs_a_root_master_a_control_worker_and_unprivileged_workers() -> Result<()> {
    let cluster = Cluster::up("cluster-privileges")?;
    let control_uid: u32 = {
        let out = cluster.stack.exec("node1", &["id", "-u", "keel-control"])?;
        String::from_utf8_lossy(&out.stdout).trim().parse()?
    };
    for node in NODES {
        let procs = cluster.stack.procs(node)?;
        let keel: Vec<_> = procs.iter().filter(|p| p.cmd.starts_with("/usr/local/bin/keel")).collect();
        let master = keel.iter().find(|p| !keel.iter().any(|q| q.pid == p.ppid)).expect("a master");
        assert_eq!(master.uid, 0, "{node}: the master binds as root");
        let children: Vec<_> = keel.iter().filter(|p| p.ppid == master.pid).collect();
        assert_eq!(children.iter().filter(|p| p.uid == control_uid).count(), 1, "{node}: one control worker: {keel:?}");
        assert!(children.iter().any(|p| p.uid == NOBODY), "{node}: workers run as nobody: {keel:?}");
        assert!(children.iter().all(|p| p.uid != 0), "{node}: no child runs as root: {keel:?}");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn stepdown_of_a_follower_is_forwarded_then_the_leader_steps_down() -> Result<()> {
    let cluster = Cluster::up("cluster-stepdown")?;
    let leader = cluster.leader()?;
    let follower = NODES.iter().find(|n| **n != leader).expect("a follower").to_string();

    // Sent to the follower over remote control; the removal is committed by the leader.
    cluster.request(&follower, &ControlRequest::ClusterStepdown { force: false })?;
    wait_until("follower removed", Duration::from_secs(30), || {
        Ok((!cluster.members(&leader)?.contains(&cluster.id(&follower))).then_some(()))
    })?;

    let remaining = NODES.iter().find(|n| **n != leader && **n != follower).expect("third node").to_string();
    cluster.request(&leader, &ControlRequest::ClusterStepdown { force: false })?;
    wait_until("leader removed, remaining node leads", Duration::from_secs(30), || {
        let status = cluster.status(&remaining)?;
        let members = cluster.members(&remaining)?;
        Ok((!members.contains(&cluster.id(&leader)) && status["leader_id"].as_u64() == Some(cluster.id(&remaining)))
            .then_some(()))
    })?;

    let (status, _) = http_get(cluster.stack.addr(&remaining, 80)?, "e2e.test", "/")?;
    assert_eq!(status, 200, "remaining node still serves");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn stepdown_is_refused_when_the_rest_would_lose_quorum() -> Result<()> {
    let cluster = Cluster::up("cluster-quorum")?;
    let leader = cluster.leader()?;
    let others: Vec<&str> = NODES.iter().copied().filter(|n| *n != leader).collect();
    let (leaving, stopped) = (others[0], others[1]);

    // With `stopped` down, removing `leaving` leaves {leader, stopped}: one of two reachable.
    cluster.stack.stop(stopped)?;
    let refused = cluster.request(leaving, &ControlRequest::ClusterStepdown { force: false });
    let err = refused.expect_err("stepdown without quorum must be refused").to_string();
    assert!(err.to_lowercase().contains("quorum"), "refusal names quorum: {err}");
    assert!(cluster.members(&leader)?.contains(&cluster.id(leaving)), "{leaving} is still a member");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn node_id_survives_a_restart() -> Result<()> {
    let cluster = Cluster::up("cluster-restart")?;
    let before = cluster.read_node_id_file("node3")?;
    assert_eq!(before, cluster.id("node3").to_string(), "the file holds the ID the node reports");

    cluster.stack.stop("node3")?;
    cluster.stack.start("node3")?;
    wait_until("node3 back as a voter under its ID", Duration::from_secs(90), || {
        let back = cluster.node_id("node3").ok() == Some(cluster.id("node3"));
        Ok((back && cluster.voters("node1")?.len() == 3).then_some(()))
    })?;
    assert_eq!(cluster.read_node_id_file("node3")?, before, "node ID file unchanged");
    assert_eq!(cluster.members("node1")?, cluster.all_ids(), "no member added or lost");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_removed_member_stays_out() -> Result<()> {
    let cluster = Cluster::up("cluster-remove")?;
    let leader = cluster.leader()?;
    let others: Vec<&str> = NODES.iter().copied().filter(|n| *n != leader).collect();
    let (gone, asker) = (others[0], others[1]);
    let gone_id = cluster.id(gone);

    // The member dies; the removal is sent to a follower and forwarded.
    cluster.stack.stop(gone)?;
    let reply = cluster.request(asker, &ControlRequest::ClusterRemove { node_id: gone_id })?;
    let message = reply["message"].as_str().unwrap_or_default().to_owned();
    assert!(message.contains("2 voters remain, quorum 2"), "{message}");
    assert!(message.contains(&format!("keel-node-{gone_id} refused")), "{message}");
    let rest = [cluster.id(&leader), cluster.id(asker)];
    for node in [leader.as_str(), asker] {
        cluster.wait_for_voters(node, &rest)?;
    }
    let listed = cluster.stack.exec(asker, &["cat", "/var/lib/keel/members.hcl"])?;
    assert!(!String::from_utf8_lossy(&listed.stdout).contains(&gone_id.to_string()), "members.hcl updated");

    // It comes back with its state: the others refuse it, and writes still
    // commit with two voters.
    cluster.stack.start(gone)?;
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(
        cluster.voters(&leader)?,
        {
            let mut v = rest.to_vec();
            v.sort();
            v
        },
        "it is not let back in"
    );
    cluster.push(&leader, file_set(&[("keel.hcl", lb_config(MARKER_VHOST))]))?;

    // It lost its state and tries to join under its old ID: refused, naming the fix.
    cluster.stack.stop(gone)?;
    cluster.stack.on_volume(&format!("{gone}-state"), "rm -rf /state/raft")?;
    cluster.stack.start(gone)?;
    wait_until("the join is refused", Duration::from_secs(60), || {
        Ok(cluster.logged(gone, &format!("node {gone_id} was removed from this cluster"))?.then_some(()))
    })?;
    assert!(cluster.logged(gone, "delete node_id and raft/")?);
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn removing_the_leader_hands_over_leadership() -> Result<()> {
    let cluster = Cluster::up("cluster-remove-leader")?;
    let leader = cluster.leader()?;
    let follower = NODES.iter().copied().find(|n| *n != leader).expect("a follower");
    cluster.request(follower, &ControlRequest::ClusterRemove { node_id: cluster.id(&leader) })?;
    wait_until("a new leader among the other two", Duration::from_secs(30), || {
        let status = cluster.status(follower)?;
        let new = status["leader_id"].as_u64().filter(|id| *id != cluster.id(&leader));
        Ok(new.filter(|_| cluster.voters(follower).is_ok_and(|v| v.len() == 2)))
    })?;
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn demote_hands_leadership_to_another_voter() -> Result<()> {
    let cluster = Cluster::up("cluster-demote")?;
    let leader = cluster.leader()?;
    let old = cluster.id(&leader);
    let follower = NODES.iter().copied().find(|n| *n != leader).expect("a follower");
    let err = cluster.request(follower, &ControlRequest::ClusterDemote).expect_err("a follower").to_string();
    assert!(err.contains("this node is not the leader"), "{err}");

    let answer = cluster.request(&leader, &ControlRequest::ClusterDemote)?;
    let new = answer["leader_id"].as_u64().expect("the new leader");
    assert_ne!(new, old, "{answer}");
    for node in NODES {
        wait_until(&format!("{node} follows the new leader"), Duration::from_secs(30), || {
            Ok((cluster.status(node)?["leader_id"].as_u64() == Some(new)).then_some(()))
        })?;
    }
    assert_eq!(cluster.voters(&leader)?.len(), 3, "the old leader stays a voter");
    cluster.push_marker()?;
    for node in NODES {
        cluster.serves_marker(node)?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn an_upgraded_leader_hands_leadership_over_first() -> Result<()> {
    let cluster = Cluster::up("cluster-upgrade-leader")?;
    let leader = cluster.leader()?;
    let old = cluster.id(&leader);
    let follower = NODES.iter().copied().find(|n| *n != leader).expect("a follower");

    let out = cluster.stack.exec(&leader, &["keel", "upgrade"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    wait_until("a new leader among the other two", Duration::from_secs(30), || {
        Ok(cluster.status(follower)?["leader_id"].as_u64().filter(|id| *id != old))
    })?;
    // Handed over, not found missing after an election timeout.
    assert!(cluster.logged(&leader, "cluster: leadership handed over")?, "the old leader handed over");

    wait_until("the upgrade", Duration::from_secs(60), || {
        Ok(cluster.logged(&leader, "master: upgrade complete")?.then_some(()))
    })?;
    // The same member again, with its store: three voters, and it follows.
    wait_until("the upgraded node follows the new leader", Duration::from_secs(30), || {
        let status = cluster.status(&leader).ok();
        let follows = status.and_then(|s| s["leader_id"].as_u64()).is_some_and(|id| id != old);
        Ok((follows && cluster.voters(&leader).is_ok_and(|v| v.len() == 3)).then_some(()))
    })?;
    assert_eq!(cluster.node_id(&leader)?, old);
    cluster.push_marker()?;
    for node in NODES {
        cluster.serves_marker(node)?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_node_that_moves_to_a_new_address_keeps_its_id() -> Result<()> {
    let cluster = Cluster::up("cluster-readdress")?;
    let id = cluster.id("node3");
    let new_ip = "172.29.83.23";

    cluster.stack.stop("node3")?;
    cluster.stack.write_file("node3.hcl", &node_hcl(new_ip, joins_through("node3")))?;
    cluster.stack.set_ip("node3", new_ip)?;
    cluster.stack.start("node3")?;

    let want = format!("{new_ip}:7654");
    wait_until("node3 a voter at its new address", Duration::from_secs(90), || {
        let members = cluster.membership("node1")?;
        let moved = members.get(&id).is_some_and(|(role, addr)| role == "voter" && *addr == want);
        Ok((moved && members.len() == 3).then_some(()))
    })?;
    assert_eq!(cluster.node_id("node3")?, id, "node3 kept its ID");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_copied_state_directory_is_refused() -> Result<()> {
    let cluster = Cluster::up("cluster-clone")?;
    let copied = cluster.read_node_id_file("node2")?;

    // node4 starts keel as soon as it holds node2's ID, while node2 is alive.
    let write = format!("mkdir -p /var/lib/keel && printf '%s\\n' {copied} > {NODE_ID_FILE}");
    let out = cluster.stack.exec("node4", &["sh", "-c", &write])?;
    anyhow::ensure!(out.status.success(), "write node ID on node4: {}", String::from_utf8_lossy(&out.stderr));

    let line = wait_until("node4's join refused", Duration::from_secs(60), || {
        let logs = cluster.stack.logs("node4")?;
        Ok(logs.lines().find(|l| l.contains("join rejected")).map(str::to_owned))
    })?;
    assert!(line.contains(&format!("{}:7654", ip("node2"))), "refusal names the member's address: {line}");
    assert!(line.contains("172.29.83.14:7654"), "refusal names the joiner's address: {line}");
    assert_eq!(cluster.members("node1")?, cluster.all_ids(), "membership unchanged");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_follower_admits_a_joiner() -> Result<()> {
    let cluster = Cluster::up("cluster-follower-join")?;
    assert_ne!(cluster.leader()?, "node2", "node2 is a follower");

    // A fresh identity for node4, which joins through node2.
    let id: u64 = 4_242_424_242;
    let out =
        cluster.stack.exec("node4", &["sh", "-c", &format!("mkdir -p /var/lib/keel && echo {id} > {NODE_ID_FILE}")])?;
    anyhow::ensure!(out.status.success(), "write node ID on node4: {}", String::from_utf8_lossy(&out.stderr));

    wait_until("node4 a voter", Duration::from_secs(90), || {
        let members = cluster.membership("node1")?;
        let voter = members.get(&id).is_some_and(|(role, addr)| role == "voter" && addr == "172.29.83.14:7654");
        Ok((voter && members.len() == 4).then_some(()))
    })?;
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn members_file_lists_the_cluster() -> Result<()> {
    let cluster = Cluster::up("cluster-members")?;
    let out = cluster.stack.exec("node2", &["cat", "/var/lib/keel/members.hcl"])?;
    let text = String::from_utf8_lossy(&out.stdout);
    for node in NODES {
        assert!(text.contains(&format!("member \"{}\" {{", cluster.id(node))), "{node} listed:\n{text}");
        assert!(text.contains(&format!("{}:7654", ip(node))), "{node}'s address listed:\n{text}");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_node_restarts_from_its_stored_state_without_join() -> Result<()> {
    let cluster = Cluster::up("cluster-restore")?;
    cluster.stack.stop("node3")?;
    cluster.stack.write_file("node3.hcl", &node_hcl(&ip("node3"), None))?;
    cluster.stack.start("node3")?;
    wait_until("node3 restored", Duration::from_secs(60), || {
        Ok(cluster.logged("node3", "restarting from stored state")?.then_some(()))
    })?;
    cluster.wait_for_voters("node1", &cluster.all_ids())?;
    assert_eq!(cluster.node_id("node3")?, cluster.id("node3"));
    assert!(!cluster.logged("node1", "lost its state")?, "node3 did not have to rejoin");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_full_cluster_restart_recovers_membership_and_config() -> Result<()> {
    let cluster = Cluster::up("cluster-full-restart")?;
    cluster.push_marker()?;
    cluster.serves_marker("node3")?;

    for node in NODES {
        cluster.stack.stop(node)?;
    }
    for node in NODES {
        cluster.stack.start(node)?;
    }
    cluster.wait_for_voters("node2", &cluster.all_ids())?;
    for node in NODES {
        cluster.serves_marker(node)?;
        assert_eq!(cluster.node_id(node)?, cluster.id(node), "{node} kept its ID");
    }
    // Stored state wins: node1 started the cluster once and does not again.
    assert!(cluster.logged("node1", "restarting from stored state")?);
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_damaged_store_is_set_aside_and_the_node_rejoins_without_losing_committed_entries() -> Result<()> {
    let cluster = Cluster::up("cluster-damaged")?;
    cluster.push_marker()?;
    cluster.serves_marker("node3")?;

    cluster.stack.stop("node3")?;
    cluster.stack.on_volume("node3-state", "printf 'not a store' > /state/raft/store.redb")?;
    cluster.stack.start("node3")?;

    // Traffic first: node3 serves from its local config while it rejoins.
    let addr = cluster.stack.addr("node3", 80)?;
    wait_until("node3 serving", Duration::from_secs(60), || {
        Ok(http_get(addr, "e2e.test", "/").ok().filter(|(s, _)| *s == 200))
    })?;
    assert!(cluster.logged("node3", "Raft store unreadable")?);
    let listing = cluster.stack.on_volume("node3-state", "ls /state")?;
    assert!(listing.contains("raft.corrupt-"), "store kept for inspection: {listing}");

    cluster.wait_for_voters("node1", &cluster.all_ids())?;
    assert_eq!(cluster.node_id("node3")?, cluster.id("node3"), "node3 kept its ID");
    assert!(cluster.logged("node1", "lost its state or moved")?, "rejoined through remove and learner");
    cluster.serves_marker("node3")?;
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn forced_recovery_makes_the_survivor_the_only_member() -> Result<()> {
    let cluster = Cluster::up("cluster-force")?;
    cluster.push_marker()?;
    cluster.serves_marker("node1")?;

    cluster.stack.stop("node2")?;
    cluster.stack.stop("node3")?;
    cluster.restart_with("node1", "--force-new-cluster")?;

    let id = cluster.id("node1");
    cluster.wait_for_voters("node1", &[id])?;
    wait_until("node1 leads", Duration::from_secs(30), || {
        Ok((cluster.status("node1")?["leader_id"].as_u64() == Some(id)).then_some(()))
    })?;
    assert_eq!(cluster.members("node1")?, vec![id], "the others are gone from the membership");
    cluster.serves_marker("node1")?;
    // Writes commit again.
    cluster.push("node1", file_set(&[("keel.hcl", lb_config(""))]))?;
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_pushed_file_set_is_written_to_every_config_directory_and_replaces_it() -> Result<()> {
    let cluster = Cluster::up("config-files")?;
    let leader = cluster.leader()?;
    let follower = NODES.iter().find(|n| **n != leader).expect("a follower").to_string();

    // Pushed through a follower: forwarded to the leader.
    let marker = MARKER_VHOST.to_owned();
    let reply =
        cluster.push(&follower, file_set(&[("keel.hcl", lb_config("")), ("vhosts/pushed.hcl", marker.clone())]))?;
    assert!(reply["version"].as_u64().is_some(), "a version comes back: {reply}");
    for node in NODES {
        cluster.serves_marker(node)?;
        wait_until(&format!("{node} wrote the pushed file"), Duration::from_secs(30), || {
            Ok((cluster.config_file(node, "vhosts/pushed.hcl")?.as_deref() == Some(marker.as_str())).then_some(()))
        })?;
    }

    // A set without the file removes it everywhere.
    cluster.push(&leader, file_set(&[("keel.hcl", lb_config(""))]))?;
    for node in NODES {
        cluster.not_serving_marker(node)?;
        wait_until(&format!("{node} deleted the file"), Duration::from_secs(30), || {
            Ok(cluster.config_file(node, "vhosts/pushed.hcl")?.is_none().then_some(()))
        })?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn an_invalid_push_is_refused_and_changes_nothing() -> Result<()> {
    let cluster = Cluster::up("config-invalid")?;
    let leader = cluster.leader()?;
    let broken = lb_config("\nvhost \"broken.test\" {\n  pool = \"nowhere\"\n}\n");
    let err = cluster.push(&leader, file_set(&[("keel.hcl", broken)])).expect_err("must be refused").to_string();
    assert!(err.contains("config not pushed") && err.contains("nowhere"), "{err}");
    for node in NODES {
        assert_eq!(cluster.config_file(node, "keel.hcl")?, Some(lb_config("")), "{node} files unchanged");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_push_without_quorum_fails_at_once() -> Result<()> {
    let cluster = Cluster::up("config-no-quorum")?;
    let leader = cluster.leader()?;
    for node in NODES.iter().filter(|n| **n != leader) {
        cluster.stack.stop(node)?;
    }
    let started = std::time::Instant::now();
    let err =
        cluster.push(&leader, file_set(&[("keel.hcl", lb_config(MARKER_VHOST))])).expect_err("no quorum").to_string();
    assert!(err.contains("no quorum: 1 of 3 members reachable"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10), "failed at once, not after a commit timeout");
    let (status, _) = http_get(cluster.stack.addr(&leader, 80)?, "e2e.test", "/")?;
    assert_eq!(status, 200, "traffic unaffected");
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn sighup_pushes_the_node_config_directory() -> Result<()> {
    let cluster = Cluster::up("config-sighup")?;
    cluster.stack.write_node_file("node2-config/keel.hcl", &lb_config(MARKER_VHOST))?;
    cluster.stack.signal("node2", "HUP")?;
    for node in NODES {
        cluster.serves_marker(node)?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn files_edited_while_a_node_was_stopped_become_the_next_version() -> Result<()> {
    let cluster = Cluster::up("config-edited")?;
    // Let node3 apply the seeded version first, so it has a version to compare against.
    wait_until("node3 applied a version", Duration::from_secs(30), || {
        Ok(cluster.stack.on_volume("node3-state", "cat /state/applied_config.json").ok())
    })?;
    cluster.stack.stop("node3")?;
    cluster.stack.write_node_file("node3-config/keel.hcl", &lb_config(MARKER_VHOST))?;
    cluster.stack.start("node3")?;
    for node in NODES {
        cluster.serves_marker(node)?;
    }
    assert!(cluster.logged("node3", "config files changed while stopped")?);
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn revoke_all_locks_out_every_earlier_keelconfig() -> Result<()> {
    let cluster = Cluster::up("revoke-all")?;
    let leader = cluster.leader()?;
    let follower = NODES.iter().find(|n| **n != leader).expect("a follower").to_string();
    cluster.request(&follower, &ControlRequest::CredentialsRevokeAll)?;

    for node in NODES {
        wait_until(&format!("{node} refuses the old keelconfig"), Duration::from_secs(30), || {
            Ok(cluster.request(node, &ControlRequest::Status).is_err().then_some(()))
        })?;
    }
    // Credentials from the new CA work everywhere.
    let out = cluster.stack.exec("node1", &["keel", "credentials", "create", "e2e2", "--endpoint", "127.0.0.1:1"])?;
    let fresh = Control::from_keelconfig(&String::from_utf8_lossy(&out.stdout))?;
    for node in NODES {
        let addr = cluster.stack.addr(node, 10789)?;
        wait_until(&format!("{node} accepts the new keelconfig"), Duration::from_secs(30), || {
            Ok(fresh.request(addr, &ControlRequest::Status).ok())
        })?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_certificate_pushed_as_a_file_is_served_on_every_node_and_leaves_with_it() -> Result<()> {
    let cluster = Cluster::up("config-cert-file")?;
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["tls.test".to_owned()])?.self_signed(&key)?;
    let vhost = &tls_vhost("tls.test", "    cert = \"certs/tls.crt\"\n    key  = \"certs/tls.key\"\n");

    // The certificate exists only in the pushed set; no node has it on disk.
    cluster.push(
        &cluster.leader()?,
        file_set(&[
            ("keel.hcl", lb_config(vhost)),
            ("certs/tls.crt", cert.pem()),
            ("certs/tls.key", key.serialize_pem()),
        ]),
    )?;
    for node in NODES {
        let addr = cluster.stack.addr(node, 443)?;
        wait_until(&format!("{node} serves the pushed certificate"), Duration::from_secs(60), || {
            Ok(served_certificate(addr, "tls.test").ok().filter(|der| der == cert.der().as_ref()))
        })?;
        assert!(cluster.config_file(node, "certs/tls.crt")?.is_some(), "{node} wrote it");
    }

    // A set without the vhost and the files removes both everywhere.
    cluster.push(&cluster.leader()?, file_set(&[("keel.hcl", lb_config(""))]))?;
    for node in NODES {
        wait_until(&format!("{node} dropped the certificate files"), Duration::from_secs(60), || {
            Ok(cluster.config_file(node, "certs/tls.key")?.is_none().then_some(()))
        })?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn every_leader_uses_the_one_acme_account_the_cluster_holds() -> Result<()> {
    // The leader renews on every check (PEBBLE_ACME), so a new leader needs
    // the account without anyone restarting it.
    let vhost = &tls_vhost("acme.test", "    acme = \"test\"\n");
    let config =
        [("keel.hcl", format!("{}{PEBBLE_ACME}", lb_config(vhost))), ("certs/pebble.minica.pem", pebble_root()?)];
    let cluster = Cluster::up_with("acme-account", &pebble_service(PEBBLE_IP), &config)?;
    let first = cluster.leader()?;
    wait_until(&format!("{first} commits the account"), Duration::from_secs(120), || {
        Ok(cluster.logged(&first, "acme: account committed to the cluster")?.then_some(()))
    })?;

    let account = |node: &str| -> Result<Option<String>> {
        let out = cluster.stack.exec(node, &["cat", "/var/lib/keel/acme/test/account.json"])?;
        Ok(out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned()))
    };
    let committed = wait_until("the leader's account file", Duration::from_secs(10), || account(&first))?;
    for node in NODES {
        wait_until(&format!("{node} holds the cluster's account"), Duration::from_secs(90), || {
            Ok((account(node)?.as_ref() == Some(&committed)).then_some(()))
        })?;
    }

    // The next leader renews with the same account instead of registering one.
    cluster.stack.stop(&first)?;
    let rest: Vec<&str> = NODES.into_iter().filter(|n| *n != first).collect();
    let next = wait_until("a new leader", Duration::from_secs(60), || {
        let status = cluster.status(rest[0]).or_else(|_| cluster.status(rest[1]))?;
        Ok(status["leader_id"].as_u64().filter(|id| *id != cluster.id(&first)))
    })?;
    let next = cluster.name(next)?;
    wait_until(&format!("{next} renews with the cluster's account"), Duration::from_secs(180), || {
        let logs = cluster.stack.logs(&next)?;
        let using = logs.find("acme: using the cluster's account");
        Ok(using.filter(|at| logs[*at..].contains("acme: certificate issued")).map(drop))
    })?;
    cluster.stack.start(&first)?;

    let registered: usize = NODES
        .into_iter()
        .map(|n| cluster.stack.logs(n).map(|l| l.matches("acme: account registered").count()))
        .sum::<Result<usize>>()?;
    assert_eq!(registered, 1, "one account registered in the cluster's lifetime");
    for node in NODES {
        assert_eq!(account(node)?.as_ref(), Some(&committed), "{node} keeps the cluster's account");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn acme_follows_pushed_config_and_a_vhost_switches_to_acme_live() -> Result<()> {
    let byo =
        |host: &str| tls_vhost(host, &format!("    cert = \"certs/{host}.crt\"\n    key  = \"certs/{host}.key\"\n"));
    let acme = |host: &str| tls_vhost(host, "    acme = \"test\"\n");
    let cert = |host: &str| -> Result<(String, String, Vec<u8>)> {
        let key = rcgen::KeyPair::generate()?;
        let cert = rcgen::CertificateParams::new(vec![host.to_owned()])?.self_signed(&key)?;
        Ok((cert.pem(), key.serialize_pem(), cert.der().to_vec()))
    };
    let (gone_crt, gone_key, _) = cert("gone.test")?;
    let (byo_crt, byo_key, byo_leaf) = cert("byo.test")?;
    let root = pebble_root()?;

    // No ACME host at startup.
    let cluster = Cluster::up_with(
        "acme-live",
        &pebble_service(PEBBLE_IP),
        &[
            ("keel.hcl", format!("{}{PEBBLE_ACME}", lb_config(&byo("gone.test")))),
            ("certs/gone.test.crt", gone_crt),
            ("certs/gone.test.key", gone_key),
            ("certs/pebble.minica.pem", root.clone()),
        ],
    )?;
    let https = |node: &str| cluster.stack.addr(node, 443);

    // Push: gone.test leaves, byo.test and the ACME host acme.test arrive.
    let set = |vhosts: String| {
        file_set(&[
            ("keel.hcl", format!("{}{PEBBLE_ACME}", lb_config(&vhosts))),
            ("certs/byo.test.crt", byo_crt.clone()),
            ("certs/byo.test.key", byo_key.clone()),
            ("certs/pebble.minica.pem", root.clone()),
        ])
    };
    cluster.push(&cluster.leader()?, set(format!("{}{}", byo("byo.test"), acme("acme.test"))))?;
    let leader = cluster.leader()?;
    let first = wait_until("acme.test issued without a restart", Duration::from_secs(120), || {
        Ok(served_certificate(https(&leader)?, "acme.test").ok())
    })?;
    wait_until("acme.test renewed", Duration::from_secs(150), || {
        Ok(served_certificate(https(&leader)?, "acme.test").ok().filter(|leaf| *leaf != first))
    })?;
    for node in NODES {
        let addr = https(node)?;
        wait_until(&format!("{node} serves acme.test"), Duration::from_secs(90), || {
            Ok(served_certificate(addr, "acme.test").ok())
        })?;
        assert_eq!(
            served_certificate(addr, "byo.test").ok(),
            Some(byo_leaf.clone()),
            "{node}: byo.test survives renewals"
        );
        assert!(served_certificate(addr, "gone.test").is_err(), "{node}: gone.test does not come back");
    }

    // Push: byo.test switches to ACME and gets an issued certificate.
    cluster.push(&leader, set(format!("{}{}", acme("byo.test"), acme("acme.test"))))?;
    for node in NODES {
        let addr = https(node)?;
        wait_until(&format!("{node} serves an issued byo.test"), Duration::from_secs(120), || {
            Ok(served_certificate(addr, "byo.test").ok().filter(|leaf| *leaf != byo_leaf))
        })?;
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn the_local_control_socket_answers_on_every_node() -> Result<()> {
    let cluster = Cluster::up("local-socket")?;
    for node in NODES {
        let out = cluster.stack.exec(node, &["keel", "status"])?;
        assert!(out.status.success(), "{node}: {}", String::from_utf8_lossy(&out.stderr));
        let out = cluster.stack.exec(node, &["keel", "cluster", "status"])?;
        assert!(String::from_utf8_lossy(&out.stdout).contains("Members:"), "{node} answers cluster status");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn drain_and_activate_sent_to_one_node_apply_on_every_node() -> Result<()> {
    let cluster = Cluster::up("cluster-drain")?;
    let leader = cluster.leader()?;
    let follower = NODES.iter().find(|n| **n != leader).expect("a follower").to_string();
    let state_on = |node: &str| -> Result<String> {
        let list = cluster.request(node, &ControlRequest::BackendList { pool: "web".into() })?;
        Ok(list["backends"][0]["state"].as_str().unwrap_or_default().to_owned())
    };
    cluster.request(&follower, &ControlRequest::BackendDrain { address: "172.29.83.20:80".into(), wait: false })?;
    for node in NODES {
        wait_until(&format!("{node} drains the backend"), Duration::from_secs(30), || {
            let state = state_on(node)?;
            Ok((state == "draining" || state == "removed").then_some(()))
        })?;
    }

    // A bare IP: every port of that address, through another node.
    let other = NODES.iter().find(|n| **n != follower).expect("another node").to_string();
    cluster.request(&other, &ControlRequest::BackendActivate { address: "172.29.83.20".into() })?;
    for node in NODES {
        wait_until(&format!("{node} activates the backend"), Duration::from_secs(30), || {
            Ok((state_on(node)? == "active").then_some(()))
        })?;
        assert_eq!(http_get(cluster.stack.addr(node, 80)?, "e2e.test", "/")?.0, 200, "{node} serves through it again");
    }

    for request in [
        ControlRequest::BackendDrain { address: "10.9.9.9:80".into(), wait: false },
        ControlRequest::BackendActivate { address: "10.9.9.9".into() },
    ] {
        let err = cluster.request("node1", &request).expect_err("an address in no pool").to_string();
        assert!(err.contains("not found in any pool"), "{err}");
    }
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn an_even_split_serves_on_both_sides_and_commits_on_neither() -> Result<()> {
    let cluster = Cluster::up("even-split")?;
    // node4 becomes the fourth voter: two sites of two.
    let out = cluster
        .stack
        .exec("node4", &["sh", "-c", &format!("mkdir -p /var/lib/keel && echo 4343434343 > {NODE_ID_FILE}")])?;
    anyhow::ensure!(out.status.success(), "write node ID on node4");
    wait_until("four voters", Duration::from_secs(90), || Ok((cluster.voters("node1")?.len() == 4).then_some(())))?;

    cluster.stack.disconnect("node3")?;
    cluster.stack.disconnect("node4")?;
    let push = |node: &str| cluster.stack.exec(node, &["keel", "config", "push", "/etc/keel/config"]);

    // Site A: serves, refuses writes.
    for node in ["node1", "node2"] {
        let out = push(node)?;
        assert!(!out.status.success(), "{node} committed without a majority");
        let (status, _) = http_get(cluster.stack.addr(node, 80)?, "e2e.test", "/")?;
        assert_eq!(status, 200, "{node} serves during the split");
    }
    // Site B: its workers keep running, and it refuses writes too.
    for node in ["node3", "node4"] {
        let out = push(node)?;
        assert!(!out.status.success(), "{node} committed without a majority");
        let out = cluster.stack.exec(node, &["keel", "status"])?;
        assert!(String::from_utf8_lossy(&out.stdout).contains("web"), "{node} still serves its pools");
    }

    // Healed: one cluster again, and writes commit.
    cluster.stack.reconnect("node3", &ip("node3"))?;
    cluster.stack.reconnect("node4", "172.29.83.14")?;
    wait_until("a push commits after the split", Duration::from_secs(90), || {
        Ok(push("node1")?.status.success().then_some(()))
    })?;
    Ok(())
}

#[test]
#[ignore = "needs Docker"]
fn a_single_node_grows_into_a_cluster_and_keeps_its_state() -> Result<()> {
    // node1 starts alone: no cluster section, so no peer port. node2 and
    // node3 keep trying to join it meanwhile.
    let mut files: Vec<(String, String)> = vec![
        ("node4.hcl".into(), node_file("node4", "172.29.83.14")),
        ("node4-config/keel.hcl".into(), lb_config("")),
        ("node1.hcl".into(), "keel {\n  workers = 2\n  user    = \"nobody\"\n  group   = \"nogroup\"\n}\n".into()),
    ];
    for node in NODES {
        if node != "node1" {
            files.push((format!("{node}.hcl"), node_file(node, &ip(node))));
        }
        files.push((format!("{node}.args"), String::new()));
        files.push((format!("{node}-config/keel.hcl"), lb_config("")));
    }
    let files: Vec<(&str, String)> = files.iter().map(|(f, t)| (f.as_str(), t.clone())).collect();
    let stack = Stack::up("grow", &compose(""), &files)?;
    let local = |node: &str, args: &[&str]| -> Result<String> {
        let mut full = vec!["keel"];
        full.extend_from_slice(args);
        let out = stack.exec(node, &full)?;
        anyhow::ensure!(
            out.status.success(),
            "{node}: keel {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let id_of =
        |status: &str| status.lines().find_map(|l| l.trim().strip_prefix("Node ID:").map(|v| v.trim().to_owned()));
    let alone = wait_until("node1 leads its cluster of one", Duration::from_secs(60), || {
        Ok(local("node1", &["cluster", "status"]).ok().filter(|s| s.contains("leader")))
    })?;
    // State worth keeping: a drain, committed on the node alone, once its
    // workers answer.
    wait_until("node1 drains", Duration::from_secs(30), || {
        Ok(local("node1", &["backend", "drain", "172.29.83.20:80"]).ok())
    })?;

    // node1 gets its cluster section and a restart; the others join it.
    stack.stop("node1")?;
    stack.write_file("node1.hcl", &node_file("node1", &ip("node1")))?;
    stack.start("node1")?;
    let grown = wait_until("three voters", Duration::from_secs(120), || {
        Ok(local("node1", &["cluster", "status"]).ok().filter(|s| s.matches("(voter)").count() == 3))
    })?;
    assert_eq!(id_of(&grown), id_of(&alone), "node1 kept its ID:\n{grown}");
    assert!(grown.contains(&format!("{}:7654", ip("node1"))), "node1 announces its address:\n{grown}");
    for node in NODES {
        wait_until(&format!("{node} has the drain"), Duration::from_secs(60), || {
            let list = local(node, &["backend", "list", "--pool", "web"])?;
            Ok((list.contains("draining") || list.contains("removed")).then_some(()))
        })?;
    }
    Ok(())
}
