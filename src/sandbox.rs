//! The sandbox: one program in unprivileged user, PID, mount, net, IPC and UTS namespaces
//! (kiln spec §9.2 for VMMs, potter spec §9.4 for build steps).
//!
//! [`spawn`] checks a [`Spec`], resolves what the helper needs on the host (subordinate id
//! ranges, `ip`, `nft`, `pasta`) into a [`Plan`], and runs `vmkit-sandbox run <plan.json>`;
//! the helper does the namespace work.
//!
//! Needs Linux 5.12 or later, a helper that may create user namespaces (see
//! `scripts/install-apparmor.sh`), and for [`Ids::Subordinate`] `newuidmap`, `newgidmap` and a
//! range of at least `count` ids in `/etc/subuid` and `/etc/subgid`; networks need `ip`, `nft`
//! and `pasta`. The README's "Sandboxing any program" describes each option.
//!
//! A VMM runs in an empty root: a read-only tmpfs with only its devices, `/vmm` (itself),
//! `/vm/kernel`, `/vm/initramfs`, `/vm/disk/<n>`, `/vm/sock/`, which is `<run_dir>/sock` on
//! the host, and `/vm/snap/`, which snapshots are written into (`VmSpec::scratch_dir`). Its paths never depend on where files live on the host.

use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStderr, ChildStdout, ExitStatus};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::binary;
use crate::error::{Error, Result};
use crate::net::{self, Cidr, EgressGate, NetSpec};
use crate::process::{self, Proc};
use crate::spec::VmSpec;
use crate::subid;

/// What the sandbox runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Program {
    /// A host file, bound read-only into the root at `target` (absolute). Only for [`Root::Empty`].
    Bound { host: PathBuf, target: PathBuf },
    /// An absolute path inside the root; for [`Root::Host`] that is a host path.
    Path(PathBuf),
}

/// Ids inside the program's user namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
}

/// The program and how it starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub program: Program,
    /// `argv[0]`; defaults to the program's file name.
    pub arg0: Option<String>,
    pub args: Vec<String>,
    /// The program's whole environment, or `None` to inherit the caller's (only under
    /// [`Ids::Caller`]: a program with subordinate ids is untrusted, and must not see the caller's
    /// credentials and tokens).
    pub env: Option<Vec<(String, String)>>,
    /// The working directory inside the sandbox: absolute, without `.` or `..`.
    pub cwd: PathBuf,
    /// Ids inside the program's user namespace (only under [`Ids::Subordinate`], where the
    /// default is root). Under [`Ids::Caller`] the program runs as the caller.
    pub user: Option<User>,
}

/// The program's root directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Root {
    /// A read-only 1 MiB tmpfs holding only the program and the mounts (the VMM sandbox).
    Empty,
    /// The host's tree, recursively read-only, nosuid and nodev, with the sandbox's own `/proc`.
    /// Mount targets must already exist.
    Host,
    /// An overlay of `lowers` (top first) with `upper` and `work` (on one filesystem), mounted
    /// with `userxattr`, with `/proc`, a read-only `/sys` and a `/dev` holding null, zero,
    /// full, random, urandom, tty, pts and shm. Mount points missing from the root are
    /// created in the upper.
    Overlay {
        lowers: Vec<PathBuf>,
        upper: PathBuf,
        work: PathBuf,
    },
}

/// A file system attached inside the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mount {
    /// `source`, opened without following a final symlink (a symlink is refused).
    Bind {
        source: PathBuf,
        target: PathBuf,
        writable: bool,
    },
    Tmpfs {
        target: PathBuf,
        size_mib: u32,
    },
    /// A FUSE filesystem served from outside the sandbox (lazy restore): the helper opens
    /// `/dev/fuse`, mounts it on `target` for the caller's ids only, and sends the descriptor
    /// over the Unix socket `socket`, a host path the program never sees. Mounts after this
    /// one may read the filesystem, so its server must be answering by then.
    Fuse {
        target: PathBuf,
        socket: PathBuf,
    },
    /// A bind of `source`, a path inside the root under an earlier [`Mount::Fuse`] target, onto
    /// `target` (stacked on whatever is mounted there already).
    Rebind {
        source: PathBuf,
        target: PathBuf,
        writable: bool,
    },
}

impl Mount {
    /// Where the mount appears inside the root.
    pub fn target(&self) -> &Path {
        match self {
            Mount::Bind { target, .. }
            | Mount::Tmpfs { target, .. }
            | Mount::Fuse { target, .. }
            | Mount::Rebind { target, .. } => target,
        }
    }
}

/// How ids map into the sandbox's user namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ids {
    /// Only the caller's uid and gid, identity-mapped: the program is never root (the VMM sandbox).
    Caller,
    /// Root inside is the caller; ids `1..=count` map onto the caller's `/etc/subuid` and
    /// `/etc/subgid` ranges (through `newuidmap` and `newgidmap`).
    Subordinate { count: u32 },
}

/// The sandbox's network namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    /// Only loopback: down under [`Root::Empty`], up otherwise.
    None,
    /// The VM network: a tap, forwards and the nftables policy (kiln spec §9.3).
    Tap(NetSpec),
    /// No tap: `pasta` egress for the namespace's own processes under the same deny and allow
    /// sets (potter spec §9.5). Forwards are refused. DNS is answered at [`net::NAMESERVER`].
    Egress(NetSpec),
    /// No namespace of its own: the program stays in the caller's network namespace, where
    /// the caller already made the tap it uses ([`net::TapAttach`]). Nothing is set up.
    Attached,
}

/// A systemd user scope's limits (used when [`cgroups_available`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cgroup {
    pub memory_mib: u32,
    pub cpu_percent: u32,
    pub tasks: u32,
}

/// Resource limits applied to the program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub open_files: u64,
    pub processes: u64,
    /// Ignored when the systemd user session cannot create scopes; callers warn.
    pub cgroup: Option<Cgroup>,
}

/// One sandboxed program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub command: Command,
    pub root: Root,
    pub mounts: Vec<Mount>,
    pub ids: Ids,
    pub network: Network,
    /// Runs the program in a nested user namespace with no capability over the sandbox's
    /// namespaces (needs [`Ids::Subordinate`] and a root other than [`Root::Empty`]).
    pub nest: bool,
    /// Applies the deny-list seccomp filter to the program.
    pub seccomp: bool,
    pub limits: Limits,
    /// Created if missing; holds the plan, the root's mount point and the pid file.
    pub run_dir: PathBuf,
}

/// An absolute path without `.` or `..`.
fn plain_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn require_plain(what: &str, p: &Path) -> std::result::Result<(), String> {
    if plain_absolute(p) {
        Ok(())
    } else {
        Err(format!(
            "{what} {} must be an absolute path without `.` or `..`",
            p.display()
        ))
    }
}

impl Spec {
    /// Refuses a spec the sandbox cannot run as asked.
    pub fn check(&self) -> std::result::Result<(), String> {
        let c = &self.command;
        require_plain("the working directory", &c.cwd)?;
        let mut fuse: Option<&Path> = None;
        for m in &self.mounts {
            require_plain("the mount target", m.target())?;
            match m {
                Mount::Fuse { target, socket } => {
                    require_plain("the FUSE socket", socket)?;
                    if fuse.replace(target).is_some() {
                        return Err("a sandbox has at most one FUSE mount".into());
                    }
                }
                Mount::Rebind { source, .. } => {
                    require_plain("the rebind source", source)?;
                    if !fuse.is_some_and(|f| source.starts_with(f) && source != f) {
                        return Err(format!(
                            "the rebind source {} must lie under an earlier FUSE mount",
                            source.display()
                        ));
                    }
                }
                Mount::Bind { .. } | Mount::Tmpfs { .. } => {}
            }
        }
        match (&c.program, &self.root) {
            (Program::Bound { target, .. }, Root::Empty) => require_plain("the program's target", target)?,
            (Program::Bound { .. }, _) => {
                return Err("a bound program needs Root::Empty; name the program inside the root instead".into());
            }
            (Program::Path(_), Root::Empty) => {
                return Err("Root::Empty holds no programs; bind one with Program::Bound".into());
            }
            (Program::Path(p), _) => require_plain("the program", p)?,
        }
        if let Root::Overlay { lowers, upper, work } = &self.root {
            if lowers.is_empty() {
                return Err("an overlay root needs at least one lower directory".into());
            }
            for p in lowers.iter().chain([upper, work]) {
                require_plain("the overlay directory", p)?;
            }
        }
        match self.ids {
            Ids::Caller => {
                if c.user.is_some() {
                    return Err(
                        "under Ids::Caller the program runs as the caller; `user` needs Ids::Subordinate".into(),
                    );
                }
                if self.nest {
                    return Err("a nested user namespace needs Ids::Subordinate".into());
                }
            }
            Ids::Subordinate { count } => {
                if c.env.is_none() {
                    return Err(
                        "give the program its environment: Ids::Subordinate does not inherit the caller's".into(),
                    );
                }
                if count == 0 || count == u32::MAX {
                    return Err(format!("{count} subordinate ids cannot be mapped"));
                }
                if let Some(u) = &c.user {
                    if let Some(id) = [u.uid, u.gid].iter().chain(&u.groups).find(|&&id| id > count) {
                        return Err(format!("id {id} is outside the {count} mapped ids"));
                    }
                }
            }
        }
        if self.nest && self.root == Root::Empty {
            return Err("a nested user namespace needs a Root::Host or Root::Overlay".into());
        }
        match &self.network {
            Network::Egress(n) if !n.forwards.is_empty() => {
                return Err("egress without a tap cannot forward ports".into());
            }
            Network::Tap(n) | Network::Egress(n) => n.check()?,
            Network::None | Network::Attached => {}
        }
        Ok(())
    }
}

/// The program's output streams. Its stdin is always `/dev/null`: the helper's stages talk
/// to each other over their standard input.
pub struct Stdio {
    pub stdout: std::process::Stdio,
    pub stderr: std::process::Stdio,
}

impl Stdio {
    /// Output and errors inherited.
    pub fn inherit() -> Self {
        Self {
            stdout: std::process::Stdio::inherit(),
            stderr: std::process::Stdio::inherit(),
        }
    }

    /// Output and errors piped to the caller.
    pub fn piped() -> Self {
        Self {
            stdout: std::process::Stdio::piped(),
            stderr: std::process::Stdio::piped(),
        }
    }
}

/// A running sandbox: the helper, in a process group of its own. Its exit mirrors the
/// program's; a setup failure exits 125 with one `vmkit-sandbox: ...` line on stderr.
pub struct Sandbox {
    child: std::process::Child,
}

impl Sandbox {
    /// The helper's PID.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    pub fn stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.child.wait()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Kills the helper; every process in the sandbox dies with it.
    pub fn kill(&mut self) -> std::io::Result<()> {
        self.child.kill()
    }

    /// Waits for the program, collecting its piped output.
    pub fn wait_with_output(self) -> std::io::Result<std::process::Output> {
        self.child.wait_with_output()
    }
}

/// The subordinate id ranges the helper maps (`newuidmap` and `newgidmap`).
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubidPlan {
    pub newuidmap: PathBuf,
    pub newgidmap: PathBuf,
    pub uid_start: u32,
    pub gid_start: u32,
    pub count: u32,
}

/// The nftables policy and `pasta` attachment of a network namespace.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub nft: PathBuf,
    /// Loaded with `nft -f -`.
    pub ruleset: String,
    /// `pasta` and its options; the helper adds the namespace to attach to.
    pub pasta: PathBuf,
    pub pasta_args: Vec<String>,
    /// Give the tap its IPv6 side (the spec asked for it and the host has IPv6).
    #[serde(default)]
    pub ipv6: bool,
}

/// What the helper sets up in the network namespace.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetKind {
    /// Loopback up, nothing else.
    Loopback,
    /// The VM's tap, routing and policy.
    Tap(Policy),
    /// The namespace's own processes reach out through pasta under the policy.
    Egress(Policy),
}

/// The network setup, run inside the namespace before the root is replaced.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPlan {
    pub ip: PathBuf,
    pub kind: NetKind,
}

/// Everything the helper needs: the spec plus what the library resolved on the host.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub spec: Spec,
    /// Host directory the root is mounted on while it is built.
    pub root: PathBuf,
    /// The helper writes the host PID of the sandbox's first process here.
    pub pid_file: PathBuf,
    pub subid: Option<SubidPlan>,
    pub net: Option<NetPlan>,
}

/// The kernel inside the sandbox.
pub(crate) const KERNEL: &str = "/vm/kernel";
/// The initramfs inside the sandbox.
pub(crate) const INITRAMFS: &str = "/vm/initramfs";
/// The VMM's own directory inside the sandbox: sockets and the logs it writes itself.
pub(crate) const SOCK: &str = "/vm/sock";
/// The directory the VMM writes snapshots into, inside the sandbox ([`VmSpec::snap_dir`]).
pub(crate) const SNAP: &str = "/vm/snap";
/// A restored VM's snapshot files, inside the sandbox.
pub(crate) const SNAPSHOT: &str = "/vm/snapshot";
/// [`VmSpec::swap_dir`], inside the sandbox.
const SWAP: &str = "/vm/swap";
/// The tap's device, inside the sandbox.
pub(crate) const TUN: &str = "/dev/net/tun";

/// Disk `n` (0-based) inside the sandbox.
pub(crate) fn disk(n: usize) -> String {
    format!("/vm/disk/{n}")
}

/// The file that takes the place of disk `n`, relative to [`VmSpec::swap_dir`] and to [`SWAP`].
/// Read-only disks have a directory of their own, which the VMM sees read-only.
fn swap_name(n: usize, read_only: bool) -> String {
    format!("{}/{n}", if read_only { "ro" } else { "rw" })
}

/// Links `path` into `swap_dir` in the place of disk `n` and returns its name inside the sandbox.
pub(crate) fn link_swap(swap_dir: &Path, n: usize, read_only: bool, path: &Path) -> Result<String> {
    let refused = |why: String| Error::InvalidSpec(format!("swapping in {}: {why}", path.display()));
    // A hard link to a symlink is a symlink, which would mean something else inside.
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(refused("not a regular file".into()));
    }
    let name = swap_name(n, read_only);
    let link = swap_dir.join(&name);
    match std::fs::remove_file(&link) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    std::fs::hard_link(path, &link).map_err(|e| refused(format!("linking it into {}: {e}", swap_dir.display())))?;
    Ok(format!("{SWAP}/{name}"))
}

/// `name` in the VMM's directory, inside the sandbox.
pub(crate) fn inside(name: &str) -> String {
    format!("{SOCK}/{name}")
}

/// `name` in the VMM's directory, on the host (`<run_dir>/sock/<name>`).
pub(crate) fn host(spec: &VmSpec, name: &str) -> PathBuf {
    spec.run_dir.join("sock").join(name)
}

/// The file holding the host PID of the sandbox's first process (the VMM) once it runs:
/// `<run_dir>/vmm.pid`.
pub fn pid_file(run_dir: &Path) -> PathBuf {
    run_dir.join("vmm.pid")
}

/// The sandbox helper (`$VMKIT_SANDBOX`, else `vmkit-sandbox` next to the running
/// program, else on `PATH`).
pub(crate) fn find_helper() -> Result<PathBuf> {
    const NAME: &str = "vmkit-sandbox";
    if std::env::var_os("VMKIT_SANDBOX").is_none() {
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.join(NAME)));
        if let Some(p) = sibling.filter(|p| binary::is_executable(p)) {
            return Ok(p);
        }
    }
    binary::find(NAME, "VMKIT_SANDBOX")
}

/// Whether sandboxes go into a cgroup with memory, CPU and task limits: true when the
/// systemd user session can create a scope (kiln spec §9.2). Callers warn when false.
pub fn cgroups_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        std::process::Command::new("systemd-run")
            .args(["--user", "--scope", "--quiet", "--collect", "--", "true"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// The bind mounts for `spec`: its devices, kernel, initramfs, disks and the VMM's directory.
fn binds(spec: &VmSpec) -> Vec<Mount> {
    let bind = |source: &Path, target: &str, writable: bool| Mount::Bind {
        source: source.to_path_buf(),
        target: target.into(),
        writable,
    };
    let mut binds = vec![
        bind(Path::new("/dev/kvm"), "/dev/kvm", true),
        bind(Path::new("/dev/null"), "/dev/null", true),
        bind(Path::new("/dev/urandom"), "/dev/urandom", false),
    ];
    if spec.has_nic() {
        binds.push(bind(Path::new(TUN), TUN, true));
    }
    binds.push(bind(&spec.kernel, KERNEL, false));
    if let Some(i) = &spec.initramfs {
        binds.push(bind(i, INITRAMFS, false));
    }
    for (n, d) in spec.disks.iter().enumerate() {
        binds.push(bind(&d.path, &disk(n), !d.read_only));
    }
    if let Some(dir) = &spec.swap_dir {
        for (name, writable) in [("ro", false), ("rw", true)] {
            binds.push(bind(&dir.join(name), &format!("{SWAP}/{name}"), writable));
        }
    }
    binds.push(bind(&spec.run_dir.join("sock"), SOCK, true));
    binds.push(bind(&spec.snap_dir(), SNAP, true));
    binds
}

/// The VM's cgroup: guest memory plus the VMM's and pasta's overhead, one CPU per vCPU plus
/// one for the VMM's own threads, and tasks for its device threads.
fn vm_cgroup(spec: &VmSpec) -> Cgroup {
    Cgroup {
        memory_mib: spec
            .memory_mib
            .saturating_add(spec.hotplug_memory_mib)
            .saturating_add(256),
        cpu_percent: (u32::from(spec.vcpus) + 1) * 100,
        tasks: 64 + u32::from(spec.vcpus) + 2 * spec.devices_needed(),
    }
}

/// `systemd-run` properties for `c`.
fn scope_properties(c: &Cgroup) -> Vec<String> {
    vec![
        "-p".into(),
        format!("MemoryMax={}M", c.memory_mib),
        "-p".into(),
        format!("CPUQuota={}%", c.cpu_percent),
        "-p".into(),
        format!("TasksMax={}", c.tasks),
    ]
}

/// The sandbox a VMM runs in: an empty root, the caller's own ids, the VMM bound at `/vmm`,
/// and `extra` mounts after the VM's own (a restore's snapshot files).
pub(crate) fn vmm_spec(spec: &VmSpec, vmm: &Path, args: &[String], extra: &[Mount]) -> Spec {
    let mut mounts = binds(spec);
    mounts.extend_from_slice(extra);
    Spec {
        command: Command {
            program: Program::Bound {
                host: vmm.to_path_buf(),
                target: "/vmm".into(),
            },
            arg0: None,
            args: args.to_vec(),
            env: None,
            cwd: "/".into(),
            user: None,
        },
        root: Root::Empty,
        mounts,
        ids: Ids::Caller,
        network: match (&spec.net, &spec.tap) {
            (Some(n), _) => Network::Tap(n.clone()),
            (None, Some(_)) => Network::Attached,
            (None, None) => Network::None,
        },
        nest: false,
        seccomp: false,
        limits: Limits {
            open_files: 1024,
            processes: 256,
            cgroup: Some(vm_cgroup(spec)),
        },
        run_dir: spec.run_dir.clone(),
    }
}

/// The policy half of a network plan: the ruleset for the host's current addresses and IPv6
/// prefixes. An `allow` entry that is only an address pasta copies is refused
/// ([`NetSpec::check_allow`]). IPv6 is on only with a tap, when the spec asks for it and the
/// host has IPv6; otherwise the namespace stays IPv4-only, as it was before IPv6.
fn policy(n: &NetSpec, ruleset: fn(&NetSpec, &[Cidr]) -> String, tap: bool) -> Result<Policy> {
    let n = &NetSpec {
        ipv6: tap && n.ipv6 && net::host_has_ipv6(),
        ..n.clone()
    };
    let copied: Vec<IpAddr> = (net::outbound_address().map(IpAddr::V4).into_iter())
        .chain(
            n.ipv6
                .then(net::outbound_addresses6)
                .into_iter()
                .flatten()
                .map(IpAddr::V6),
        )
        .collect();
    n.check_allow(&copied).map_err(Error::InvalidSpec)?;
    // A host without IPv6 has no `ipv6_route`.
    let routes6 = match std::fs::read_to_string("/proc/net/ipv6_route") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        r => r?,
    };
    let host: Vec<Cidr> = net::host_addresses(&std::fs::read_to_string("/proc/net/fib_trie")?)
        .into_iter()
        .filter_map(|a| Cidr::new(a, 32))
        .chain(net::host_prefixes6(&routes6))
        .collect();
    Ok(Policy {
        nft: binary::find_system("nft")?,
        ruleset: ruleset(n, &host),
        pasta: binary::find("pasta", "VMKIT_PASTA")?,
        pasta_args: net::pasta_args(n),
        ipv6: n.ipv6,
    })
}

/// The network plan for `spec`.
fn net_plan(spec: &Spec) -> Result<Option<NetPlan>> {
    let kind = match &spec.network {
        // The VMM sandbox keeps loopback down (and needs no `ip`).
        Network::None if spec.root == Root::Empty => return Ok(None),
        // The caller's namespace, as the caller set it up.
        Network::Attached => return Ok(None),
        Network::None => NetKind::Loopback,
        Network::Tap(n) => NetKind::Tap(policy(n, net::ruleset, true)?),
        Network::Egress(n) => NetKind::Egress(policy(n, net::egress_ruleset, false)?),
    };
    Ok(Some(NetPlan {
        ip: binary::find_system("ip")?,
        kind,
    }))
}

/// The caller's subordinate ranges for `count` ids and the tools that map them.
fn resolve_subids(count: u32) -> Result<SubidPlan> {
    use std::os::unix::fs::MetadataExt;
    let read = |file: &str| std::fs::read_to_string(file).map_err(|e| Error::Prerequisite(format!("{file}: {e}")));
    // `/proc/self` belongs to the caller's effective ids.
    let me = std::fs::metadata("/proc/self")?;
    let uid = me.uid();
    let name = subid::user_name(&read("/etc/passwd")?, uid).unwrap_or_else(|| uid.to_string());
    let range = |file: &str| {
        subid::find(&read(file)?, &name, uid, count).map_err(|e| Error::Prerequisite(format!("{file}: {e}")))
    };
    let (uids, gids) = (range("/etc/subuid")?, range("/etc/subgid")?);
    Ok(SubidPlan {
        newuidmap: binary::find_system("newuidmap")?,
        newgidmap: binary::find_system("newgidmap")?,
        uid_start: uids.start,
        gid_start: gids.start,
        count,
    })
}

/// Checks `spec` and resolves everything the helper needs.
#[doc(hidden)]
pub fn plan(spec: &Spec) -> Result<Plan> {
    spec.check().map_err(Error::InvalidSpec)?;
    if spec.seccomp && !cfg!(target_os = "linux") {
        return Err(Error::Unsupported("seccomp outside Linux"));
    }
    Ok(Plan {
        spec: spec.clone(),
        root: spec.run_dir.join("sandbox-root"),
        pid_file: pid_file(&spec.run_dir),
        subid: match spec.ids {
            Ids::Subordinate { count } => Some(resolve_subids(count)?),
            Ids::Caller => None,
        },
        net: net_plan(spec)?,
    })
}

/// Writes `plan` to `<run_dir>/sandbox.json`, with the directories the helper uses.
fn write_plan(plan: &Plan) -> Result<PathBuf> {
    let run_dir = &plan.spec.run_dir;
    std::fs::create_dir_all(&plan.root)?;
    std::fs::create_dir_all(run_dir.join("sock"))?;
    let _ = std::fs::remove_file(&plan.pid_file);
    let path = run_dir.join("sandbox.json");
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(plan).map_err(|e| Error::InvalidSpec(e.to_string()))?,
    )?;
    Ok(path)
}

/// The command line that starts the helper on `plan_path`, inside a systemd scope when
/// `cgroup` is set and scopes are available.
fn launcher(helper: &Path, plan_path: &Path, cgroup: Option<&Cgroup>) -> (PathBuf, Vec<String>) {
    let run = vec!["run".to_string(), plan_path.display().to_string()];
    match cgroup {
        Some(c) if cgroups_available() => {
            let mut args: Vec<String> = ["--user", "--scope", "--quiet", "--collect"].map(String::from).to_vec();
            args.extend(scope_properties(c));
            args.push("--".into());
            args.push(helper.display().to_string());
            args.extend(run);
            (PathBuf::from("systemd-run"), args)
        }
        _ => (helper.to_path_buf(), run),
    }
}

/// Starts the program `spec` describes. The helper is the returned child, in a process group
/// of its own, with the caller's `stdio`.
pub fn spawn(spec: &Spec, stdio: Stdio) -> Result<Sandbox> {
    let helper = find_helper()?;
    let plan = plan(spec)?;
    let path = write_plan(&plan)?;
    let (program, args) = launcher(&helper, &path, spec.limits.cgroup.as_ref());
    let child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(stdio.stdout)
        .stderr(stdio.stderr)
        .process_group(0)
        .spawn()?;
    Ok(Sandbox { child })
}

/// Starts `vmm` with in-sandbox `args` under the sandbox `helper` for `spec`. Guest serial is
/// appended to `spec.console_log`; the VMM's and the helper's stderr go to `stderr_log`.
/// How long `nft` may take to switch a VM's egress.
const EGRESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// What [`crate::Vm::set_egress`] needs for a VM with a network of vmkit's own: the helper,
/// `nft`, and the VM's [`NetSpec`] as its namespace's ruleset was made from it.
#[derive(Debug, Clone)]
pub(crate) struct EgressControl {
    helper: PathBuf,
    nft: PathBuf,
    spec: NetSpec,
}

/// The egress control for a VMM sandbox planned as `plan`, or why it has none.
fn egress_control(helper: &Path, plan: &Plan) -> std::result::Result<EgressControl, &'static str> {
    match (&plan.spec.network, &plan.net) {
        (
            Network::Tap(n),
            Some(NetPlan {
                kind: NetKind::Tap(policy),
                ..
            }),
        ) => Ok(EgressControl {
            helper: helper.to_path_buf(),
            nft: policy.nft.clone(),
            // The ruleset was made with the IPv6 the host has, not only the one asked for.
            spec: NetSpec {
                ipv6: policy.ipv6,
                ..n.clone()
            },
        }),
        (Network::Attached, _) => Err("its NIC is an attached tap, whose caller owns the policy"),
        _ => Err("it has no NIC"),
    }
}

impl EgressControl {
    /// Switches the namespace of the sandbox whose PID 1 is `vmm` (the child of the outer
    /// helper `parent`) to `gate`, with `vmkit-sandbox nft` and one `nft -f -` transaction.
    pub(crate) fn apply(&self, vmm: i32, parent: u32, gate: EgressGate) -> Result<()> {
        use std::io::{Read, Write};
        let failed = |why: String| Error::EgressFailed(why);
        let mut child = std::process::Command::new(&self.helper)
            .arg("nft")
            .arg(vmm.to_string())
            .arg(parent.to_string())
            .arg(&self.nft)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A helper that failed before reading leaves a broken pipe; its status says why.
            let _ = stdin.write_all(net::egress_script(&self.spec, gate).as_bytes());
        }
        let deadline = std::time::Instant::now() + EGRESS_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(format!("nft did not finish in {EGRESS_TIMEOUT:?}")));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        if status.success() {
            return Ok(());
        }
        let mut message = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut message);
        }
        Err(failed(format!("{status}: {}", message.trim())))
    }
}

pub(crate) fn spawn_vmm(
    helper: &Path,
    vmm: &Path,
    args: &[String],
    spec: &VmSpec,
    stderr_log: &Path,
    extra: &[Mount],
) -> Result<Proc> {
    let sandbox = vmm_spec(spec, vmm, args, extra);
    let plan = plan(&sandbox)?;
    let path = write_plan(&plan)?;
    let (program, args) = launcher(helper, &path, sandbox.limits.cgroup.as_ref());
    let egress = egress_control(helper, &plan);
    process::spawn(&program, &args, &spec.console_log, stderr_log)
        .map(|p| p.with_vmm_pid_file(&plan.pid_file).with_egress(egress))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::Disk;

    fn spec() -> VmSpec {
        VmSpec {
            kernel: "/k/vmlinux".into(),
            initramfs: Some("/k/initramfs".into()),
            cmdline: Vec::new(),
            disks: vec![
                Disk {
                    path: "/d/ro.img".into(),
                    read_only: true,
                },
                Disk {
                    path: "/d/rw.img".into(),
                    read_only: false,
                },
            ],
            vcpus: 2,
            memory_mib: 512,
            hotplug_memory_mib: 0,
            vsock: None,
            net: None,
            tap: None,
            swap_dir: None,
            console_log: "/run/vm/console.log".into(),
            run_dir: "/run/vm".into(),
            scratch_dir: None,
        }
    }

    fn targets(binds: &[Mount]) -> Vec<(String, String, bool)> {
        binds
            .iter()
            .map(|b| match b {
                Mount::Bind {
                    source,
                    target,
                    writable,
                } => (source.display().to_string(), target.display().to_string(), *writable),
                other => panic!("the VMM gets only binds here: {other:?}"),
            })
            .collect()
    }

    fn exec_spec() -> Spec {
        Spec {
            command: Command {
                program: Program::Path("/bin/sh".into()),
                arg0: None,
                args: vec!["-c".into(), "true".into()],
                env: Some(vec![("PATH".into(), "/bin".into())]),
                cwd: "/".into(),
                user: None,
            },
            root: Root::Overlay {
                lowers: vec!["/l".into()],
                upper: "/u".into(),
                work: "/w".into(),
            },
            mounts: Vec::new(),
            ids: Ids::Subordinate { count: 65536 },
            network: Network::None,
            nest: true,
            seccomp: true,
            limits: Limits {
                open_files: 1024,
                processes: 1024,
                cgroup: None,
            },
            run_dir: "/run/s".into(),
        }
    }

    #[test]
    fn a_well_formed_spec_passes() {
        assert_eq!(exec_spec().check(), Ok(()));
        let mut s = exec_spec();
        s.mounts.push(Mount::Fuse {
            target: "/lazy".into(),
            socket: "/run/s/lazy.sock".into(),
        });
        s.mounts.push(Mount::Rebind {
            source: "/lazy/memory".into(),
            target: "/vm/memory".into(),
            writable: false,
        });
        assert_eq!(s.check(), Ok(()));
    }

    #[test]
    fn malformed_specs_are_refused() {
        type Mutation = Box<dyn Fn(&mut Spec)>;
        let bound = || Program::Bound {
            host: "/x".into(),
            target: "/x".into(),
        };
        let cases: Vec<(&str, Mutation)> = vec![
            ("relative cwd", Box::new(|s| s.command.cwd = "app".into())),
            (
                "dotdot mount",
                Box::new(|s| {
                    s.mounts.push(Mount::Tmpfs {
                        target: "/a/../b".into(),
                        size_mib: 1,
                    })
                }),
            ),
            (
                "two FUSE mounts",
                Box::new(|s| {
                    for t in ["/a", "/b"] {
                        s.mounts.push(Mount::Fuse {
                            target: t.into(),
                            socket: "/run/s/lazy.sock".into(),
                        })
                    }
                }),
            ),
            (
                "relative FUSE socket",
                Box::new(|s| {
                    s.mounts.push(Mount::Fuse {
                        target: "/a".into(),
                        socket: "lazy.sock".into(),
                    })
                }),
            ),
            (
                "rebind outside a FUSE mount",
                Box::new(|s| {
                    s.mounts.push(Mount::Fuse {
                        target: "/lazy".into(),
                        socket: "/run/s/lazy.sock".into(),
                    });
                    s.mounts.push(Mount::Rebind {
                        source: "/etc/passwd".into(),
                        target: "/x".into(),
                        writable: false,
                    });
                }),
            ),
            (
                "rebind before its FUSE mount",
                Box::new(|s| {
                    s.mounts.push(Mount::Rebind {
                        source: "/lazy/memory".into(),
                        target: "/x".into(),
                        writable: false,
                    });
                    s.mounts.push(Mount::Fuse {
                        target: "/lazy".into(),
                        socket: "/run/s/lazy.sock".into(),
                    });
                }),
            ),
            (
                "bound program outside an empty root",
                Box::new(move |s| s.command.program = bound()),
            ),
            ("nest without subordinate ids", Box::new(|s| s.ids = Ids::Caller)),
            (
                "nest in an empty root",
                Box::new(move |s| {
                    s.root = Root::Empty;
                    s.command.program = bound();
                }),
            ),
            (
                "path program in an empty root",
                Box::new(|s| {
                    s.root = Root::Empty;
                    s.nest = false;
                }),
            ),
            (
                "overlay without lowers",
                Box::new(|s| {
                    s.root = Root::Overlay {
                        lowers: vec![],
                        upper: "/u".into(),
                        work: "/w".into(),
                    }
                }),
            ),
            (
                "egress with forwards",
                Box::new(|s| {
                    s.network = Network::Egress(NetSpec {
                        forwards: vec![net::PortForward {
                            protocol: net::Protocol::Tcp,
                            address: std::net::Ipv4Addr::LOCALHOST,
                            host: 8080,
                            guest: 80,
                        }],
                        ..Default::default()
                    })
                }),
            ),
            (
                "zero subordinate ids",
                Box::new(|s| s.ids = Ids::Subordinate { count: 0 }),
            ),
            (
                "user beyond the range",
                Box::new(|s| {
                    s.command.user = Some(User {
                        uid: 70000,
                        gid: 0,
                        groups: vec![],
                    })
                }),
            ),
            (
                "a user under the caller's ids",
                Box::new(|s| {
                    s.nest = false;
                    s.ids = Ids::Caller;
                    s.command.user = Some(User {
                        uid: 0,
                        gid: 0,
                        groups: vec![],
                    })
                }),
            ),
            (
                "relative program path",
                Box::new(|s| s.command.program = Program::Path("sh".into())),
            ),
            (
                "an inherited environment with subordinate ids",
                Box::new(|s| s.command.env = None),
            ),
        ];
        for (what, mutate) in cases {
            let mut s = exec_spec();
            mutate(&mut s);
            assert!(s.check().is_err(), "{what} was accepted");
        }
    }

    #[test]
    fn the_vmm_sandbox_is_an_empty_root_with_the_callers_ids() {
        let s = vmm_spec(&spec(), Path::new("/bin/vmm"), &["--x".into()], &[]);
        assert_eq!(s.root, Root::Empty);
        assert_eq!(s.ids, Ids::Caller);
        assert!(!s.nest && !s.seccomp);
        assert_eq!(s.command.env, None, "the VMM inherits the caller's environment");
        assert_eq!(
            s.command.program,
            Program::Bound {
                host: "/bin/vmm".into(),
                target: "/vmm".into()
            }
        );
        assert_eq!(s.check(), Ok(()));
    }

    #[test]
    fn the_vmm_sees_only_its_devices_kernel_disks_and_directory() {
        let t = targets(&vmm_spec(&spec(), Path::new("/bin/vmm"), &[], &[]).mounts);
        let expected: Vec<(&str, &str, bool)> = vec![
            ("/dev/kvm", "/dev/kvm", true),
            ("/dev/null", "/dev/null", true),
            ("/dev/urandom", "/dev/urandom", false),
            ("/k/vmlinux", "/vm/kernel", false),
            ("/k/initramfs", "/vm/initramfs", false),
            ("/d/ro.img", "/vm/disk/0", false),
            ("/d/rw.img", "/vm/disk/1", true),
            ("/run/vm/sock", "/vm/sock", true),
            ("/run/vm/vmm", "/vm/snap", true),
        ];
        let expected: Vec<(String, String, bool)> =
            expected.into_iter().map(|(s, d, w)| (s.into(), d.into(), w)).collect();
        assert_eq!(t, expected);

        // Snapshots are written into the scratch directory when there is one.
        let mut s = spec();
        s.scratch_dir = Some("/big".into());
        let t = targets(&vmm_spec(&s, Path::new("/bin/vmm"), &[], &[]).mounts);
        assert!(t.contains(&("/big/vmm".into(), "/vm/snap".into(), true)));
        assert!(t.contains(&("/run/vm/sock".into(), "/vm/sock".into(), true)));
    }

    #[test]
    fn a_swap_dir_is_bound_with_its_read_only_half_read_only() {
        let mut s = spec();
        s.swap_dir = Some("/d/swap".into());
        let binds = targets(&binds(&s));
        for (name, writable) in [("ro", false), ("rw", true)] {
            assert!(
                binds.contains(&(format!("/d/swap/{name}"), format!("/vm/swap/{name}"), writable)),
                "{binds:?}"
            );
        }
    }

    #[test]
    fn a_swapped_file_is_a_link_to_the_same_file_and_never_a_symlink() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let swap = dir.path().join("swap");
        std::fs::create_dir_all(swap.join("ro")).unwrap();
        let (a, b, link) = (dir.path().join("a"), dir.path().join("b"), dir.path().join("link"));
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();
        std::os::unix::fs::symlink(&a, &link).unwrap();
        for file in [&a, &b] {
            assert_eq!(link_swap(&swap, 3, true, file).unwrap(), "/vm/swap/ro/3");
            let inode = |p: &Path| std::fs::metadata(p).unwrap().ino();
            assert_eq!(inode(&swap.join("ro/3")), inode(file));
        }
        assert!(matches!(link_swap(&swap, 3, true, &link), Err(Error::InvalidSpec(_))));
        assert!(matches!(
            link_swap(&swap, 3, true, dir.path()),
            Err(Error::InvalidSpec(_))
        ));
    }

    #[test]
    fn an_attached_tap_keeps_the_callers_namespace_and_binds_the_tun_device() {
        let mut s = spec();
        s.tap = Some(net::TapAttach {
            tap: "kiln0".into(),
            mac: "02:00:0a:00:00:05".into(),
        });
        let sandbox = vmm_spec(&s, Path::new("/bin/vmm"), &[], &[]);
        assert_eq!(sandbox.network, Network::Attached);
        assert!(targets(&sandbox.mounts).contains(&(TUN.into(), TUN.into(), true)));
        assert_eq!(sandbox.check(), Ok(()));
        assert_eq!(net_plan(&sandbox).unwrap(), None, "the helper sets nothing up");
    }

    #[test]
    fn a_network_adds_the_tun_device() {
        let mut s = spec();
        s.net = Some(net::NetSpec::default());
        assert!(targets(&binds(&s)).contains(&(TUN.into(), TUN.into(), true)));
    }

    #[test]
    fn the_scope_limits_follow_the_vm_size() {
        assert_eq!(
            scope_properties(&vm_cgroup(&spec())),
            ["-p", "MemoryMax=768M", "-p", "CPUQuota=300%", "-p", "TasksMax=70"]
        );
    }

    #[test]
    fn the_scope_leaves_room_for_memory_plugged_in_later() {
        let mut s = spec();
        s.hotplug_memory_mib = 1024;
        assert_eq!(vm_cgroup(&s).memory_mib, 512 + 1024 + 256);
    }

    #[test]
    fn the_plan_round_trips_as_json() {
        let plan = Plan {
            spec: exec_spec(),
            root: "/r".into(),
            pid_file: "/p".into(),
            subid: Some(SubidPlan {
                newuidmap: "/usr/bin/newuidmap".into(),
                newgidmap: "/usr/bin/newgidmap".into(),
                uid_start: 100000,
                gid_start: 100000,
                count: 65536,
            }),
            net: Some(NetPlan {
                ip: "/sbin/ip".into(),
                kind: NetKind::Tap(Policy {
                    nft: "/sbin/nft".into(),
                    ruleset: "table inet vmkit {}".into(),
                    pasta: "/bin/pasta".into(),
                    pasta_args: vec!["--quiet".into()],
                    ipv6: true,
                }),
            }),
        };
        let back: Plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
        assert_eq!(back, plan);
    }

    #[test]
    fn only_a_vm_with_its_own_network_can_switch_its_egress() {
        let plan_for = |s: &VmSpec, net: Option<NetPlan>| Plan {
            spec: vmm_spec(s, Path::new("/bin/vmm"), &[], &[]),
            root: "/run/vm/sandbox-root".into(),
            pid_file: "/run/vm/vmm.pid".into(),
            subid: None,
            net,
        };
        let helper = Path::new("/usr/local/bin/vmkit-sandbox");
        assert_eq!(
            egress_control(helper, &plan_for(&spec(), None)).unwrap_err(),
            "it has no NIC"
        );
        let mut attached = spec();
        attached.tap = Some(net::TapAttach {
            tap: "kiln0".into(),
            mac: "02:00:0a:00:00:05".into(),
        });
        let e = egress_control(helper, &plan_for(&attached, None)).unwrap_err();
        assert!(e.contains("attached tap"), "{e}");

        // The control keeps the spec as the namespace has it: IPv6 only if the host had it.
        let mut own = spec();
        own.net = Some(NetSpec {
            egress: net::Egress::DenyAll,
            ipv6: true,
            ..NetSpec::default()
        });
        let policy = Policy {
            nft: "/usr/sbin/nft".into(),
            ruleset: String::new(),
            pasta: "/usr/bin/pasta".into(),
            pasta_args: Vec::new(),
            ipv6: false,
        };
        let plan = plan_for(
            &own,
            Some(NetPlan {
                ip: "/usr/sbin/ip".into(),
                kind: NetKind::Tap(policy),
            }),
        );
        let c = egress_control(helper, &plan).unwrap();
        assert_eq!(
            (c.helper.as_path(), c.nft.as_path()),
            (helper, Path::new("/usr/sbin/nft"))
        );
        assert_eq!((c.spec.egress, c.spec.ipv6), (net::Egress::DenyAll, false));
    }
}
