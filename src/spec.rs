//! What a VM is made of, what backends can do, and how a VM ends (kiln spec §4.1).

use std::path::PathBuf;

use crate::net::{NetSpec, TapAttach};

/// One block device, in boot order (`vda`, `vdb`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub path: PathBuf,
    pub read_only: bool,
}

/// A vsock device. Guest-initiated connections to host port `P` arrive on the Unix
/// socket `<Vm::vsock_socket()>_P` (both backends use this hybrid scheme).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsockSpec {
    pub guest_cid: u32,
}

/// A VM to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub kernel: PathBuf,
    pub initramfs: Option<PathBuf>,
    /// Kernel arguments from the caller. The driver appends the console and its
    /// backend's own parameters; nothing else contributes (kiln spec §8.3).
    pub cmdline: Vec<String>,
    pub disks: Vec<Disk>,
    pub vcpus: u8,
    pub memory_mib: u32,
    /// Memory that can be plugged in while the VM runs, on top of `memory_mib`
    /// ([`crate::Vm::plug_memory`]): a multiple of [`HOTPLUG_ALIGN_MIB`], 0 for none. It takes
    /// one virtio device and nothing of the host's until it is plugged. The guest must bring
    /// new memory online (kernel argument `memhp_default_state=`), and a VM with it cannot be
    /// snapshotted.
    pub hotplug_memory_mib: u32,
    pub vsock: Option<VsockSpec>,
    /// A NIC in the VM's own network namespace (kiln spec §9.3).
    pub net: Option<NetSpec>,
    /// A NIC on a tap the caller made in its own network namespace, where the VMM then
    /// stays ([`TapAttach`]). A VM has `net` or `tap`, not both.
    pub tap: Option<TapAttach>,
    /// Lets [`crate::Vm::swap_disk`] give the running VM's disks other files: a private directory,
    /// which must exist, on the filesystem of those files (they are hard-linked into it).
    /// Needs [`Capabilities::supports_drive_remap`].
    pub swap_dir: Option<PathBuf>,
    /// Guest serial output is appended here. It is opened (create, append) in the caller's
    /// process before the VMM starts, so it may be a FIFO the caller reads.
    pub console_log: PathBuf,
    /// A private (0700) directory for this VM's sandbox plan and logs; it must exist.
    /// The VMM itself sees only `<run_dir>/sock`, its sockets and own logs.
    pub run_dir: PathBuf,
    /// Where the VM's large files go: the memory and state a snapshot writes, before they move
    /// into the bundle, in `<scratch_dir>/vmm` (which the VMM sees and may write). A private
    /// (0700) directory that must exist. `None` means `run_dir`, often a tmpfs, whose pages
    /// count against the VM's own memory limit; give a directory on disk, best on the
    /// bundles' filesystem, to a VM that will be snapshotted.
    pub scratch_dir: Option<PathBuf>,
}

/// What [`VmSpec::hotplug_memory_mib`] is a multiple of.
pub const HOTPLUG_ALIGN_MIB: u32 = 128;

/// How the guest must end itself so that the VMM process exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestExit {
    /// `reboot(2)`; Firecracker exits on reboot on both arches.
    Reboot,
    /// Power off; Cloud Hypervisor exits on power-off and rebuilds the VM on reset.
    Poweroff,
}

/// What a backend supports. Callers decide from these, never from the backend's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capabilities {
    /// Virtio devices the machine model allows in total.
    pub max_virtio_devices: u32,
    /// Devices the backend always adds itself (Cloud Hypervisor's RNG).
    pub implicit_devices: u32,
    /// Whether `Vm::snapshot` and `Vmm::restore` work at all. When false they fail with
    /// [`crate::Error::Unsupported`].
    pub supports_snapshot: bool,
    pub supports_diff_snapshot: bool,
    pub supports_balloon: bool,
    pub supports_drive_remap: bool,
    /// Whether a lazy restore maps guest memory on demand. When false, a lazy restore still
    /// works, but fetches all of the memory (not its zero chunks) before the guest resumes.
    pub lazy_memory: bool,
    /// Whether [`VmSpec::hotplug_memory_mib`] works. When false, a spec with it is refused.
    pub supports_memory_hotplug: bool,
    pub guest_exit: GuestExit,
    /// The guest console device, e.g. `ttyS0`.
    pub console: &'static str,
}

impl Capabilities {
    /// Devices left for the caller's disks, vsock and network.
    pub fn available_devices(&self) -> u32 {
        self.max_virtio_devices.saturating_sub(self.implicit_devices)
    }
}

/// Why a VM ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// The VMM exited by itself (the guest ended, or the VMM failed).
    Exited,
    /// `Vm::kill` was called.
    Killed,
    /// The guest reset and `vmkit` stopped the VMM rather than let it reboot.
    ResetStopped,
    /// The reset backstop could not watch the VMM, so `vmkit` killed it; see `<run_dir>/backstop.log`.
    BackstopFailed,
}

/// How a VM ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmEnd {
    pub reason: EndReason,
    /// The VMM's exit code, if it exited normally.
    pub code: Option<i32>,
    /// The signal that ended the VMM, if any.
    pub signal: Option<i32>,
}

/// A snapshot on disk: `bundle.json`, the VMM's files and the captured disks (see
/// [`crate::BundleInfo`]). A bundle is never modified by restoring it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBundle {
    pub dir: PathBuf,
}

/// Where a disk of a restored VM comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreDisk {
    /// The content the bundle captured (writable disks always are).
    Captured,
    /// A host file holding what the disk held when the snapshot was taken (read-only disks,
    /// which bundles do not capture).
    Host(PathBuf),
}

/// Where a restored VM's resources live.
#[derive(Clone)]
pub struct RestoreSpec {
    /// One per disk of the snapshot, in order.
    pub disks: Vec<RestoreDisk>,
    /// Guest serial output is appended here, as for [`VmSpec::console_log`].
    pub console_log: PathBuf,
    /// A private (0700) directory for this VM, as for [`VmSpec::run_dir`]; it must exist.
    pub run_dir: PathBuf,
    /// A NIC, present exactly when the snapshot's VM had one.
    pub net: Option<NetSpec>,
    /// Serves the bundle's files that are not in its directory but in its `lazy.json`
    /// (lazy restore, Linux). Every chunk is verified, whatever the source.
    pub chunks: Option<std::sync::Arc<dyn crate::lazy::ChunkSource>>,
    /// Where the restored VM's large files go: copies of captured disks, the local backing of
    /// lazily served files, and what [`VmSpec::scratch_dir`] holds. `None` means `run_dir`, often a tmpfs; give a directory on disk
    /// for VMs with large memory or disks.
    pub scratch_dir: Option<PathBuf>,
}

impl std::fmt::Debug for RestoreSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreSpec")
            .field("disks", &self.disks)
            .field("console_log", &self.console_log)
            .field("run_dir", &self.run_dir)
            .field("net", &self.net)
            .field("chunks", &self.chunks.as_ref().map(|_| "..."))
            .field("scratch_dir", &self.scratch_dir)
            .finish()
    }
}

impl VmSpec {
    /// The host side of `/vm/snap`, the directory the VMM writes snapshots into.
    pub(crate) fn snap_dir(&self) -> PathBuf {
        self.scratch_dir.as_ref().unwrap_or(&self.run_dir).join("vmm")
    }

    /// The virtio devices this VM needs: its disks, vsock, network and pluggable memory.
    pub fn devices_needed(&self) -> u32 {
        self.disks.len() as u32
            + u32::from(self.vsock.is_some())
            + u32::from(self.has_nic())
            + u32::from(self.hotplug_memory_mib > 0)
    }

    /// The VM has a network interface (its own network, or an attached tap).
    pub fn has_nic(&self) -> bool {
        self.net.is_some() || self.tap.is_some()
    }

    /// Rejects a spec the backend cannot run; drivers call this before starting anything.
    pub fn check(&self, caps: &Capabilities) -> crate::Result<()> {
        let requested = self.devices_needed();
        if requested > caps.available_devices() {
            return Err(crate::Error::TooManyDevices {
                requested,
                available: caps.available_devices(),
            });
        }
        if self.vcpus == 0 || self.memory_mib < 64 {
            return Err(crate::Error::InvalidSpec(
                "at least 1 vCPU and 64 MiB of memory are required".into(),
            ));
        }
        if self.hotplug_memory_mib > 0 {
            if !caps.supports_memory_hotplug {
                return Err(crate::Error::Unsupported("memory hotplug on this backend"));
            }
            if self.hotplug_memory_mib % HOTPLUG_ALIGN_MIB != 0 {
                return Err(crate::Error::InvalidSpec(format!(
                    "pluggable memory must be a multiple of {HOTPLUG_ALIGN_MIB} MiB, not {} MiB",
                    self.hotplug_memory_mib
                )));
            }
        }
        if self
            .cmdline
            .iter()
            .any(|a| a.is_empty() || a.contains(char::is_whitespace))
        {
            return Err(crate::Error::InvalidSpec(
                "kernel arguments must be single non-empty words".into(),
            ));
        }
        // Paths go to the VMMs as JSON strings, which cannot carry arbitrary bytes.
        let paths = [&self.kernel, &self.console_log, &self.run_dir]
            .into_iter()
            .chain(self.initramfs.as_ref())
            .chain(self.swap_dir.as_ref())
            .chain(self.disks.iter().map(|d| &d.path));
        for path in paths {
            if path.to_str().is_none() {
                return Err(crate::Error::InvalidSpec(format!(
                    "path {} is not valid UTF-8",
                    path.display()
                )));
            }
        }
        if !self.run_dir.is_dir() {
            return Err(crate::Error::InvalidSpec(format!(
                "run_dir {} is not an existing directory",
                self.run_dir.display()
            )));
        }
        if let Some(dir) = &self.swap_dir {
            if !caps.supports_drive_remap {
                return Err(crate::Error::Unsupported("swapping a disk on this backend"));
            }
            if !dir.is_dir() {
                return Err(crate::Error::InvalidSpec(format!(
                    "swap_dir {} is not an existing directory",
                    dir.display()
                )));
            }
        }
        if let Some(n) = &self.net {
            n.check().map_err(crate::Error::InvalidSpec)?;
        }
        if let Some(t) = &self.tap {
            if self.net.is_some() {
                return Err(crate::Error::InvalidSpec(
                    "a VM has either a network or an attached tap, not both".into(),
                ));
            }
            t.check().map_err(crate::Error::InvalidSpec)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An existing directory for `run_dir`.
    fn here() -> PathBuf {
        std::env::temp_dir()
    }

    fn spec(disks: usize) -> VmSpec {
        VmSpec {
            kernel: "k".into(),
            initramfs: None,
            cmdline: vec!["quiet".into()],
            disks: (0..disks)
                .map(|i| Disk {
                    path: format!("d{i}").into(),
                    read_only: true,
                })
                .collect(),
            vcpus: 1,
            memory_mib: 128,
            hotplug_memory_mib: 0,
            vsock: Some(VsockSpec { guest_cid: 3 }),
            net: None,
            tap: None,
            swap_dir: None,
            console_log: "c".into(),
            run_dir: here(),
            scratch_dir: None,
        }
    }

    const CAPS: Capabilities = Capabilities {
        max_virtio_devices: 31,
        implicit_devices: 1,
        supports_snapshot: true,
        supports_diff_snapshot: false,
        supports_balloon: true,
        supports_drive_remap: false,
        lazy_memory: false,
        supports_memory_hotplug: true,
        guest_exit: GuestExit::Poweroff,
        console: "ttyAMA0",
    };

    #[test]
    fn device_budget_counts_disks_vsock_net_and_implicit_devices() {
        assert!(spec(29).check(&CAPS).is_ok(), "29 disks + vsock + rng = 31");
        let err = spec(30).check(&CAPS).unwrap_err();
        assert!(
            matches!(
                err,
                crate::Error::TooManyDevices {
                    requested: 31,
                    available: 30,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn paths_must_be_valid_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = std::path::PathBuf::from(OsStr::from_bytes(b"/tmp/\xff.img"));
        let mut s = spec(1);
        s.disks[0].path = bad.clone();
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(_))));
        let mut s = spec(0);
        s.kernel = bad.clone();
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(_))));
        let mut s = spec(0);
        s.initramfs = Some(bad.clone());
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(_))));
        let mut s = spec(0);
        s.run_dir = bad;
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(_))));
        assert!(spec(1).check(&CAPS).is_ok());
    }

    #[test]
    fn a_swap_dir_needs_a_backend_that_can_swap() {
        let mut s = spec(1);
        s.swap_dir = Some(here());
        assert!(matches!(s.check(&CAPS), Err(crate::Error::Unsupported(_))));
        let caps = Capabilities {
            supports_drive_remap: true,
            ..CAPS
        };
        assert!(s.check(&caps).is_ok());
        s.swap_dir = Some(here().join("missing"));
        assert!(matches!(s.check(&caps), Err(crate::Error::InvalidSpec(_))));
    }

    #[test]
    fn the_run_dir_must_be_an_existing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = spec(0);
        s.run_dir = dir.path().to_path_buf();
        assert!(s.check(&CAPS).is_ok());
        s.run_dir = dir.path().join("missing");
        let err = s.check(&CAPS).unwrap_err();
        assert!(
            matches!(&err, crate::Error::InvalidSpec(m) if m.contains("missing")),
            "{err}"
        );
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        s.run_dir = file;
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(_))));
    }

    #[test]
    fn invalid_port_forwards_are_refused_before_anything_starts() {
        use crate::net::{PortForward, Protocol};
        let mut s = spec(0);
        let fwd = PortForward {
            protocol: Protocol::Tcp,
            address: std::net::Ipv4Addr::LOCALHOST,
            host: 8080,
            guest: 80,
        };
        s.net = Some(NetSpec {
            forwards: vec![fwd, fwd],
            ..NetSpec::default()
        });
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(m)) if m.contains("8080")));
    }

    fn kiln0() -> TapAttach {
        TapAttach {
            tap: "kiln0".into(),
            mac: "02:00:0a:00:00:05".into(),
        }
    }

    #[test]
    fn an_attached_tap_is_one_device_and_excludes_a_network() {
        let mut s = spec(29);
        s.tap = Some(kiln0());
        assert_eq!(s.devices_needed(), 31, "29 disks + vsock + the tap");
        assert!(matches!(
            s.check(&CAPS),
            Err(crate::Error::TooManyDevices { requested: 31, .. })
        ));
        let mut s = spec(1);
        s.tap = Some(kiln0());
        assert!(s.check(&CAPS).is_ok());
        s.net = Some(NetSpec::default());
        assert!(
            matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(m)) if m.contains("either a network or an attached tap"))
        );
        s.net = None;
        s.tap = Some(TapAttach {
            mac: "ff:ff:ff:ff:ff:ff".into(),
            ..kiln0()
        });
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(m)) if m.contains("MAC")));
    }

    #[test]
    fn pluggable_memory_takes_a_device_and_needs_a_backend_that_plugs_it() {
        let mut s = spec(28);
        s.hotplug_memory_mib = 1024;
        assert!(s.check(&CAPS).is_ok(), "28 disks + vsock + memory + rng = 31");
        s.disks = spec(29).disks;
        assert!(matches!(
            s.check(&CAPS),
            Err(crate::Error::TooManyDevices { requested: 31, .. })
        ));
        let mut s = spec(1);
        s.hotplug_memory_mib = 100;
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(m)) if m.contains("128 MiB")));
        s.hotplug_memory_mib = 128;
        let none = Capabilities {
            supports_memory_hotplug: false,
            ..CAPS
        };
        assert!(matches!(s.check(&none), Err(crate::Error::Unsupported(_))));
        s.hotplug_memory_mib = 0;
        assert!(s.check(&none).is_ok());
    }

    #[test]
    fn kernel_arguments_are_single_words() {
        let mut s = spec(0);
        s.cmdline.push("a b".into());
        assert!(matches!(s.check(&CAPS), Err(crate::Error::InvalidSpec(_))));
    }
}
