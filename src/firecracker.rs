//! The Firecracker driver.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use crate::binary::{self, Version};
use crate::bundle::{self, Expect, Layout, VmmId};
use crate::error::{Error, Result};
use crate::net::{self, EgressGate};
use crate::process::{self, Proc};
use crate::sandbox::{self, Mount};
use crate::snapshot::{self, Restore, Shape};
use crate::spec::{Capabilities, GuestExit, HOTPLUG_ALIGN_MIB, RestoreSpec, SnapshotBundle, VmEnd, VmSpec};
use crate::vmm::{Vm, Vmm, check_plug};

pub const MIN_VERSION: Version = (1, 17, 0);
const NAME: &str = "firecracker";
/// What a Firecracker snapshot is made of.
pub(crate) const LAYOUT: Layout = Layout {
    state: &["vmstate"],
    memory: "memory",
};
/// Snapshot and restore move all of guest memory.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(600);

pub struct Firecracker {
    binary: PathBuf,
    version: Version,
    /// The sandbox helper every VMM runs under.
    sandbox: PathBuf,
    arch: &'static str,
}

impl Firecracker {
    /// Finds the binary (`$VMKIT_FIRECRACKER`, else `PATH`) and checks its version.
    pub fn discover() -> Result<Self> {
        let binary = binary::find("firecracker", "VMKIT_FIRECRACKER")?;
        let version = binary::check_version(&binary, NAME, MIN_VERSION)?;
        Ok(Self {
            binary,
            version,
            sandbox: sandbox::find_helper()?,
            arch: std::env::consts::ARCH,
        })
    }

    /// Kernel arguments Firecracker needs, because custom `boot_args` replace its defaults.
    fn backend_args(&self) -> Vec<String> {
        let mut args = vec![format!("console={}", self.capabilities().console)];
        if self.arch == "x86_64" {
            // x86_64 Firecracker exits only on a keyboard-controller reset.
            args.extend(["reboot=k", "i8042.noaux", "i8042.nomux", "i8042.dumbkbd"].map(String::from));
        }
        args
    }

    fn id(&self) -> VmmId {
        VmmId {
            name: NAME.into(),
            version: binary::show(self.version),
        }
    }

    /// Starts Firecracker in the sandbox for `spec` (plus `extra` mounts), ready for its API.
    fn spawn(&self, spec: &VmSpec, extra: &[Mount], shape: Shape) -> Result<FirecrackerVm> {
        let api = sandbox::host(spec, "firecracker.sock");
        // Without --log-path Firecracker logs to stdout, which is the guest console.
        // It does not open the file for appending, so stderr gets a file of its own.
        let log = sandbox::host(spec, "firecracker.log");
        let args = vec![
            "--api-sock".into(),
            sandbox::inside("firecracker.sock"),
            "--id".into(),
            "vmkit".into(),
            "--log-path".into(),
            sandbox::inside("firecracker.log"),
        ];
        std::fs::create_dir_all(spec.run_dir.join("sock"))?;
        if let Some(dir) = &spec.swap_dir {
            std::fs::create_dir_all(dir.join("ro"))?;
            std::fs::create_dir_all(dir.join("rw"))?;
        }
        std::fs::create_dir_all(spec.snap_dir())?;
        process::clear_socket(&api)?;
        process::create_vmm_file(&log)?;
        let proc = sandbox::spawn_vmm(
            &self.sandbox,
            &self.binary,
            &args,
            spec,
            &spec.run_dir.join("firecracker.stderr"),
            extra,
        )?
        .with_log(&log);
        let vm = FirecrackerVm {
            proc,
            api,
            vsock: None,
            caps: self.capabilities(),
            shape,
            swap_dir: spec.swap_dir.clone(),
            pluggable_mib: spec.hotplug_memory_mib,
        };
        vm.proc.wait_for_socket(&vm.api)?;
        Ok(vm)
    }
}

/// The body of `PUT /snapshot/create`: a full snapshot into the VMM's own directory.
fn create_body() -> Value {
    json!({
        "snapshot_type": "Full",
        "snapshot_path": format!("{}/{}", snapshot::VMM_DIR, LAYOUT.state[0]),
        "mem_file_path": format!("{}/{}", snapshot::VMM_DIR, LAYOUT.memory),
    })
}

/// The body of `PUT /snapshot/load`. The vsock UDS and the tap keep the names they were
/// recorded with, which every sandbox has, so nothing is overridden; the VM stays paused.
fn load_body() -> Value {
    json!({
        "snapshot_path": format!("{}/{}", sandbox::SNAPSHOT, LAYOUT.state[0]),
        "mem_backend": {
            "backend_type": "File",
            "backend_path": format!("{}/{}", sandbox::SNAPSHOT, LAYOUT.memory),
        },
        "resume_vm": false,
    })
}

impl Vmm for Firecracker {
    fn name(&self) -> &'static str {
        NAME
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            max_virtio_devices: if self.arch == "aarch64" { 92 } else { 17 },
            implicit_devices: 0,
            supports_snapshot: true,
            supports_diff_snapshot: true,
            supports_balloon: true,
            supports_drive_remap: true,
            // The memory file is mapped MAP_PRIVATE: pages come in as the guest touches them.
            lazy_memory: true,
            supports_memory_hotplug: true,
            guest_exit: GuestExit::Reboot,
            console: "ttyS0",
        }
    }

    fn create(&self, spec: &VmSpec) -> Result<Box<dyn Vm>> {
        spec.check(&self.capabilities())?;
        let mut vm = self.spawn(spec, &[], Shape::of(spec, self.id()))?;
        vm.configure(spec, &self.backend_args())?;
        Ok(Box::new(vm))
    }

    fn restore(&self, bundle: &SnapshotBundle, rs: &RestoreSpec) -> Result<Box<dyn Vm>> {
        let version = binary::show(self.version);
        let expect = Expect {
            vmm: NAME,
            version: &version,
            arch: self.arch,
            layout: LAYOUT,
        };
        let restore = Restore::prepare(bundle, rs, &expect)?;
        restore.spec.check(&self.capabilities())?;
        if restore.spec.vsock.is_some() {
            // Firecracker binds the recorded UDS again, and refuses an existing file.
            process::clear_socket(&sandbox::host(&restore.spec, "vsock.sock"))?;
        }
        let mut vm = self.spawn(&restore.spec, &restore.mounts, restore.shape())?;
        vm.slow_call("PUT", "/snapshot/load", load_body())?;
        if restore.spec.vsock.is_some() {
            vm.vsock = Some(sandbox::host(&restore.spec, "vsock.sock"));
        }
        Ok(Box::new(vm))
    }
}

struct FirecrackerVm {
    proc: Proc,
    api: PathBuf,
    vsock: Option<PathBuf>,
    caps: Capabilities,
    shape: Shape,
    swap_dir: Option<PathBuf>,
    /// [`VmSpec::hotplug_memory_mib`].
    pluggable_mib: u32,
}

impl FirecrackerVm {
    fn call(&self, method: &'static str, path: &str, body: Value) -> Result<()> {
        self.call_timeout(method, path, body, None)
    }

    fn slow_call(&self, method: &'static str, path: &str, body: Value) -> Result<()> {
        self.call_timeout(method, path, body, Some(SNAPSHOT_TIMEOUT))
    }

    fn call_timeout(&self, method: &'static str, path: &str, body: Value, timeout: Option<Duration>) -> Result<()> {
        let r = match timeout {
            Some(t) => self.proc.request_timeout(&self.api, method, path, Some(&body), t)?,
            None => self.proc.request(&self.api, method, path, Some(&body))?,
        };
        if !(200..300).contains(&r.status) {
            return Err(Error::Api {
                backend: NAME,
                method,
                path: path.into(),
                status: r.status,
                body: r.body,
            });
        }
        Ok(())
    }

    fn configure(&mut self, spec: &VmSpec, backend_args: &[String]) -> Result<()> {
        self.call(
            "PUT",
            "/machine-config",
            json!({"vcpu_count": spec.vcpus, "mem_size_mib": spec.memory_mib}),
        )?;
        if spec.hotplug_memory_mib > 0 {
            self.call("PUT", "/hotplug/memory", hotplug_body(spec.hotplug_memory_mib))?;
        }
        let mut boot = json!({
            "kernel_image_path": sandbox::KERNEL,
            "boot_args": spec.cmdline.iter().chain(backend_args).cloned().collect::<Vec<_>>().join(" "),
        });
        if spec.initramfs.is_some() {
            boot["initrd_path"] = json!(sandbox::INITRAMFS);
        }
        self.call("PUT", "/boot-source", boot)?;
        // Drives attach in this order: vda, vdb, ...
        for (i, d) in spec.disks.iter().enumerate() {
            let id = format!("disk{i}");
            self.call(
                "PUT",
                &format!("/drives/{id}"),
                json!({"drive_id": id, "path_on_host": sandbox::disk(i), "is_root_device": false, "is_read_only": d.read_only}),
            )?;
        }
        if let Some(v) = spec.vsock {
            let uds = sandbox::host(spec, "vsock.sock");
            process::clear_socket(&uds)?;
            let inside = sandbox::inside("vsock.sock");
            self.call("PUT", "/vsock", json!({"guest_cid": v.guest_cid, "uds_path": inside}))?;
            self.vsock = Some(uds);
        }
        if let Some(nic) = network_interface(spec) {
            self.call("PUT", "/network-interfaces/eth0", nic)?;
        }
        Ok(())
    }
}

/// The body of `PUT /hotplug/memory`: 2 MiB blocks, in slots the host maps as they fill.
fn hotplug_body(mib: u32) -> Value {
    json!({"total_size_mib": mib, "block_size_mib": 2, "slot_size_mib": HOTPLUG_ALIGN_MIB})
}

/// The `plugged_size_mib` of `GET /hotplug/memory`.
fn plugged(body: &str) -> Option<u32> {
    let v: Value = serde_json::from_str(body).ok()?;
    u32::try_from(v["plugged_size_mib"].as_u64()?).ok()
}

/// The `eth0` body: vmkit's own tap in the VM's namespace, or the caller's attached one.
fn network_interface(spec: &VmSpec) -> Option<Value> {
    let (tap, mac) = match (&spec.net, &spec.tap) {
        (Some(_), _) => (net::TAP, net::GUEST_MAC),
        (None, Some(t)) => (t.tap.as_str(), t.mac.as_str()),
        (None, None) => return None,
    };
    Some(json!({"iface_id": "eth0", "host_dev_name": tap, "guest_mac": mac}))
}

impl Vm for FirecrackerVm {
    fn start(&mut self) -> Result<()> {
        self.call("PUT", "/actions", json!({"action_type": "InstanceStart"}))
    }

    fn pause(&mut self) -> Result<()> {
        self.call("PATCH", "/vm", json!({"state": "Paused"}))
    }

    fn resume(&mut self) -> Result<()> {
        self.call("PATCH", "/vm", json!({"state": "Resumed"}))
    }

    fn kill(&mut self) -> Result<()> {
        self.proc.kill()
    }

    fn wait(&mut self) -> Result<VmEnd> {
        Ok(self.proc.wait(None)?.expect("an unbounded wait returns an end"))
    }

    fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<VmEnd>> {
        self.proc.wait(Some(timeout))
    }

    fn snapshot(&mut self, dest: &Path) -> Result<SnapshotBundle> {
        self.shape.check_snapshot()?;
        bundle::prepare_dest(dest)?;
        self.pause()?;
        let made = self.shape.vmm_dir()?;
        self.slow_call("PUT", "/snapshot/create", create_body())?;
        self.shape.finish(LAYOUT, dest, made)
    }

    fn capabilities(&self) -> Capabilities {
        self.caps
    }

    fn vsock_socket(&self) -> Option<&Path> {
        self.vsock.as_deref()
    }

    fn swap_disk(&mut self, disk: usize, path: &Path) -> Result<()> {
        let Some(dir) = &self.swap_dir else {
            return Err(Error::Unsupported("swapping a disk of a VM without a swap_dir"));
        };
        let Some(d) = self.shape.disks.get_mut(disk) else {
            return Err(Error::InvalidSpec(format!("the VM has no disk {disk}")));
        };
        let inside = sandbox::link_swap(dir, disk, d.read_only, path)?;
        d.path = path.to_path_buf();
        self.shape.swapped = true;
        let id = format!("disk{disk}");
        self.call(
            "PATCH",
            &format!("/drives/{id}"),
            json!({"drive_id": id, "path_on_host": inside}),
        )
    }

    fn plug_memory(&mut self, mib: u32) -> Result<()> {
        check_plug(mib, self.pluggable_mib)?;
        self.call("PATCH", "/hotplug/memory", json!({"requested_size_mib": mib}))
    }

    fn plugged_memory(&mut self) -> Result<u32> {
        check_plug(0, self.pluggable_mib)?;
        let r = self.proc.request(&self.api, "GET", "/hotplug/memory", None)?;
        plugged(&r.body).ok_or_else(|| Error::Api {
            backend: NAME,
            method: "GET",
            path: "/hotplug/memory".into(),
            status: r.status,
            body: r.body,
        })
    }

    fn set_egress(&mut self, gate: EgressGate) -> Result<()> {
        self.proc.set_egress(gate)
    }
}

impl Drop for FirecrackerVm {
    fn drop(&mut self) {
        let _ = self.proc.kill();
        let _ = self.proc.wait(Some(Duration::from_secs(5)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> VmSpec {
        VmSpec {
            kernel: "/k/vmlinux".into(),
            initramfs: None,
            cmdline: Vec::new(),
            disks: Vec::new(),
            vcpus: 1,
            memory_mib: 128,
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

    #[test]
    fn the_plugged_size_is_read_from_the_status() {
        let status = r#"{"total_size_mib":1024,"slot_size_mib":128,"block_size_mib":2,"plugged_size_mib":256,"requested_size_mib":512}"#;
        assert_eq!(plugged(status), Some(256));
        assert_eq!(plugged(r#"{"fault_message":"no such device"}"#), None);
    }

    #[test]
    fn the_nic_is_vmkits_tap_or_the_attached_one() {
        let mut s = spec();
        assert_eq!(network_interface(&s), None);
        s.net = Some(net::NetSpec::default());
        assert_eq!(
            network_interface(&s),
            Some(json!({"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "06:00:ac:1e:00:02"}))
        );
        s.net = None;
        s.tap = Some(net::TapAttach {
            tap: "kiln0".into(),
            mac: "0a:58:0a:f4:01:05".into(),
        });
        assert_eq!(
            network_interface(&s),
            Some(json!({"iface_id": "eth0", "host_dev_name": "kiln0", "guest_mac": "0a:58:0a:f4:01:05"}))
        );
    }
}
