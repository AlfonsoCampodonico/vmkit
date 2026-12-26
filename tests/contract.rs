//! The vmkit contract suite (kiln spec §11.3): every test runs against both Linux backends,
//! and on macOS against Apple VZ, except the test of the Linux sandbox.
//!
//! Needs KVM and the VMM binaries (Linux) or the signed `vmkit-vz` helper (macOS, `VMKIT_VZ`
//! or `PATH`), and a test kernel and guest:
//!   VMKIT_TEST_KERNEL=<vmlinux or Image>  VMKIT_TEST_INITRAMFS=<initramfs.cpio.gz>
//! On macOS the kernel is an aarch64 `Image` with the `vmkit.reset=poweroff` patch.
//! Without them each test is skipped, unless VMKIT_REQUIRE_KVM_TESTS=1 makes that a failure.
//! Pause and resume live in `tests/pause.rs`, which runs alone.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

use common::{Case, END};
use vmkit::{Backend, Disk, EndReason, Error, GuestExit, VsockSpec};

fn boots_and_ends_with_the_exit_method(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let (_vm, end) = c.run(&c.spec("up"));
    assert_eq!(end.reason, EndReason::Exited, "{end:?}");
    assert_eq!(c.console().matches("VMKIT-GUEST-UP").count(), 1);
    assert!(
        !c.console().contains("Running Firecracker"),
        "VMM log lines in the guest console"
    );
}

/// How a guest reset ends the VM: Firecracker exits on it, Cloud Hypervisor's backstop stops
/// the VMM, and on Apple VZ the kernel's `vmkit.reset=poweroff` turns it into a power-off.
fn reset_end(backend: Backend, c: &Case) -> EndReason {
    #[cfg(target_os = "macos")]
    if backend == Backend::AppleVz {
        return EndReason::Exited;
    }
    let _ = backend;
    match c.vmm.capabilities().guest_exit {
        GuestExit::Reboot => EndReason::Exited,
        GuestExit::Poweroff => EndReason::ResetStopped,
    }
}

fn a_guest_reset_ends_the_vm_once(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let (_vm, end) = c.run(&c.spec("reboot"));
    let expected = reset_end(backend, &c);
    assert_eq!(end.reason, expected, "{end:?}");
    // The workload must never run twice (kiln spec §4.1 backstop).
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(c.console().matches("VMKIT-GUEST-UP").count(), 1, "{}", c.console());
}

fn a_panic_ends_the_vm(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    // Both a panic and PID 1 exiting make the guest reset: Firecracker exits on it
    // (`reboot=k`), Cloud Hypervisor's backstop stops the VMM, and the VZ guest powers off.
    // Never a plain kill.
    let expected = reset_end(backend, &c);
    for action in ["panic", "exit"] {
        let (_vm, end) = c.run(&c.spec(action));
        assert_eq!(end.reason, expected, "{action}: {end:?}");
    }
    assert_eq!(c.console().matches("VMKIT-GUEST-UP").count(), 2, "{}", c.console());
}

fn kill_ends_the_vmm_and_its_api(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut vm = c.vmm.create(&c.spec("idle")).unwrap();
    vm.start().unwrap();
    c.await_console("VMKIT-GUEST-TICK", 1);
    vm.kill().unwrap();
    let end = vm
        .wait_timeout(Duration::from_secs(10))
        .unwrap()
        .expect("killed VMM is reaped");
    assert_eq!((end.reason, end.signal), (EndReason::Killed, Some(9)));
    let api = std::fs::read_dir(c.dir.path().join("sock"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "sock") && !p.ends_with("vsock.sock"))
        .expect("API socket path");
    assert!(
        std::os::unix::net::UnixStream::connect(api).is_err(),
        "nobody serves the API any more"
    );
    vm.kill().unwrap();
    drop(vm);
}

fn disks_attach_in_order(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("disks");
    for (i, sectors) in [8u64, 16, 24].into_iter().enumerate() {
        let path = c.dir.path().join(format!("disk{i}.img"));
        std::fs::File::create(&path).unwrap().set_len(sectors * 512).unwrap();
        spec.disks.push(Disk {
            path,
            read_only: i != 1,
        });
    }
    let (_vm, end) = c.run(&spec);
    assert_eq!(end.reason, EndReason::Exited);
    let disks: Vec<String> = c
        .console()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("VMKIT-DISK ").map(String::from))
        .collect();
    assert_eq!(disks, ["vda 8", "vdb 16", "vdc 24"]);
}

fn a_guest_can_write_sector_0_of_a_writable_disk(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("sector0");
    let path = c.dir.path().join("disk.img");
    std::fs::File::create(&path).unwrap().set_len(1 << 20).unwrap();
    spec.disks.push(Disk {
        path: path.clone(),
        read_only: false,
    });
    let (_vm, end) = c.run(&spec);
    assert_eq!(end.reason, EndReason::Exited, "{end:?}\n{}", c.tail());
    assert!(c.console().contains("VMKIT-SECTOR0 ok"), "{}", c.tail());
    let pattern: Vec<u8> = b"VMKIT-SECTOR0-PATTERN\n".iter().copied().cycle().take(512).collect();
    let mut first = [0u8; 512];
    std::fs::File::open(&path).unwrap().read_exact(&mut first).unwrap();
    assert_eq!(first[..], pattern[..], "sector 0 on the host");
}

fn device_budget_is_enforced_before_any_vmm_starts(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let available = c.vmm.capabilities().available_devices();
    let mut spec = c.spec("disks");
    spec.vsock = Some(VsockSpec { guest_cid: 3 });
    let disk = c.dir.path().join("disk.img");
    std::fs::File::create(&disk).unwrap().set_len(4096).unwrap();
    // vsock takes one device; fill the rest with disks, then one too many.
    spec.disks = (0..available)
        .map(|_| Disk {
            path: disk.clone(),
            read_only: true,
        })
        .collect();
    let err = c.vmm.create(&spec).err().expect("over budget");
    assert!(matches!(err, Error::TooManyDevices { .. }), "{err}");
    assert!(!c.dir.path().join("console.log").exists(), "no VMM was started");
    spec.disks.pop();
    let (_vm, end) = c.run(&spec);
    assert_eq!(end.reason, EndReason::Exited, "exactly the budget boots");
    assert_eq!(c.console().matches("VMKIT-DISK ").count(), available as usize - 1);
}

fn guest_vsock_connections_reach_the_host_socket(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("vsock");
    spec.vsock = Some(VsockSpec { guest_cid: 3 });
    let mut vm = c.vmm.create(&spec).unwrap();
    let host = vm.vsock_socket().expect("vsock socket").to_path_buf();
    // Guest-initiated connections to port P arrive on `<socket>_P` on both backends.
    let listener = UnixListener::bind(format!("{}_1234", host.display())).unwrap();
    vm.start().unwrap();
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + END;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "the guest never connected; console tail:\n{}",
                    c.tail()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line).unwrap();
    assert_eq!(line, "VMKIT-VSOCK-HELLO\n");
    (&stream).write_all(b"HOST-ACK\n").unwrap();
    let end = vm.wait_timeout(END).unwrap().expect("guest ends after the exchange");
    assert_eq!(end.reason, EndReason::Exited);
    assert!(c.console().contains("VMKIT-VSOCK-REPLY HOST-ACK"), "{}", c.console());
}

/// The guest reads and writes the new files through disks it had from boot, and a read-only one
/// stays read-only. A backend that cannot swap says so before anything starts.
fn a_running_vms_disks_can_be_swapped(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("watch");
    let file = |name: &str, sectors: u64, text: &str| {
        let path = c.dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_len(sectors * 512).unwrap();
        path
    };
    for (i, read_only) in [true, false, true].into_iter().enumerate() {
        spec.disks.push(Disk {
            path: file(&format!("boot{i}"), 1 << 20, "BOOT\n"),
            read_only,
        });
    }
    let swap = c.dir.path().join("swap");
    std::fs::create_dir(&swap).unwrap();
    spec.swap_dir = Some(swap);
    if !c.vmm.capabilities().supports_drive_remap {
        let err = c.vmm.create(&spec).err().expect("no swapping");
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        return;
    }
    let mut vm = c.vmm.create(&spec).unwrap();
    vm.start().unwrap();
    c.await_console("VMKIT-WATCH vdc 1048576 BOOT", 2);
    let (ro, rw) = (file("ro", 16, "NEW-RO\n"), file("rw", 24, "VMKIT-ASK\n"));
    vm.swap_disk(0, &ro).unwrap();
    vm.swap_disk(1, &rw).unwrap();
    c.await_console("VMKIT-WATCH vda 16 NEW-RO", 1);
    c.await_console("VMKIT-WATCH vdb 24 VMKIT-ANSWER", 1);
    assert!(std::fs::read(&rw).unwrap().starts_with(b"VMKIT-ANSWER\n"));
    // The same answer to a read-only disk changes nothing.
    let asks = file("asks", 32, "VMKIT-ASK\n");
    vm.swap_disk(2, &asks).unwrap();
    c.await_console("VMKIT-WATCH vdc 32 VMKIT-ASK", 3);
    assert!(std::fs::read(&asks).unwrap().starts_with(b"VMKIT-ASK\n"));
    assert!(matches!(vm.swap_disk(3, &ro), Err(Error::InvalidSpec(_))));
    let err = vm.snapshot(&c.dir.path().join("snap")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}

fn a_symlinked_disk_is_refused(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("disks");
    let real = c.dir.path().join("real.img");
    std::fs::File::create(&real).unwrap().set_len(4096).unwrap();
    let link = c.dir.path().join("link.img");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    spec.disks.push(Disk {
        path: link,
        read_only: true,
    });
    let err = c.vmm.create(&spec).err().expect("a symlink is never followed");
    assert!(matches!(&err, Error::EarlyExit(m) if m.contains("link.img")), "{err}");
}

fn a_run_dir_with_a_comma_boots(backend: Backend) {
    let Some(mut c) = Case::new(backend) else { return };
    // The VMM sees only /vm/sock, so host paths no longer reach Cloud Hypervisor's option parser.
    c.dir = tempfile::Builder::new().prefix("vm,dir").tempdir().unwrap();
    let (_vm, end) = c.run(&c.spec("up"));
    assert_eq!(end.reason, EndReason::Exited, "{end:?}\n{}", c.tail());
}

/// Every path under `dir`, relative to it, without descending into `/vm/sock`.
#[cfg(target_os = "linux")]
fn walk(dir: &std::path::Path, rel: &str, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = format!("{rel}/{}", entry.file_name().to_string_lossy());
        out.push(path.clone());
        if entry.file_type().unwrap().is_dir() && path != "/vm/sock" {
            walk(&entry.path(), &path, out);
        }
    }
}

#[cfg(target_os = "linux")]
fn status_field(status: &str, field: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{field}:")))
        .unwrap_or_else(|| panic!("no {field} in status"))
        .trim()
        .to_string()
}

#[cfg(target_os = "linux")]
fn the_vmm_sees_only_its_own_files_and_holds_no_privileges(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("idle");
    let disk = c.dir.path().join("disk.img");
    std::fs::File::create(&disk).unwrap().set_len(4096).unwrap();
    spec.disks.push(Disk {
        path: disk,
        read_only: true,
    });
    let mut vm = c.vmm.create(&spec).unwrap();
    vm.start().unwrap();
    c.await_console("VMKIT-GUEST-TICK", 1);
    let pid = std::fs::read_to_string(vmkit::sandbox::pid_file(c.dir.path())).unwrap();
    let proc_dir = std::path::PathBuf::from(format!("/proc/{}", pid.trim()));

    let mut seen = Vec::new();
    walk(&proc_dir.join("root"), "", &mut seen);
    seen.sort();
    let expected = [
        "/dev",
        "/dev/kvm",
        "/dev/null",
        "/dev/urandom",
        "/vm",
        "/vm/disk",
        "/vm/disk/0",
        "/vm/initramfs",
        "/vm/kernel",
        // The directory it writes snapshots into.
        "/vm/snap",
        "/vm/sock",
        "/vmm",
    ];
    assert_eq!(seen, expected);

    let status = std::fs::read_to_string(proc_dir.join("status")).unwrap();
    let uid = rustix_free_uid();
    assert_eq!(status_field(&status, "Uid"), format!("{uid}\t{uid}\t{uid}\t{uid}"));
    for caps in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(status_field(&status, caps), "0000000000000000", "{caps}");
    }
    assert_eq!(status_field(&status, "NoNewPrivs"), "1");
    assert!(
        status_field(&status, "NSpid").ends_with("\t1"),
        "PID 1 of its own namespace"
    );
    let limits = std::fs::read_to_string(proc_dir.join("limits")).unwrap();
    assert!(
        limits
            .lines()
            .any(|l| l.starts_with("Max open files") && l.split_whitespace().nth(3) == Some("1024")),
        "{limits}"
    );
    // Each backend filters some of its threads (Cloud Hypervisor per thread, not the main one).
    let filtered = std::fs::read_dir(proc_dir.join("task")).unwrap().any(|t| {
        let status = std::fs::read_to_string(t.unwrap().path().join("status")).unwrap_or_default();
        status_field(&status, "Seccomp") == "2"
    });
    assert!(filtered, "no VMM thread runs under seccomp");
    if vmkit::cgroups_available() {
        let cgroup = std::fs::read_to_string(proc_dir.join("cgroup")).unwrap();
        let path = cgroup.trim().strip_prefix("0::").expect("cgroup v2");
        let max = std::fs::read_to_string(format!("/sys/fs/cgroup{path}/memory.max")).unwrap();
        assert_eq!(max.trim(), ((256u64 + 256) << 20).to_string());
    }
    vm.kill().unwrap();
    vm.wait().unwrap();
    assert!(!proc_dir.exists(), "the VMM is gone once the VM ended");
}

/// The invoking user's uid, from `/proc/self/status`.
#[cfg(target_os = "linux")]
fn rustix_free_uid() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status_field(&status, "Uid")
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

/// The Apple VZ backend's own: what a Linux backend does with a NIC, egress and snapshots
/// has no VZ counterpart, and says so.
/// The guest's last reported `MemTotal`, in MiB.
#[cfg(target_os = "linux")]
fn guest_memory_mib(c: &Case) -> u64 {
    c.console()
        .lines()
        .rev()
        .skip(1) // It may be half written.
        .find_map(|l| l.trim().strip_prefix("VMKIT-MEMORY ")?.parse::<u64>().ok())
        .unwrap_or(0)
        / 1024
}

#[cfg(target_os = "linux")]
fn await_memory(c: &Case, vm: &mut dyn vmkit::Vm, plugged: u32, holds: impl Fn(u64) -> bool) {
    let deadline = Instant::now() + END;
    loop {
        let (seen, reported) = (guest_memory_mib(c), vm.plugged_memory().unwrap());
        if holds(seen) && reported == plugged {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the guest has {seen} MiB and the VMM reports {reported} MiB plugged, not {plugged}; console:
{}",
            c.tail()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
fn memory_is_plugged_and_unplugged_while_the_guest_runs(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let mut spec = c.spec("memory");
    spec.hotplug_memory_mib = 1024;
    spec.cmdline.push("memhp_default_state=online_movable".into());
    let mut vm = c.vmm.create(&spec).unwrap();
    vm.start().unwrap();
    c.await_console("VMKIT-MEMORY", 2);
    let boot = guest_memory_mib(&c);
    assert!((100..=256).contains(&boot), "{boot} MiB at boot");
    assert_eq!(vm.plugged_memory().unwrap(), 0);
    vm.plug_memory(512).unwrap();
    await_memory(&c, vm.as_mut(), 512, |m| m >= boot + 500);
    vm.plug_memory(128).unwrap();
    await_memory(&c, vm.as_mut(), 128, |m| m <= boot + 140);
    vm.plug_memory(0).unwrap();
    await_memory(&c, vm.as_mut(), 0, |m| m <= boot + 12);
    let err = vm.plug_memory(2048).unwrap_err();
    assert!(matches!(err, Error::InvalidSpec(_)), "{err}");
    let err = vm.snapshot(&c.dir.path().join("snap")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
    vm.kill().unwrap();
}

#[cfg(target_os = "macos")]
fn no_network_and_no_snapshots(backend: Backend) {
    let Some(c) = Case::new(backend) else { return };
    let caps = c.vmm.capabilities();
    assert!(!caps.supports_snapshot);
    let mut spec = c.spec("idle");
    spec.net = Some(vmkit::NetSpec::default());
    let err = c.vmm.create(&spec).err().expect("no NIC on apple-vz");
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
    spec.net = None;
    let mut vm = c.vmm.create(&spec).unwrap();
    vm.start().unwrap();
    c.await_console("VMKIT-GUEST-TICK", 1);
    let err = vm.set_egress(vmkit::EgressGate::Closed).unwrap_err();
    assert!(matches!(err, Error::EgressUnavailable(_)), "{err}");
    let err = vm.snapshot(&c.dir.path().join("snap")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
    assert!(!c.dir.path().join("snap").exists());
    vm.kill().unwrap();
    assert_eq!(vm.wait().unwrap().reason, EndReason::Killed);
}

/// `linux` tests run on Firecracker and Cloud Hypervisor; `all` tests also on Apple VZ (macOS),
/// with `vz` the Apple VZ backend's own.
macro_rules! contract {
    (linux: [$($linux:ident),* $(,)?], all: [$($all:ident),* $(,)?], vz: [$($vz:ident),* $(,)?] $(,)?) => {
        #[cfg(target_os = "linux")]
        mod firecracker {
            $( #[test] fn $linux() { super::$linux(vmkit::Backend::Firecracker) } )*
            $( #[test] fn $all() { super::$all(vmkit::Backend::Firecracker) } )*
        }
        #[cfg(target_os = "linux")]
        mod cloud_hypervisor {
            $( #[test] fn $linux() { super::$linux(vmkit::Backend::CloudHypervisor) } )*
            $( #[test] fn $all() { super::$all(vmkit::Backend::CloudHypervisor) } )*
        }
        #[cfg(target_os = "macos")]
        mod apple_vz {
            $( #[test] fn $all() { super::$all(vmkit::Backend::AppleVz) } )*
            $( #[test] fn $vz() { super::$vz(vmkit::Backend::AppleVz) } )*
        }
    };
}

contract!(
    linux: [
        the_vmm_sees_only_its_own_files_and_holds_no_privileges,
        memory_is_plugged_and_unplugged_while_the_guest_runs,
    ],
    all: [
        boots_and_ends_with_the_exit_method,
        a_guest_reset_ends_the_vm_once,
        a_panic_ends_the_vm,
        kill_ends_the_vmm_and_its_api,
        disks_attach_in_order,
        a_guest_can_write_sector_0_of_a_writable_disk,
        device_budget_is_enforced_before_any_vmm_starts,
        guest_vsock_connections_reach_the_host_socket,
        a_running_vms_disks_can_be_swapped,
        a_symlinked_disk_is_refused,
        a_run_dir_with_a_comma_boots,
    ],
    vz: [no_network_and_no_snapshots],
);
