//! The restriction an app runs under on WSL: nothing under the denied directory executes, by any path or environment, and everything else behaves.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use iris_os::confine::{Confinement, windows_mounts};

#[test]
fn nothing_under_a_denied_directory_executes_by_any_route_and_everything_else_does() {
    let root = std::env::temp_dir().join(format!("iris-confine-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["denied/sub", "free/a", "free/b"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    for at in ["denied/sub/tool", "free/tool"] {
        std::fs::write(root.join(at), "#!/bin/sh\necho ran\n").unwrap();
        std::fs::set_permissions(root.join(at), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::os::unix::fs::symlink(root.join("denied/sub/tool"), root.join("free/link")).unwrap();
    let confinement = Confinement::no_execute_under(&[root.join("denied")]).expect("Landlock");
    let run = |script: String| {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(script);
        confinement.apply(&mut command);
        let out = command.output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let r = root.display();
    for denied in [format!("{r}/denied/sub/tool"), format!("{r}/free/link"), format!("env -i setsid -w /bin/sh -c {r}/denied/sub/tool")] {
        assert!(!run(denied.clone()).0, "{denied} ran");
    }
    assert_eq!(run(format!("{r}/free/tool")).1, "ran\n");
    // a domain refuses moves across directories unless they are granted, and git among others needs them
    let moves = format!("echo x > {r}/free/a/f && ln {r}/free/a/f {r}/free/b/g && mv {r}/free/a/f {r}/free/b/h && mv {r}/denied/sub {r}/denied/moved");
    assert!(run(moves).0);
    std::fs::remove_dir_all(&root).unwrap();
}

const EXT4: &str = "/dev/sdd / ext4 rw 0 0\n";

fn paths(list: &[&str]) -> Vec<std::path::PathBuf> {
    list.iter().map(std::path::PathBuf::from).collect()
}

#[test]
fn on_wsl_every_host_share_is_denied_however_it_is_mounted() {
    let plan9 = concat!(
        "drivers /usr/lib/wsl/drivers 9p ro,aname=drivers;fmask=222 0 0\n",
        "C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000 0 0\n",
        "D: /mnt/my\\040disk drvfs rw 0 0\n",
        "/dev/sdd / ext4 rw 0 0\n",
    );
    assert_eq!(windows_mounts(plan9, true).unwrap(), paths(&["/usr/lib/wsl/drivers", "/mnt/c", "/mnt/my disk"]));
    let virtio = "drvfsaC /mnt/c virtiofs rw,noatime 0 0\ndrivers /usr/lib/wsl/drivers virtiofs ro 0 0\n";
    assert_eq!(windows_mounts(&format!("{virtio}{EXT4}"), true).unwrap(), paths(&["/mnt/c", "/usr/lib/wsl/drivers"]));
}

#[test]
fn a_wsl_with_no_drive_to_be_seen_is_refused_and_another_linux_keeps_its_own_shares() {
    for mounts in [EXT4.to_string(), format!("drivers /usr/lib/wsl/drivers 9p ro,aname=drivers 0 0\n{EXT4}")] {
        assert!(windows_mounts(&mounts, true).is_err(), "{mounts}");
    }
    let guest = format!("share /mnt/share virtiofs rw 0 0\nhost /mnt/host 9p rw,aname=files 0 0\n{EXT4}");
    assert_eq!(windows_mounts(&guest, false).unwrap(), paths(&[]));
    assert_eq!(windows_mounts("/dev/vda / virtiofs rw 0 0\ndrvfsaC /mnt/c virtiofs rw 0 0\n", true).unwrap(), paths(&["/mnt/c"]), "the root is never denied");
}
