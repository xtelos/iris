//! The restriction an app runs under on WSL: nothing under the denied directory executes, by any path or environment, and everything else behaves.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use iris_os::confine::{Confinement, windows_drives};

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

#[test]
fn a_windows_drive_is_read_from_the_mount_table_and_nothing_else_is() {
    let mounts = concat!(
        "drivers /usr/lib/wsl/drivers 9p ro,aname=drivers;fmask=222 0 0\n",
        "C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000 0 0\n",
        "D: /mnt/my\\040disk drvfs rw 0 0\n",
        "/dev/sdd / ext4 rw 0 0\n",
    );
    assert_eq!(windows_drives(mounts), [std::path::PathBuf::from("/mnt/c"), std::path::PathBuf::from("/mnt/my disk")]);
}
