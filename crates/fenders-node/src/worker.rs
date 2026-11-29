use crate::confinement;
use fenders_node_protocol::error::{Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::{
        fs::OpenOptionsExt,
        io::{AsRawFd, RawFd},
        process::CommandExt,
    },
    path::Path,
    process::Command,
};
pub fn dispatch(args: &[String]) -> Option<Result<()>> {
    match args.get(1).map(String::as_str) {
        Some("confinement-probe") => Some(confinement::probe().map(|v| println!("{v}"))),
        Some("compile-worker") => Some(compile(&args[2..])),
        _ => None,
    }
}
fn limit(resource: libc::__rlimit_resource_t, value: u64) -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(Error::internal());
    }
    Ok(())
}
fn parent_death(expected_parent: libc::pid_t) -> Result<()> {
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
            || expected_parent == 1
            || libc::getppid() != expected_parent
        {
            return Err(Error::internal());
        }
    }
    Ok(())
}
fn inherit(file: &File) -> Result<RawFd> {
    let fd = file.as_raw_fd();
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
        return Err(Error::internal());
    }
    Ok(fd)
}
fn close_others(kept: &[RawFd]) -> Result<()> {
    for entry in fs::read_dir("/proc/self/fd")? {
        let Ok(entry) = entry else { continue };
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<RawFd>().ok())
        else {
            continue;
        };
        if fd > 2 && !kept.contains(&fd) {
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
    }
    Ok(())
}
fn drop_to(uid: u32, gid: u32) -> Result<()> {
    if uid == 0 || gid == 0 {
        return Err(Error::invalid("compiler uid/gid must be non-root"));
    }
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(gid, gid, gid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(Error::internal());
        }
    }
    Ok(())
}
pub fn compile(args: &[String]) -> Result<()> {
    if args.len() != 5 {
        return Err(Error::invalid(
            "compile-worker requires cgroup, compiler, input, output and inspection",
        ));
    }
    let parent = unsafe { libc::getppid() };
    parent_death(parent)?;
    fs::write(
        Path::new(&args[0]).join("cgroup.procs"),
        std::process::id().to_string(),
    )?;
    // Open stage files and the read-only compile-cache scope before dropping
    // root privileges so the unprivileged compiler needs no traverse rights on
    // private root-owned node state directories.
    let input_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&args[2])?;
    let output_file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&args[3])?;
    let inspection_file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&args[4])?;
    let input_fd = inherit(&input_file)?;
    let output_fd = inherit(&output_file)?;
    let inspection_fd = inherit(&inspection_file)?;
    let mut kept = vec![0, 1, 2, input_fd, output_fd, inspection_fd];

    let mut cache_dir: Option<File> = None;
    let mut cache_records: Vec<(&'static str, File, RawFd)> = Vec::new();
    let mut fd_rules: Vec<(RawFd, u64)> = Vec::new();
    if let Some(store) = std::env::var_os("FENDERS_COMPILE_CACHE") {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&store)?;
        if unsafe { libc::fchdir(dir.as_raw_fd()) } != 0 {
            return Err(Error::internal());
        }
        fd_rules.push((dir.as_raw_fd(), 4 | 8));
        cache_dir = Some(dir);
        for var in [
            "FENDERS_COMPILE_CACHE_INSPECTION",
            "FENDERS_COMPILE_CACHE_CODE",
        ] {
            let path = std::env::var_os(var)
                .ok_or_else(|| Error::invalid("compile cache requires its record files"))?;
            let file = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            let fd = inherit(&file)?;
            kept.push(fd);
            cache_records.push((var, file, fd));
        }
    }

    // The node passes its configured ceilings; a direct invocation keeps the defaults.
    let setting = |name: &str, default: u64, high: u64| -> Result<u64> {
        match std::env::var(name) {
            Ok(value) => value
                .parse()
                .ok()
                .filter(|n| (1..=high).contains(n))
                .ok_or_else(|| Error::invalid("invalid compiler limit")),
            Err(_) => Ok(default),
        }
    };
    limit(
        libc::RLIMIT_AS,
        setting("FENDERS_COMPILER_ADDRESS_MIB", 1536, 16_896)? * 1024 * 1024,
    )?;
    limit(
        libc::RLIMIT_CPU,
        setting("FENDERS_COMPILER_CPU_SECONDS", 45, 3600)?,
    )?;
    limit(libc::RLIMIT_FSIZE, 128 * 1024 * 1024)?;
    limit(libc::RLIMIT_NOFILE, 64)?;
    limit(libc::RLIMIT_CORE, 0)?;

    if unsafe { libc::geteuid() } == 0 {
        let uid: u32 = std::env::var("FENDERS_COMPILER_UID")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&u| u > 0)
            .ok_or_else(|| Error::invalid("compiler requires a non-root FENDERS_COMPILER_UID"))?;
        drop_to(uid, uid)?;
        // setresuid clears PR_SET_PDEATHSIG; re-arm immediately after drop.
        parent_death(parent)?;
    }
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(Error::internal());
    }
    close_others(&kept)?;
    confinement::apply_fds(
        "compiler",
        Path::new(&args[1]),
        &fd_rules,
        &[],
        false,
        false,
    )?;

    let mut command = Command::new(&args[1]);
    command
        .arg(format!("fd:{input_fd}"))
        .arg(format!("fd:{output_fd}"))
        .arg(format!("fd:{inspection_fd}"))
        .env_remove("FENDERS_COMPILER_UID");
    if cache_dir.is_some() {
        command.env("FENDERS_COMPILE_CACHE", ".");
        for (var, _, fd) in &cache_records {
            command.env(var, format!("fd:{fd}"));
        }
    }
    let error = command.exec();
    drop((
        input_file,
        output_file,
        inspection_file,
        cache_dir,
        cache_records,
    ));
    Err(error.into())
}
