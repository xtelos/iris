//! The `iris` front binary. All of it is in the library; this reads the process's arguments and environment, runs one
//! invocation and exits with its code. See `lib.rs` for the order of an invocation.

use std::ffi::OsString;
use std::process::ExitCode;

use iris_front::handoff::RealPython;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let table = iris_front::table_for_build(std::env::var_os(iris_front::ROUTE_TABLE_VAR).as_deref());
    // the conformance build's resolve door: say who WOULD answer this argv under the table and run nothing (the harness asks it before it runs a case under a `--route-table`)
    if iris_front::CONFORMANCE_BUILD && std::env::var_os(iris_front::RESOLVE_VAR).is_some_and(|v| !v.is_empty()) {
        println!("{}", iris_front::explain(&args, &table));
        return ExitCode::SUCCESS;
    }
    let impl_log = std::env::var_os(iris_front::IMPL_LOG_VAR);
    // the Python's location is a layout rule; only a conformance build also takes it from the environment
    let override_path = if iris_front::CONFORMANCE_BUILD { std::env::var_os(iris_front::FRONT_PYTHON_VAR).map(Into::into) } else { None };
    // `iris mcp` is the server loop (P8-40): it holds stdin and stdout for the life of the process, so it is answered before `run` takes the stdout lock
    #[cfg(unix)]
    if let Some(code) = iris_front::mcp::intercept(&args, &table, impl_log.as_deref(), RealPython::new(override_path.clone())) {
        return ExitCode::from(u8::try_from(code & 0xff).unwrap_or(1));
    }
    let mut python = RealPython::new(override_path);
    let code = iris_front::run(
        &args,
        &table,
        impl_log.as_deref(),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
        &mut python,
    );
    ExitCode::from(u8::try_from(code & 0xff).unwrap_or(1))
}
