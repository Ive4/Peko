//! One-shot private process for desktop profile script evaluation.

use anyhow::{Context, Result, anyhow, ensure};
use peko_client_core::config::{
    PROFILE_LIMIT,
    profile_extensions::{
        MAX_SCRIPT_BYTES, SCRIPT_EXECUTION_TIME, encode_script_config,
        evaluate as evaluate_in_worker,
    },
};
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStdin, Command},
    sync::oneshot,
    time::{Instant, timeout, timeout_at},
};

const WORKER_ARGUMENT: &str = "__profile-script-worker";
const REQUEST: [u8; 4] = *b"PSQ1";
const READY: [u8; 4] = *b"PSR1";
const DONE: [u8; 4] = *b"PSD1";
const START: u8 = 1;
const REJECTED: u8 = 0;
const CANDIDATE: u8 = 1;
const PIPE_TIMEOUT: Duration = Duration::from_secs(5);
const WATCHDOG_EXIT: i32 = 76;

struct ScriptRequest {
    source: Vec<u8>,
    config: Vec<u8>,
}

impl ScriptRequest {
    fn new(source: &str, config: &Value) -> Result<Self> {
        ensure!(source.len() <= MAX_SCRIPT_BYTES, "订阅脚本超过 1 MiB 限制");
        Ok(Self {
            source: source.as_bytes().to_vec(),
            config: encode_script_config(config)?,
        })
    }
}

fn worker_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    command
}

/// Evaluate through the executable that owns the desktop runtime.
pub async fn evaluate(source: &str, config: &Value) -> Result<Value> {
    let request = ScriptRequest::new(source, config)?;
    let executable = std::env::current_exe().context("无法定位订阅脚本宿主程序")?;
    let (mut reply, result) = oneshot::channel();
    // Keep ownership of the child through kill and wait if the caller cancels.
    tokio::spawn(async move {
        let outcome = async {
            if reply.is_closed() {
                return Err(anyhow!("订阅脚本请求已取消"));
            }
            let mut child = worker_command(&executable)
                .arg(WORKER_ARGUMENT)
                .spawn()
                .context("无法启动订阅脚本进程")?;
            let stdin = child.stdin.take().expect("piped worker stdin");
            let stdout = child.stdout.take().expect("piped worker stdout");
            supervise(&mut child, stdin, stdout, request, &mut reply).await
        }
        .await;
        let _ = reply.send(outcome);
    });
    result.await.context("订阅脚本进程监督已停止")?
}

/// Handle the internal worker mode before either desktop owner starts its application.
pub fn helper_main() -> Option<Result<()>> {
    std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from(WORKER_ARGUMENT)])
        .then(|| {
            serve(io::stdin(), io::stdout(), |source, config| {
                run_with_watchdog(|| evaluate_in_worker(source, config))
            })
        })
}

async fn supervise(
    child: &mut Child,
    stdin: ChildStdin,
    stdout: impl AsyncRead + Unpin,
    request: ScriptRequest,
    reply: &mut oneshot::Sender<Result<Value>>,
) -> Result<Value> {
    let result = tokio::select! {
        biased;
        _ = reply.closed() => Err(anyhow!("订阅脚本请求已取消")),
        result = exchange(child, stdin, stdout, request) => result,
    };
    if result.is_err() {
        // Tokio kill sends termination and waits for the child to be reaped.
        child.kill().await.context("无法回收订阅脚本进程")?;
    }
    result
}

async fn exchange(
    child: &mut Child,
    mut stdin: ChildStdin,
    mut stdout: impl AsyncRead + Unpin,
    request: ScriptRequest,
) -> Result<Value> {
    let upload = timeout(PIPE_TIMEOUT, async {
        stdin.write_all(&REQUEST).await?;
        for frame in [&request.source, &request.config] {
            stdin.write_u32(frame.len() as u32).await?;
            stdin.write_all(frame).await?;
        }
        read_signal(&mut stdout, READY).await
    })
    .await;
    ensure!(matches!(upload, Ok(Ok(()))), "订阅脚本进程未能就绪");

    let deadline = Instant::now() + SCRIPT_EXECUTION_TIME;
    match timeout_at(deadline, async {
        stdin.write_u8(START).await?;
        read_signal(&mut stdout, DONE).await
    })
    .await
    {
        Ok(Ok(())) if Instant::now() < deadline => {}
        Ok(Ok(())) | Err(_) => return Err(execution_timeout()),
        Ok(Err(_)) => {
            if child.try_wait()?.and_then(|status| status.code()) == Some(WATCHDOG_EXIT) {
                return Err(execution_timeout());
            }
            return Err(anyhow!("订阅脚本进程未完成执行"));
        }
    }
    drop(stdin);

    timeout(PIPE_TIMEOUT, async {
        let candidate = match stdout.read_u8().await? {
            CANDIDATE => {
                let length = stdout.read_u32().await? as usize;
                ensure!(length <= PROFILE_LIMIT, "订阅脚本进程的结果超过大小限制");
                let mut bytes = vec![0; length];
                stdout.read_exact(&mut bytes).await?;
                let value: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| anyhow!("订阅脚本进程返回了无效的配置"))?;
                ensure!(value.is_object(), "订阅脚本进程返回了无效的配置");
                Some(value)
            }
            REJECTED => None,
            _ => return Err(anyhow!("订阅脚本进程返回了无效的结果标记")),
        };
        ensure!(
            stdout.read(&mut [0; 1]).await? == 0 && child.wait().await?.success(),
            "订阅脚本进程未能正常退出"
        );
        candidate.context("订阅脚本执行失败或返回了无效配置")
    })
    .await
    .context("读取订阅脚本进程的结果超时")?
}

fn execution_timeout() -> anyhow::Error {
    anyhow!("订阅脚本超过 100 ms 执行限制")
}

async fn read_signal(reader: &mut (impl AsyncRead + Unpin), expected: [u8; 4]) -> io::Result<()> {
    let mut signal = [0; 4];
    reader.read_exact(&mut signal).await?;
    if signal != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid script worker signal",
        ));
    }
    Ok(())
}

fn serve(
    mut stdin: impl Read,
    mut stdout: impl Write,
    run: impl FnOnce(&str, &Value) -> Result<Value>,
) -> Result<()> {
    let mut version = [0; 4];
    stdin.read_exact(&mut version)?;
    ensure!(version == REQUEST, "无效订阅脚本进程请求");
    let source = read_frame(&mut stdin, MAX_SCRIPT_BYTES)?;
    let source = std::str::from_utf8(&source).context("订阅脚本源码编码无效")?;
    let input = read_frame(&mut stdin, PROFILE_LIMIT)?;
    let input: Value =
        serde_json::from_slice(&input).map_err(|_| anyhow!("订阅脚本输入配置格式无效"))?;
    stdout.write_all(&READY)?;
    stdout.flush()?;

    let mut start = [0];
    stdin.read_exact(&mut start)?;
    ensure!(start == [START], "无效订阅脚本进程启动标记");
    let result = run(source, &input);
    stdout.write_all(&DONE)?;
    stdout.flush()?;
    match result.and_then(|candidate| encode_script_config(&candidate)) {
        Ok(candidate) => {
            stdout.write_all(&[CANDIDATE])?;
            write_frame(&mut stdout, &candidate)?;
        }
        Err(_) => stdout.write_all(&[REJECTED])?,
    }
    stdout.flush()?;
    Ok(())
}

fn run_with_watchdog(run: impl FnOnce() -> Result<Value>) -> Result<Value> {
    let deadline = std::time::Instant::now() + SCRIPT_EXECUTION_TIME;
    std::thread::scope(|scope| {
        let (finished, pending) = std::sync::mpsc::channel();
        let watchdog = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                if pending
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    // The separate owner usually kills first. This also covers owner death.
                    std::process::exit(WATCHDOG_EXIT);
                }
            })
            .context("无法启动订阅脚本进程的计时器")?;
        let result = run();
        let _ = finished.send(());
        watchdog
            .join()
            .map_err(|_| anyhow!("订阅脚本进程计时器失败"))?;
        result
    })
}

fn read_frame(reader: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    ensure!(length <= limit, "订阅脚本进程请求超过大小限制");
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_frame(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        process::ChildStdout,
    };

    #[test]
    #[ignore = "launched as a purpose-built subprocess by the worker supervision tests"]
    fn blocking_fixture() {
        serve(std::io::stdin().lock(), std::io::stdout().lock(), |_, _| {
            loop {
                std::thread::park();
            }
        })
        .unwrap();
    }

    async fn launch_blocking_fixture() -> (Child, ChildStdin, BufReader<ChildStdout>) {
        let mut child = worker_command(&std::env::current_exe().unwrap())
            .args([
                "--exact",
                "profile_script_worker::tests::blocking_fixture",
                "--ignored",
                "--quiet",
                "--nocapture",
            ])
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            // libtest emits this preamble even when the subprocess runs a single quiet test.
            stdout.read_line(&mut line).await.unwrap();
            assert!(line.trim().is_empty(), "{line:?}");
            line.clear();
            stdout.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim(), "running 1 test");
        })
        .await
        .unwrap();
        (child, stdin, stdout)
    }

    #[tokio::test]
    async fn unresponsive_worker_is_killed_and_reaped() {
        let (mut child, stdin, stdout) = launch_blocking_fixture().await;
        let input = ScriptRequest::new("function main(c) { return c; }", &json!({})).unwrap();
        let (mut reply, _result) = oneshot::channel();
        let error = supervise(&mut child, stdin, stdout, input, &mut reply)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("100 ms"), "{error:#}");
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[tokio::test]
    async fn cancelled_caller_does_not_leave_a_worker_running() {
        let (mut child, stdin, stdout) = launch_blocking_fixture().await;
        let input = ScriptRequest::new("function main(c) { return c; }", &json!({})).unwrap();
        let (mut reply, result) = oneshot::channel();
        drop(result);
        assert!(
            supervise(&mut child, stdin, stdout, input, &mut reply)
                .await
                .is_err()
        );
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[tokio::test]
    async fn oversized_reply_is_rejected_and_worker_is_reaped() {
        let (mut child, stdin, _stdout) = launch_blocking_fixture().await;
        let request = ScriptRequest::new("function main(c) { return c; }", &json!({})).unwrap();
        let oversized = u32::try_from(PROFILE_LIMIT + 1).unwrap().to_be_bytes();
        let response = [&READY[..], &DONE[..], &[CANDIDATE], &oversized].concat();
        let (mut reply, _result) = oneshot::channel();
        let error = supervise(&mut child, stdin, response.as_slice(), request, &mut reply)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("超过大小限制"), "{error:#}");
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[test]
    #[ignore = "launched as a purpose-built subprocess by the secondary watchdog test"]
    fn orphan_watchdog_fixture() {
        run_with_watchdog(|| {
            loop {
                std::thread::park();
            }
        })
        .unwrap();
    }

    #[tokio::test]
    async fn worker_watchdog_terminates_without_an_owner() {
        let mut child = worker_command(&std::env::current_exe().unwrap())
            .args([
                "--exact",
                "profile_script_worker::tests::orphan_watchdog_fixture",
                "--ignored",
                "--quiet",
            ])
            .spawn()
            .unwrap();
        let status = timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.code(), Some(WATCHDOG_EXIT));
    }

    #[test]
    fn worker_never_includes_script_errors_in_replies() {
        let input = ScriptRequest::new(
            "function main(c) { return c; }",
            &json!({"sample": "fixture value"}),
        )
        .unwrap();
        let mut request = REQUEST.to_vec();
        write_frame(&mut request, &input.source).unwrap();
        write_frame(&mut request, &input.config).unwrap();
        request.push(START);
        let mut output = Vec::new();
        serve(Cursor::new(request), &mut output, |_, _| {
            Err(anyhow!("this fixture text must stay private"))
        })
        .unwrap();
        assert_eq!(output, [&READY[..], &DONE[..], &[REJECTED]].concat());
    }

    #[test]
    fn worker_rejects_oversized_frames_before_evaluation() {
        let mut request = REQUEST.to_vec();
        request.extend_from_slice(&u32::try_from(MAX_SCRIPT_BYTES + 1).unwrap().to_be_bytes());
        let mut output = Vec::new();
        assert!(
            serve(Cursor::new(request), &mut output, |_, _| {
                panic!("oversized requests must never start the evaluator")
            })
            .is_err()
        );
        assert!(output.is_empty());
    }
}
