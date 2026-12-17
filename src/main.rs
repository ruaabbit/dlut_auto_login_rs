mod dashboard;
mod des_crypto;
mod device;
mod drcom;
mod login;
mod verify;

use argh::FromArgs;
use drcom::{get_drcom_info, DrcomInfo};
use std::{
    fs, io::IsTerminal, net::Ipv4Addr, path::PathBuf, process::ExitCode, thread::sleep,
    time::Duration,
};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(serde::Deserialize)]
pub struct Account {
    user: String,
    password: String,
}

#[derive(FromArgs)]
/// DLUT 开发区校园网登录
struct Args {
    /// username
    #[argh(option, short = 'u')]
    username: Option<String>,
    /// password (prefer --config or interactive input)
    #[argh(option, short = 'p')]
    password: Option<String>,
    /// JSON file containing user and password
    #[argh(option)]
    config: Option<PathBuf>,
    /// persist and reuse device trust in this private file
    #[argh(option)]
    device_file: Option<PathBuf>,
    /// ipv4 address
    #[argh(option, short = 'i')]
    ip: Option<Ipv4Addr>,
    /// show status and exit
    #[argh(switch)]
    info: bool,
    /// verify credentials even when online, without logging out
    #[argh(switch)]
    verify: bool,
    /// disconnect only this device and confirm a new login time
    #[argh(switch)]
    force: bool,
    /// monitor status and sign in when offline
    #[argh(switch)]
    daemon: bool,
    /// polling interval in seconds (default 60, minimum 10)
    #[argh(option, default = "60")]
    interval: u64,
    /// path to pid file
    #[argh(option)]
    pid: Option<PathBuf>,
}

impl Args {
    fn account(&self) -> Result<Account> {
        let account = if let Some(path) = &self.config {
            if self.username.is_some() || self.password.is_some() {
                return Err("--config 与 -u/-p 不可同时使用");
            }
            serde_json::from_str(&device::read_private(path)?)
                .map_err(|_| "配置需要 user 和 password 字符串")?
        } else {
            let user = self
                .username
                .clone()
                .ok_or("缺少用户名，请指定 -u 或 --config")?;
            let password = match &self.password {
                Some(p) => p.clone(),
                None if self.interactive() => {
                    rpassword::prompt_password("校园网密码 > ").map_err(|_| "无法读取密码")?
                }
                None => return Err("非交互模式需要 --config 或 -p"),
            };
            Account { user, password }
        };
        if account.user.is_empty() || account.password.is_empty() {
            return Err("账号或密码不能为空");
        }
        Ok(account)
    }

    fn interactive(&self) -> bool {
        !self.daemon && std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }

    fn check(&self) -> Result<()> {
        if [self.info, self.verify, self.force, self.daemon]
            .into_iter()
            .filter(|b| *b)
            .count()
            > 1
        {
            return Err("--info、--verify、--force、--daemon 只能选其一");
        }
        if self.interval < 10 {
            return Err("检测间隔不得低于 10 秒");
        }
        if self.config.is_some() && self.config == self.device_file {
            return Err("设备信任和配置需要分开保存");
        }
        Ok(())
    }

    fn process(&self, account: &Account, info: DrcomInfo) -> Result<()> {
        if info.online() && !self.force && !self.verify {
            if !info.owned(&account.user) {
                return Err("当前在线账号与配置不符");
            }
            if !self.daemon {
                println!("已在线，跳过登录");
            }
            return Ok(());
        }
        if info.online() && !info.owned(&account.user) {
            return Err("无法确认当前账号归属，取消操作");
        }
        let ip = info.address(self.ip)?;
        let sign_in = || login::login(account, ip, self.device_file.as_deref(), self.interactive());
        let previous = if self.force && info.online() {
            let agent = sign_in()?;
            let row = dashboard::current(&agent, &info)?;
            println!("仅注销本机连接，原上线时间 {}", row.login_time);
            row.disconnect(&agent, &account.user)?;
            Some(row)
        } else {
            None
        };
        let agent = sign_in()?;
        for delay in [3, 5, 8, 12] {
            sleep(Duration::from_secs(delay));
            let Ok(fresh) = get_drcom_info() else {
                continue;
            };
            if !fresh.owned(&account.user) {
                continue;
            }
            if self.verify || previous.is_some() {
                let Ok(row) = dashboard::current(&agent, &fresh) else {
                    continue;
                };
                if previous.as_ref().is_some_and(|old| !row.newer_than(old)) {
                    continue;
                }
                println!("自助后台确认本机上线时间 {}", row.login_time);
            }
            println!("校园网账号已确认在线");
            return Ok(());
        }
        Err("未能确认校园网登录结果")
    }
}

fn run(args: &Args) -> Result<()> {
    if args.info {
        let info = get_drcom_info()?;
        println!(
            "Status: {}",
            if info.online() { "Online" } else { "Offline" }
        );
        if let Some(ip) = info.v46ip {
            println!("IPv4: {ip}");
        }
        return Ok(());
    }
    let account = args.account()?;
    if !args.daemon {
        return args.process(&account, get_drcom_info()?);
    }
    let mut paused = false;
    let mut failures = 0u32;
    println!("已开始巡检，间隔 {} 秒", args.interval);
    loop {
        let result = match get_drcom_info() {
            Ok(info) if info.online() => {
                paused = false;
                Ok(())
            }
            Ok(_) if paused => Ok(()),
            Ok(info) => args.process(&account, info),
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => failures = 0,
            Err(e @ (login::MFA | login::DENIED)) => {
                eprintln!("{e}，已暂停提交密码，检测到在线后恢复");
                paused = true;
                failures = 0;
            }
            Err(e) => {
                eprintln!("{e}");
                failures = (failures + 1).min(6);
            }
        }
        let wait = args
            .interval
            .saturating_mul(1 << failures)
            .min(args.interval.max(3600));
        sleep(Duration::from_secs(wait));
    }
}

fn main() -> ExitCode {
    let args: Args = argh::from_env();
    if let Err(e) = args.check() {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    let _pid = if let Some(path) = args.pid.clone() {
        use std::io::Write;
        let Ok(mut f) = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        else {
            eprintln!("无法创建 PID 文件，请检查是否已有实例运行或遗留 PID 文件");
            return ExitCode::FAILURE;
        };
        if writeln!(f, "{}", std::process::id()).is_err()
            || ctrlc::set_handler(move || {
                let _ = fs::remove_file(&path);
                std::process::exit(0);
            })
            .is_err()
        {
            let _ = fs::remove_file(args.pid.as_ref().unwrap());
            return ExitCode::FAILURE;
        }
        Some(f)
    } else {
        None
    };
    let result = run(&args);
    if let Some(path) = args.pid {
        let _ = fs::remove_file(path);
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(if e == login::MFA { 2 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daemon_must_never_force_offline() {
        for options in [
            ["--daemon", "--force"],
            ["--verify", "--force"],
            ["--interval", "0"],
        ] {
            let args = Args::from_args(&["dlut"], &options).unwrap();
            assert!(args.check().is_err());
        }
    }
}
