use crate::login::Agent;
use crate::{login::SSO, Result};
use std::io::{self, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

fn nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn display(bytes: &[u8]) -> Result<()> {
    let mut reader = image::ImageReader::new(io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| "图形格式错误")?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(1024);
    limits.max_image_height = Some(512);
    reader.limits(limits);
    let pic = reader
        .decode()
        .map_err(|_| "图形验证码解码失败")?
        .resize(76, 48, image::imageops::FilterType::Triangle)
        .to_rgb8();
    let mut out = io::stdout().lock();
    for y in (0..pic.height()).step_by(2) {
        for x in 0..pic.width() {
            let [r, g, b] = pic.get_pixel(x, y).0;
            let [a, c, d] = pic.get_pixel(x, (y + 1).min(pic.height() - 1)).0;
            write!(out, "\x1b[38;2;{r};{g};{b}m\x1b[48;2;{a};{c};{d}m▀")
                .map_err(|_| "终端已关闭")?;
        }
        writeln!(out, "\x1b[0m").map_err(|_| "终端已关闭")?;
    }
    Ok(())
}

pub fn sms(agent: &Agent, referer: &str) -> Result<String> {
    for _ in 0..4 {
        let picture = agent
            .get(&format!("{SSO}/cas/code?{}", nonce()))?
            .set("Referer", referer)
            .call()
            .map_err(|_| "获取图形验证码失败")?;
        agent.receive(
            &url::Url::parse(picture.get_url()).map_err(|_| "图片地址错误")?,
            &picture,
        );
        let mut bytes = Vec::new();
        picture
            .into_reader()
            .take(512 * 1024)
            .read_to_end(&mut bytes)
            .map_err(|_| "读取图形验证码失败")?;
        display(&bytes)?;
        println!("输入图形验证码后回车发送短信，直接回车换图");
        let mut code = String::new();
        if io::stdin()
            .read_line(&mut code)
            .map_err(|_| "终端读取失败")?
            == 0
        {
            return Err("取消认证");
        }
        let code = code.trim();
        if code.is_empty() || code.len() > 5 || !code.bytes().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let reply = agent
            .get(&format!("{SSO}/cas/recheckcode?code={code}&{}", nonce()))?
            .set("Referer", referer)
            .call()
            .map_err(|_| "短信请求失败")?;
        agent.receive(
            &url::Url::parse(reply.get_url()).map_err(|_| "短信地址错误")?,
            &reply,
        );
        let flag = reply.all("Set-Cookie").into_iter().find_map(|line| {
            line.split(';')
                .next()?
                .trim()
                .strip_prefix("recheck_mobile_error_info=")
        });
        match flag {
            Some("success") => {
                let sms = rpassword::prompt_password("短信验证码（6 位，不回显）> ")
                    .map_err(|_| "无法读取短信验证码")?;
                if sms.len() == 6 && sms.bytes().all(|b| b.is_ascii_digit()) {
                    return Ok(sms);
                }
                return Err("短信验证码格式不正确");
            }
            Some("img_code_error") => eprintln!("图形验证码不正确，请重试"),
            _ => return Err("学校未确认短信已发送，请稍后重试"),
        }
    }
    Err("未完成图形验证")
}
