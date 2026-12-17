use crate::{des_crypto::str_enc, device, verify, Account, Result};
use scraper::{Html, Selector};
use std::cell::RefCell;
use std::{collections::BTreeMap, net::Ipv4Addr, path::Path, time::Duration};
use ureq::Response;

pub struct Agent {
    client: ureq::Agent,
    cookies: RefCell<cookie_store::CookieStore>,
}
impl Agent {
    pub fn request(&self, url: &Url, submit: bool) -> Result<ureq::Request> {
        if !allowed(url, submit) {
            return Err("请求目标超出校园网认证范围");
        }
        let req = self
            .client
            .request(if submit { "POST" } else { "GET" }, url.as_str());
        let header = self
            .cookies
            .borrow()
            .get_request_values(url)
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Ok(if header.is_empty() {
            req
        } else {
            req.set("Cookie", &header)
        })
    }
    pub fn get(&self, address: &str) -> Result<ureq::Request> {
        self.request(&Url::parse(address).map_err(|_| "无效请求地址")?, false)
    }
    pub fn receive(&self, url: &Url, response: &Response) {
        let mut store = self.cookies.borrow_mut();
        for header in response.all("Set-Cookie") {
            let _ = store.parse(header, url);
        }
    }
}
use url::Url;

pub const SSO: &str = "https://sso.dlut.edu.cn";
pub const PORTAL: &str = "http://172.20.30.2:8080";
pub const MFA: &str = "需要二次认证，请在交互终端使用相同配置运行 --verify";
pub const DENIED: &str = "学校未接受登录，请检查账号、密码或登录页面";
pub type Fields = BTreeMap<String, String>;

fn allowed(url: &Url, submit: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let origin = url.origin().ascii_serialization();
    match origin.as_str() {
        SSO => url.path().starts_with("/cas/"),
        PORTAL => !submit && url.path().starts_with("/Self/"),
        "http://172.20.30.1" => !submit,
        _ => false,
    }
}

/// 手动处理重定向，表单只能提交到学校 CAS，不打印票据、密码或 URL 参数。
pub fn visit(agent: &Agent, address: &str, mut fields: Option<&Fields>) -> Result<Response> {
    let mut url = Url::parse(address).map_err(|_| "无效认证地址")?;
    for _ in 0..10 {
        // 部分网关返回 HTTP CAS 地址，访问前升级到 HTTPS。
        if url.origin().ascii_serialization() == "http://sso.dlut.edu.cn" && fields.is_none() {
            url.set_scheme("https").map_err(|_| "无法使用 HTTPS 认证")?;
        }
        if !allowed(&url, fields.is_some()) {
            return Err("拒绝向非学校认证地址发送请求");
        }
        let response = if let Some(form) = fields {
            let values: Vec<_> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            agent
                .request(&url, true)?
                .set("Origin", SSO)
                .set("Referer", url.as_str())
                .send_form(&values)
        } else {
            agent.request(&url, false)?.call()
        }
        .map_err(|_| "校园网请求失败，请检查网络、时间或证书")?;
        agent.receive(&url, &response);
        match response.status() {
            200 => return Ok(response),
            301..=303 | 307 | 308 => {
                if fields.is_some() && matches!(response.status(), 307 | 308) {
                    return Err("拒绝转发认证表单");
                }
                url = url
                    .join(response.header("Location").ok_or("缺少跳转地址")?)
                    .map_err(|_| "无法解析跳转地址")?;
                fields = None;
                // 读完重定向正文，让下一跳可以复用连接。
                use std::io::Read;
                let _ = std::io::copy(
                    &mut response.into_reader().take(65536),
                    &mut std::io::sink(),
                );
            }
            _ => return Err("校园网响应异常"),
        }
    }
    Err("认证跳转次数过多")
}

pub fn has(doc: &Html, css: &str) -> bool {
    doc.select(&Selector::parse(css).unwrap()).next().is_some()
}

pub fn form(doc: &Html) -> Result<Fields> {
    let selector = Selector::parse("form#loginForm input[name]").unwrap();
    let fields: Fields = doc
        .select(&selector)
        .map(|i| {
            (
                i.value().attr("name").unwrap().to_string(),
                i.value().attr("value").unwrap_or_default().to_string(),
            )
        })
        .collect();
    if ["execution", "_eventId"]
        .iter()
        .any(|key| fields.get(*key).is_none_or(String::is_empty))
    {
        return Err("学校登录表单已变化");
    }
    Ok(fields)
}

fn action(doc: &Html, address: &str) -> Result<String> {
    let dest = doc
        .select(&Selector::parse("form#loginForm").unwrap())
        .next()
        .and_then(|e| e.value().attr("action"))
        .unwrap_or("");
    let url = Url::parse(address)
        .and_then(|u| u.join(dest))
        .map_err(|_| "表单地址错误")?;
    if !allowed(&url, true) {
        return Err("学校表单目标异常");
    }
    Ok(url.into())
}

fn credentials(doc: &Html, account: &Account) -> Result<Fields> {
    let mut fields = form(doc)?;
    let lt = fields
        .get("lt")
        .filter(|s| !s.is_empty())
        .ok_or("缺少 CAS 表单字段 lt")?;
    let rsa = str_enc(
        &format!("{}{}{}", account.user, account.password, lt),
        "1",
        "2",
        "3",
    );
    fields.insert("rsa".into(), rsa);
    fields.insert("ul".into(), account.user.encode_utf16().count().to_string());
    fields.insert(
        "pl".into(),
        account.password.encode_utf16().count().to_string(),
    );
    fields.insert("sl".into(), "0".into());
    Ok(fields)
}

fn challenge_fields(
    doc: &Html,
    interactive: bool,
    trust: bool,
    sent_sms: &mut bool,
    read_sms: impl FnOnce() -> Result<String>,
) -> Result<(Fields, bool)> {
    let mut values = form(doc).map_err(|_| DENIED)?;
    if has(doc, "input[name=PM1]") && has(doc, "#codeImage_mobile") {
        if !interactive {
            return Err(MFA);
        }
        if *sent_sms {
            return Err("短信验证码未通过");
        }
        *sent_sms = true;
        values.insert("PM1".into(), read_sms()?);
        Ok((values, false))
    } else if has(doc, "input[name=check_user_device]") && has(doc, "#check_user_btn") {
        values.insert("check_user_device".into(), trust.to_string());
        Ok((values, trust))
    } else {
        Err(DENIED)
    }
}

pub fn login(
    account: &Account,
    ip: Ipv4Addr,
    device_file: Option<&Path>,
    interactive: bool,
) -> Result<Agent> {
    let agent = Agent {
        cookies: RefCell::new(device::load(device_file)?),
        client: ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(12))
            .redirects(0)
            .build(),
    };
    let start = format!("{PORTAL}/Self/sso_login?login_method=1&wlan_user_ip={ip}&wlan_user_ipv6=&wlan_user_mac=000000000000&wlan_ac_ip=172.20.30.254&wlan_ac_name=&mac_type=1&authex_enable=&type=1");
    let initial = visit(&agent, &start, None)?;
    let url = initial.get_url().to_owned();
    if !url.starts_with(&format!("{SSO}/cas/login")) {
        return Err("未进入统一认证页");
    }
    let doc = Html::parse_document(&initial.into_string().map_err(|_| "读取登录页失败")?);
    let mut response = visit(
        &agent,
        &action(&doc, &url)?,
        Some(&credentials(&doc, account)?),
    )?;
    let mut requested_trust = false;
    let mut sent_sms = false;
    for _ in 0..3 {
        let address = response.get_url().to_owned();
        if !address.starts_with(&format!("{SSO}/cas/")) {
            if requested_trust {
                if let Some(path) = device_file {
                    device::save(path, &agent.cookies.borrow())?;
                    println!("已保存学校签发的设备信任");
                }
            }
            return Ok(agent);
        }
        let doc = Html::parse_document(&response.into_string().map_err(|_| "无法读取认证结果")?);
        let (values, saving) = challenge_fields(
            &doc,
            interactive,
            device_file.is_some(),
            &mut sent_sms,
            || verify::sms(&agent, &address),
        )?;
        requested_trust |= saving;
        response = visit(&agent, &action(&doc, &address)?, Some(&values))?;
    }
    Err("二次认证未完成，请检查验证码")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn form_and_encoding() {
        let doc = Html::parse_document(
            r#"<form id="loginForm"><input name="lt" value="test!"><input name="execution" value="e1s1"><input name="_eventId" value="submit"></form>"#,
        );
        let fields = credentials(
            &doc,
            &Account {
                user: "hello".into(),
                password: "123".into(),
            },
        )
        .unwrap();
        assert_eq!(
            fields["rsa"],
            "8464FE022385FBA6F6C68A5FB4067340D8D35E5019288C41BD2D248631100F73"
        );
        assert_eq!(fields["pl"], "3");
        assert!(form(&Html::parse_document("<html/>")).is_err());
    }
    #[test]
    fn challenge_preserves_flow_and_never_sends_background_sms() {
        let doc = Html::parse_document(
            r#"<form id="loginForm"><input name="execution" value="e1s2"><input name="_eventId" value="submit"><input name="RelayState" value="e1s2"><input name="PM1"><img id="codeImage_mobile"></form>"#,
        );
        let mut sent = false;
        assert_eq!(
            challenge_fields(&doc, false, true, &mut sent, || panic!()),
            Err(MFA)
        );
        let (fields, trust) =
            challenge_fields(&doc, true, true, &mut sent, || Ok("123456".into())).unwrap();
        assert_eq!(fields["PM1"], "123456");
        assert_eq!(fields["RelayState"], "e1s2");
        assert!(!trust);
        assert!(challenge_fields(&doc, true, true, &mut sent, || panic!()).is_err());
    }
    #[test]
    fn explicit_trust_only() {
        let doc = Html::parse_document(
            r#"<form id="loginForm"><input name="execution" value="e1s3"><input name="_eventId" value="submit"><input name="check_user_device"><button id="check_user_btn"></button></form>"#,
        );
        for choice in [false, true] {
            let (fields, trust) =
                challenge_fields(&doc, true, choice, &mut false, || panic!()).unwrap();
            assert_eq!(fields["check_user_device"], choice.to_string());
            assert_eq!(trust, choice);
        }
    }
    #[test]
    fn restrict_destinations() {
        assert!(allowed(
            &Url::parse("https://sso.dlut.edu.cn/cas/login").unwrap(),
            true
        ));
        for url in [
            "http://sso.dlut.edu.cn/cas/login",
            "https://sso.dlut.edu.cn.example.org/cas/login",
            "http://172.20.30.2:8080/Self/dashboard",
        ] {
            assert!(!allowed(&Url::parse(url).unwrap(), true));
        }
    }
}
