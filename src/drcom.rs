use crate::Result;
use serde::Deserialize;
use std::{io::Read, net::Ipv4Addr, time::Duration};

#[derive(Deserialize)]
pub struct DrcomInfo {
    pub result: i32,
    pub v46ip: Option<String>,
    pub uid: Option<String>,
    pub olmac: Option<String>,
}

impl DrcomInfo {
    pub fn online(&self) -> bool {
        self.result == 1
    }

    pub fn owned(&self, user: &str) -> bool {
        self.online() && self.uid.as_deref() == Some(user)
    }

    pub fn address(&self, supplied: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
        let detected = self.v46ip.as_deref().and_then(|v| v.parse().ok());
        if supplied.is_some() && detected.is_some() && supplied != detected {
            return Err("指定的 IP 与当前校园网出口不符");
        }
        detected.or(supplied).ok_or("无法确定校园网 IPv4 地址")
    }
}

fn parse(bytes: &[u8]) -> Result<DrcomInfo> {
    // 部分无关字段采用 GBK 编码，IP、账号和 MAC 均为 ASCII。
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim().trim_end_matches(';');
    let json = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(text);
    let info: DrcomInfo = serde_json::from_str(json).map_err(|_| "无法解析 Dr.COM 状态")?;
    match info.result {
        0 | 1 => Ok(info),
        _ => Err("Dr.COM 状态未知"),
    }
}

pub fn get_drcom_info() -> Result<DrcomInfo> {
    let response = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(5))
        .build()
        .get("http://172.20.30.1/drcom/chkstatus?callback=")
        .call()
        .map_err(|_| "无法访问 Dr.COM")?;
    if response.status() != 200 {
        return Err("Dr.COM 返回异常状态");
    }
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(65536)
        .read_to_end(&mut bytes)
        .map_err(|_| "读取状态失败")?;
    parse(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handles_jsonp_and_gbk() {
        let info = parse(b"({\"result\":1,\"uid\":\"test\",\"other\":\"\xc1\xaa\"});").unwrap();
        assert!(info.owned("test"));
        assert!(!info.owned("other"));
        assert!(!parse(br#"{"result":0}"#).unwrap().online());
    }
    #[test]
    fn fails_closed() {
        assert!(parse(b"<html>").is_err());
        assert!(parse(br#"{"result":2}"#).is_err());
        let v = parse(br#"{"result":1,"v46ip":"172.20.1.1"}"#).unwrap();
        assert!(!v.owned("test"));
        assert!(v.address(Some("172.20.1.2".parse().unwrap())).is_err());
    }
}
