use crate::login::Agent;
use crate::{
    drcom::{get_drcom_info, DrcomInfo},
    login::PORTAL,
    Result,
};
use serde::Deserialize;
use std::{thread::sleep, time::Duration};

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    ip: String,
    mac: String,
    pub login_time: String,
    session_id: serde_json::Value,
}

fn select(rows: Vec<Connection>, status: &DrcomInfo) -> Result<Connection> {
    let mac = status.olmac.as_deref().ok_or("缺少工位 MAC")?;
    if mac.len() != 12 || !mac.bytes().all(|b| b.is_ascii_hexdigit()) || mac == "000000000000" {
        return Err("工位 MAC 无效");
    }
    let mut matches = rows
        .into_iter()
        .filter(|r| Some(&r.ip) == status.v46ip.as_ref() && r.mac.eq_ignore_ascii_case(mac));
    let row = matches.next().ok_or("未找到与当前 IP 和 MAC 匹配的连接")?;
    if matches.next().is_some() || row.login_time.len() != 19 {
        return Err("无法唯一确认当前连接和上线时间");
    }
    Ok(row)
}

pub fn current(agent: &Agent, status: &DrcomInfo) -> Result<Connection> {
    let response = agent
        .get(&format!("{PORTAL}/Self/dashboard/getOnlineList"))?
        .set("Referer", &format!("{PORTAL}/Self/dashboard"))
        .call()
        .map_err(|_| "读取学校在线列表失败")?;
    let rows = response.into_json().map_err(|_| "学校在线列表格式异常")?;
    select(rows, status)
}

impl Connection {
    pub fn newer_than(&self, old: &Self) -> bool {
        self.mac.eq_ignore_ascii_case(&old.mac) && self.login_time > old.login_time
    }

    pub fn disconnect(&self, agent: &Agent, user: &str) -> Result<()> {
        let fresh = get_drcom_info()?;
        if !fresh.owned(user)
            || fresh.v46ip.as_ref() != Some(&self.ip)
            || !fresh
                .olmac
                .as_deref()
                .is_some_and(|mac| mac.eq_ignore_ascii_case(&self.mac))
        {
            return Err("出口或账号已变化，取消注销");
        }
        let id = match &self.session_id {
            serde_json::Value::String(s) if !s.is_empty() => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => return Err("无法确认当前连接编号"),
        };
        let ret: serde_json::Value = agent
            .get(&format!("{PORTAL}/Self/dashboard/tooffline"))?
            .query("sessionid", &id)
            .set("Referer", &format!("{PORTAL}/Self/dashboard"))
            .call()
            .map_err(|_| "工位注销请求失败")?
            .into_json()
            .map_err(|_| "无法解析注销结果")?;
        if ret["success"] != true && ret["success"] != "true" && ret["success"] != 1 {
            return Err("学校未确认注销");
        }
        for secs in [2, 3, 5, 8, 10] {
            sleep(Duration::from_secs(secs));
            if get_drcom_info().is_ok_and(|s| !s.online()) {
                return Ok(());
            }
        }
        Err("未观察到离线状态，请检查校园网连接")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_unique_matching_device() {
        let info: DrcomInfo =
            serde_json::from_str(r#"{"result":1,"v46ip":"172.20.1.1","olmac":"AABBCCDDEEFF"}"#)
                .unwrap();
        let row:Connection=serde_json::from_str(r#"{"ip":"172.20.1.1","mac":"aabbccddeeff","sessionId":1,"loginTime":"2026-01-01 12:00:00"}"#).unwrap();
        let mut other = row.clone();
        other.ip = "172.20.1.2".into();
        assert!(select(vec![other.clone()], &info).is_err());
        assert!(select(vec![row.clone(), row.clone()], &info).is_err());
        assert!(select(vec![other, row.clone()], &info).is_ok());
        assert!(!row.newer_than(&row));
        let mut new = row.clone();
        new.login_time = "2026-01-01 12:00:01".into();
        assert!(new.newer_than(&row));
        new.mac = "112233445566".into();
        assert!(!new.newer_than(&row));
        assert!(select(vec![new], &info).is_err());
    }
}
