//! Only the school's persistent device preference is kept between logins.
use crate::Result;
use cookie_store::{CookieExpiration, CookieStore};
use std::{
    fs,
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

const HOST: &str = "sso.dlut.edu.cn";
const LOGIN: &str = "https://sso.dlut.edu.cn/cas/login";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn read_private(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "无法读取私有文件")?;
    if !meta.is_file() || meta.len() > 65536 {
        return Err("私有文件格式异常");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("凭据和信任文件需要限制权限，请执行 chmod 600");
        }
    }
    fs::read_to_string(path).map_err(|_| "读取私有文件失败")
}

pub fn load(path: Option<&Path>) -> Result<CookieStore> {
    let mut store = CookieStore::default();
    let Some(path) = path else { return Ok(store) };
    if !path.try_exists().map_err(|_| "无法访问设备信任文件")? {
        return Ok(store);
    }
    for line in read_private(path)?
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty())
    {
        let cols: Vec<_> = line.split('\t').collect();
        let [HOST, "FALSE", "/", "TRUE", expires, "devInfo", value] = cols.as_slice() else {
            return Err("请使用独立的 devInfo 信任文件");
        };
        let expiry = expires.parse::<u64>().map_err(|_| "设备信任有效期无效")?;
        let remaining = expiry.saturating_sub(now());
        if remaining == 0 {
            continue;
        }
        if value.is_empty()
            || value.contains(';')
            || !value.is_ascii()
            || value.contains(char::is_control)
        {
            return Err("设备信任文件内容无效");
        }
        store
            .parse(
                &format!("devInfo={value}; Path=/; Secure; Max-Age={remaining}"),
                &Url::parse(LOGIN).unwrap(),
            )
            .map_err(|_| "无法加载设备信任")?;
    }
    Ok(store)
}

pub fn save(path: &Path, store: &CookieStore) -> Result<()> {
    let url = Url::parse(LOGIN).unwrap();
    let cookie = store
        .iter_unexpired()
        .find(|c| c.name() == "devInfo" && c.matches(&url))
        .ok_or("学校未签发有效的设备信任")?;
    let CookieExpiration::AtUtc(expiry) = cookie.expires else {
        return Err("学校未签发持久信任");
    };
    if cookie.value().contains(char::is_control) {
        return Err("设备信任内容无效");
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp =
        tempfile::NamedTempFile::new_in(parent).map_err(|_| "无法创建信任文件，请检查目录")?;
    writeln!(
        tmp,
        "# Netscape HTTP Cookie File\n{HOST}\tFALSE\t/\tTRUE\t{}\tdevInfo\t{}",
        expiry.unix_timestamp(),
        cookie.value()
    )
    .and_then(|_| tmp.as_file().sync_all())
    .map_err(|_| "写入设备信任失败")?;
    tmp.persist(path).map_err(|_| "无法保存设备信任")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_only_device() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test");
        let mut store = CookieStore::default();
        let url = Url::parse(LOGIN).unwrap();
        store
            .parse("devInfo=test; Path=/; Max-Age=600", &url)
            .unwrap();
        store.parse("JSESSIONID=ignored; Path=/", &url).unwrap();
        save(&path, &store).unwrap();
        let loaded = load(Some(&path)).unwrap();
        assert_eq!(
            loaded.get_request_values(&url).collect::<Vec<_>>(),
            vec![("devInfo", "test")]
        );
        assert_eq!(
            loaded
                .get_request_values(&Url::parse("http://sso.dlut.edu.cn/").unwrap())
                .count(),
            0
        );
        assert_eq!(
            loaded
                .get_request_values(&Url::parse("http://172.20.30.2:8080/").unwrap())
                .count(),
            0
        );
    }
}
