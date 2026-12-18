//! 填充方案。服务端只负责下发文本，真正按方案切包的是客户端。

use md5::{Digest, Md5};

#[derive(Clone, Debug)]
pub struct Scheme {
    raw: Box<str>,
    md5: Box<str>,
}

impl Scheme {
    /// 缺少合法的 `stop=` 时返回 `None`，客户端会拒绝这样的方案。
    pub fn new(raw: &str) -> Option<Self> {
        raw.lines().find_map(|l| l.strip_prefix("stop="))?.parse::<u32>().ok()?;
        let md5 = Md5::digest(raw.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
        Some(Self { raw: raw.into(), md5: md5.into() })
    }
    pub fn raw(&self) -> &str {
        &self.raw
    }
    pub fn md5(&self) -> &str {
        &self.md5
    }
}

impl Default for Scheme {
    /// 默认方案。客户端报上来的方案和它不同时，服务端会把这一份下发给客户端。
    fn default() -> Self {
        Self::new("stop=8\n0=30-30\n1=100-400\n2=400-500").expect("valid scheme")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_scheme_without_stop() {
        assert!(Scheme::new("0=30-30").is_none());
        assert!(Scheme::new("stop=x").is_none());
        assert_eq!(Scheme::default().md5().len(), 32);
    }
}
