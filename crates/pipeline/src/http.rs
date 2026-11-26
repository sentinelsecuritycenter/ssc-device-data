//! A polite HTTP client: one request at a time per host with a pause between them, a User-Agent that names the
//! project and nothing personal, a size limit, and a short retry for errors on the server's side.

use std::collections::HashMap;
use std::io::Read;
use std::time::{Duration, Instant};

pub const USER_AGENT: &str = "ssc-device-data/0.1 (+https://github.com/smaramwbc/ssc-device-data)";
/// The pause between two requests to one host.
pub const PAUSE: Duration = Duration::from_millis(1500);
/// The largest response read.
pub const MAX_BODY: u64 = 16 << 20;

pub struct Client {
    http: reqwest::blocking::Client,
    last: HashMap<String, Instant>,
    pause: Duration,
    pub requests: u64,
}

impl Client {
    pub fn new() -> Result<Self, String> {
        let http = reqwest::blocking::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::limited(5))
            .https_only(true)
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Client { http, last: HashMap::new(), pause: PAUSE, requests: 0 })
    }

    /// The body of `url`. Answers 429 and 5xx are tried again twice, after 10 s and 30 s.
    pub fn get(&mut self, url: &str) -> Result<String, String> {
        let host = reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).ok_or_else(|| format!("not a URL: {url}"))?;
        let mut waits = [Duration::from_secs(10), Duration::from_secs(30)].into_iter();
        loop {
            if let Some(t) = self.last.get(&host) {
                let since = t.elapsed();
                if since < self.pause {
                    std::thread::sleep(self.pause - since);
                }
            }
            self.last.insert(host.clone(), Instant::now());
            self.requests += 1;
            let r = self.http.get(url).header("Accept-Language", "en").send();
            let retry = match &r {
                Ok(resp) => resp.status().is_server_error() || resp.status().as_u16() == 429,
                Err(e) => e.is_timeout() || e.is_connect(),
            };
            if retry {
                if let Some(w) = waits.next() {
                    std::thread::sleep(w);
                    continue;
                }
            }
            let resp = r.map_err(|e| format!("{url}: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("{url}: HTTP {}", resp.status().as_u16()));
            }
            let mut body = Vec::new();
            resp.take(MAX_BODY + 1).read_to_end(&mut body).map_err(|e| format!("{url}: {e}"))?;
            if body.len() as u64 > MAX_BODY {
                return Err(format!("{url}: larger than {MAX_BODY} bytes"));
            }
            return String::from_utf8(body).map_err(|_| format!("{url}: not UTF-8"));
        }
    }
}
