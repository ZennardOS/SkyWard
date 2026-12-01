use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub relay_url: String,
}
impl Config {
    pub fn load() -> Self {
        let relay_url =
            env::var("SKY_RELAY_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());

        Self {
            relay_url: relay_url.trim_end_matches('/').to_string(),
        }
    }
}
