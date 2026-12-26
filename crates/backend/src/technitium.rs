use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{env, time::Duration};

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    endpoint: reqwest::Url,
    token: String,
}

#[derive(Deserialize)]
struct Envelope {
    status: String,
    response: Option<Config>,
}

#[derive(Deserialize)]
struct Config {
    config: String,
}

impl Client {
    pub fn configured() -> Result<Option<Self>> {
        match (
            env::var("TECHNITIUM_URL").ok(),
            env::var("TECHNITIUM_TOKEN").ok(),
        ) {
            (None, None) => Ok(None),
            (Some(url), Some(token)) => {
                let endpoint = reqwest::Url::parse(&url)?.join("/api/apps/config/get")?;
                ensure!(
                    endpoint.scheme() == "https" && !token.trim().is_empty(),
                    "Expected HTTPS endpoint and nonempty token"
                );
                let http = reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?;
                Ok(Some(Self {
                    http,
                    endpoint,
                    token,
                }))
            }
            _ => anyhow::bail!("Configure both Technitium URL and token"),
        }
    }

    pub async fn check(&self) -> Result<()> {
        let result = self
            .http
            .get(self.endpoint.clone())
            .bearer_auth(&self.token)
            .query(&[("name", "Advanced Blocking")])
            .send()
            .await?
            .error_for_status()?
            .json::<Envelope>()
            .await?;
        ensure!(result.status == "ok", "API rejected request");
        let config: serde_json::Value = serde_json::from_str(
            &result
                .response
                .ok_or_else(|| anyhow::anyhow!("Missing response"))?
                .config,
        )?;
        ensure!(
            config["groups"].is_array() && config["networkGroupMap"].is_object(),
            "Unexpected app config"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::get};

    #[tokio::test]
    async fn requests_app_with_bearer_token() {
        let router = Router::new().route("/api/apps/config/get", get(|headers: HeaderMap, uri: axum::http::Uri| async move {
            assert_eq!(headers["authorization"], "Bearer fixture");
            assert_eq!(uri.query(), Some("name=Advanced+Blocking"));
            Json(serde_json::json!({"status":"ok","response":{"config":r#"{"groups":[],"networkGroupMap":{}}"#}}))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = Client {
            http: reqwest::Client::new(),
            endpoint: format!("http://{addr}/api/apps/config/get")
                .parse()
                .unwrap(),
            token: "fixture".into(),
        };
        client.check().await.unwrap();
        task.abort();
    }
}
