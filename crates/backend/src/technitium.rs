use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{env, time::Duration};

// The API nests JSON inside a string. Leave room for a second round of
// escaping on readback and refuse writes we could not safely roll back.
pub const MAX_CONFIG: usize = 6 * 1024 * 1024;
const MAX_RESPONSE: usize = 16 * 1024 * 1024;

fn api_endpoint(origin: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(origin)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "TECHNITIUM_URL must be an HTTPS origin"
    );
    Ok(url.join("/api/apps/config/get")?)
}

async fn decode<T: serde::de::DeserializeOwned>(mut response: reqwest::Response) -> Result<T> {
    ensure!(response.status().is_success(), "unexpected HTTP status");
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= MAX_RESPONSE as u64),
        "API response too large"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= MAX_RESPONSE - bytes.len(),
            "API response too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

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
                let endpoint = api_endpoint(&url)?;
                ensure!(
                    !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
                    "Expected nonempty Technitium token without whitespace"
                );
                let mut http_builder = reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .redirect(reqwest::redirect::Policy::none());
                if let Ok(ca_path) = env::var("HOME_CA_FILE") {
                    let pem = std::fs::read(&ca_path)?;
                    let cert = reqwest::Certificate::from_pem(&pem)?;
                    http_builder = http_builder.add_root_certificate(cert);
                }
                let http = http_builder.build()?;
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
        self.read().await.map(|_| ())
    }

    pub async fn read(&self) -> Result<serde_json::Value> {
        let response = self
            .http
            .get(self.endpoint.clone())
            .bearer_auth(&self.token)
            .query(&[("name", "Advanced Blocking")])
            .send()
            .await?;
        let result: Envelope = decode(response).await?;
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
        Ok(config)
    }

    async fn write(&self, value: &str) -> Result<()> {
        let response = self
            .http
            .post(self.endpoint.join("set")?)
            .bearer_auth(&self.token)
            .query(&[("name", "Advanced Blocking")])
            .form(&[("config", value)])
            .send()
            .await?;
        let response: serde_json::Value = decode(response).await?;
        ensure!(response["status"] == "ok", "set rejected");
        Ok(())
    }

    pub async fn apply(&self, before: &serde_json::Value, after: &serde_json::Value) -> Result<()> {
        if before == after {
            return Ok(());
        }
        let original = before.to_string();
        let desired = after.to_string();
        ensure!(
            original.len() <= MAX_CONFIG && desired.len() <= MAX_CONFIG,
            "configuration exceeds safe write limit"
        );
        ensure!(self.read().await? == *before, "stale snapshot");
        let sent = self.write(&desired).await;
        let observed = self.read().await?;
        // Never restore over an unknown third-party edit.
        ensure!(observed == *after, "configuration diverged");
        if sent.is_err() {
            ensure!(self.read().await? == *after, "rollback conflict");
            self.write(&original).await?;
            ensure!(
                self.read().await? == *before,
                "rollback verification failed"
            );
            anyhow::bail!("write failed and was rolled back");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::get};

    #[test]
    fn requires_https_origin_without_embedded_credentials_or_paths() {
        for origin in [
            "https://user:pass@server",
            "http://server",
            "https://server/test",
            "https://server?name=test",
            "https://server#test",
        ] {
            assert!(api_endpoint(origin).is_err());
        }
        assert_eq!(
            api_endpoint("https://server:53443/").unwrap().as_str(),
            "https://server:53443/api/apps/config/get"
        );
    }

    #[tokio::test]
    async fn redirects_cannot_impersonate_successful_api_responses() {
        let response = axum::http::Response::builder()
            .status(302)
            .body(r#"{"status":"ok"}"#)
            .unwrap();
        assert!(decode::<Envelope>(response.into()).await.is_err());
    }

    #[tokio::test]
    async fn rejects_oversized_body_even_without_length_header() {
        let response = axum::http::Response::builder()
            .body(" ".repeat(MAX_RESPONSE + 1))
            .unwrap();
        let err = decode::<serde_json::Value>(response.into())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("too large"));
    }

    #[tokio::test]
    async fn rolls_back_only_after_confirming_failed_write_landed() {
        use axum::{Form, routing::post};
        use std::sync::{Arc, Mutex};
        let before = serde_json::json!({"groups":[],"networkGroupMap":{}});
        let after = serde_json::json!({"groups":[{}],"networkGroupMap":{}});
        let data = Arc::new(Mutex::new(before.clone()));
        let reader = data.clone();
        let writer = data.clone();
        let router = Router::new()
            .route(
                "/get",
                get(move || async move {
                    let mut current = reader.lock().unwrap();
                    let config = current.to_string();
                    if current["groups"][0]["name"] == "interleaved" {
                        current["groups"][0]["name"] = serde_json::json!("admin");
                    }
                    Json(serde_json::json!({"status":"ok","response":{"config":config}}))
                }),
            )
            .route(
                "/set",
                post(move |Form(body): Form<Config>| async move {
                    let value: serde_json::Value = serde_json::from_str(&body.config).unwrap();
                    let rejected = value["groups"][0].is_object();
                    *writer.lock().unwrap() = value;
                    Json(serde_json::json!({"status":if rejected {"error"} else {"ok"}}))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = Client {
            http: reqwest::Client::new(),
            endpoint: format!("http://{addr}/get").parse().unwrap(),
            token: "fixture".into(),
        };
        let err = client.apply(&before, &after).await.unwrap_err();
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(*data.lock().unwrap(), before);
        assert!(client.apply(&after, &before).await.is_err());
        // An administrator changed the config after the first readback.
        // A rollback would erase their edit.
        let interleaved =
            serde_json::json!({"groups":[{"name":"interleaved"}],"networkGroupMap":{}});
        let err = client.apply(&before, &interleaved).await.unwrap_err();
        assert!(err.to_string().contains("rollback conflict"));
        assert_eq!(data.lock().unwrap()["groups"][0]["name"], "admin");
        task.abort();
    }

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
