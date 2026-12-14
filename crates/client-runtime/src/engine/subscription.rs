use anyhow::Result;
use peko_client_core::subscription::{AgeSecretKey, DownloadedSubscription};
use reqwest::Url;

pub(crate) async fn download(
    url: &Url,
    port: Option<crate::network::DownloadPorts>,
    age_key: Option<&AgeSecretKey>,
) -> Result<DownloadedSubscription> {
    peko_client_core::subscription::download_routes(
        url,
        &crate::network::available_routes(port, url.scheme()),
        age_key,
    )
    .await
}
