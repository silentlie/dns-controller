use dns_controller_shared::{ApplyStatus, Device, Preferences};
use gloo_net::http::Request;
use leptos::prelude::*;

async fn request(change: Option<bool>) -> Result<Device, ()> {
    let response = match change {
        None => Request::get("/api/device").send().await,
        Some(block_ads) => {
            Request::put("/api/device")
                .json(&Preferences { block_ads })
                .map_err(|_| ())?
                .send()
                .await
        }
    }
    .map_err(|_| ())?;
    if !response.ok() {
        return Err(());
    }
    response.json().await.map_err(|_| ())
}

#[component]
fn Portal() -> impl IntoView {
    let device = RwSignal::new(None::<Device>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(false);
    let update = move |change| {
        busy.set(true);
        error.set(false);
        leptos::task::spawn_local(async move {
            match request(change).await {
                Ok(value) => device.set(Some(value)),
                Err(()) => error.set(true),
            }
            busy.set(false);
        });
    };
    update(None);
    let selected = move || {
        device
            .get()
            .and_then(|d| d.preferences)
            .is_some_and(|p| p.block_ads)
    };
    view! {
        <main>
            <header><strong>"DNS / Controller"</strong><span>"Preview"</span></header>
            <h1>"This device"</h1>
            <code>{move || device.get().map(|d| d.address).unwrap_or_default()}</code>
            <section>
                <div><h2>"Ad blocking"</h2><p>"Save a preference for this network address."</p></div>
                <button class="toggle" role="switch" aria-label="Ad blocking"
                    aria-checked=move || selected().to_string()
                    disabled=move || busy.get() || device.get().is_none() || error.get()
                    on:click=move |_| update(Some(!selected()))></button>
            </section>
            <p role="status">{move || {
                if busy.get() { "Syncing preferences…" }
                else if error.get() { "Could not confirm settings. Refresh to check." }
                else { match device.get().and_then(|d| d.status) {
                    Some(ApplyStatus::Pending) => "Saved. DNS enforcement is pending.",
                    Some(ApplyStatus::Failed) => "DNS update failed.",
                    Some(ApplyStatus::Applied) => "Applied.",
                    None => "No preference saved yet.",
                }}
            }}</p>
            <p>"Preview only. Saving here does not change DNS filtering yet."</p>
            <button disabled=move || busy.get() on:click=move |_| update(None)>"Refresh"</button>
        </main>
    }
}

fn main() {
    leptos::mount::mount_to_body(Portal);
}
