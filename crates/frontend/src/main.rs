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
    let timer = set_interval_with_handle(
        move || {
            if !busy.get_untracked()
                && !error.get_untracked()
                && device.get_untracked().is_some_and(|d| d.status.is_some())
            {
                update(None);
            }
        },
        std::time::Duration::from_secs(5),
    )
    .ok();
    on_cleanup(move || {
        if let Some(handle) = timer {
            handle.clear();
        }
    });
    let selected = move || {
        device
            .get()
            .and_then(|d| d.preferences)
            .is_some_and(|p| p.block_ads)
    };
    view! {
        <main>
            <header><strong>"DNS / Controller"</strong><span>"Per device"</span></header>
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
                if busy.get() && device.get().is_none() { "Syncing preferences…" }
                else if error.get() { "Could not confirm settings. Refresh to check." }
                else { match device.get().and_then(|d| d.status) {
                    Some(ApplyStatus::Pending) => "Saved. DNS enforcement is pending.",
                    Some(ApplyStatus::Failed) => "Could not verify the DNS update. Retrying.",
                    Some(ApplyStatus::Applied) => "Configuration verified.",
                    None => "No preference saved yet.",
                }}
            }}</p>
            <p>"Administrator protections remain in effect. Cached DNS answers may take time to expire."</p>
            <button disabled=move || busy.get() on:click=move |_| update(None)>"Refresh"</button>
        </main>
    }
}

fn main() {
    leptos::mount::mount_to_body(Portal);
}
