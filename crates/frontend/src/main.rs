use dns_controller_shared::{ApplyStatus, Device, Preferences};
use gloo_net::http::Request;
use leptos::prelude::*;
use std::time::Duration;

async fn request(change: Option<Preferences>) -> Result<Device, &'static str> {
    let response = match change {
        None => Request::get("/api/device").send().await,
        Some(prefs) => {
            Request::put("/api/device")
                .json(&prefs)
                .map_err(|_| "Could not encode settings.")?
                .send()
                .await
        }
    }
    .map_err(|_| "Connection lost. Check your network and refresh.")?;
    if response.status() == 400 {
        return Err(
            "Check domain names. Use up to 100 per list, without URLs or duplicates across lists.",
        );
    }
    if !response.ok() {
        return Err("Settings unavailable. Refresh to check the saved state.");
    }
    response
        .json()
        .await
        .map_err(|_| "Unexpected server response.")
}

fn entries(input: String) -> Vec<String> {
    input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

#[component]
fn Portal() -> impl IntoView {
    let device = RwSignal::new(None::<Device>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new("");
    let seconds = RwSignal::new(0i64);
    let allow = RwSignal::new(String::new());
    let block = RwSignal::new(String::new());
    let dirty = RwSignal::new(false);
    let dark = RwSignal::new(
        window()
            .local_storage()
            .ok()
            .flatten()
            .and_then(|s| s.get_item("theme").ok().flatten())
            .as_deref()
            == Some("dark"),
    );
    let generation = RwSignal::new(0u64);
    let prefs = move || device.get().and_then(|d| d.preferences).unwrap_or_default();
    let update = move |change: Option<Preferences>, background: bool| {
        if busy.get_untracked() {
            return;
        }
        let id = generation.get_untracked() + 1;
        generation.set(id);
        let saving = change.is_some();
        if !background {
            busy.set(true);
            error.set("");
        }
        leptos::task::spawn_local(async move {
            let result = request(change).await;
            if generation.get_untracked() != id {
                return;
            }
            match result {
                Ok(d) => {
                    seconds.set(d.bypass_seconds);
                    if !dirty.get_untracked() || saving {
                        let p = d.preferences.clone().unwrap_or_default();
                        allow.set(p.allow.join("\n"));
                        block.set(p.block.join("\n"));
                        dirty.set(false);
                    }
                    device.set(Some(d));
                    error.set("");
                }
                Err(msg) => error.set(msg),
            }
            busy.set(false);
        });
    };
    update(None, false);
    let tick = set_interval_with_handle(
        move || seconds.update(|s| *s = (*s - 1).max(0)),
        Duration::from_secs(1),
    )
    .ok();
    let poll = set_interval_with_handle(
        move || {
            if !dirty.get_untracked() && error.get_untracked().is_empty() {
                update(None, true);
            }
        },
        Duration::from_secs(5),
    )
    .ok();
    on_cleanup(move || {
        if let Some(t) = tick {
            t.clear();
        }
        if let Some(t) = poll {
            t.clear();
        }
    });
    let disabled =
        move || busy.get() || device.get().is_none() || dirty.get() || !error.get().is_empty();
    let pause = move |minutes| {
        update(
            Some(Preferences {
                bypass_minutes: Some(minutes),
                ..prefs()
            }),
            false,
        )
    };
    let tracking = move || device.get().is_some_and(|d| d.tracking_available);
    view! {
      <div class="page" class:dark=move || dark.get()>
        <main>
          <header><strong><i></i>"DNS Controller"</strong>
            <button class="quiet" on:click=move |_|{
                dark.update(|v|*v = !*v);
                if let Ok(Some(s))=window().local_storage(){let _=s.set_item("theme",if dark.get_untracked(){"dark"}else{"light"});}
            }>{move || if dark.get(){"Light mode"}else{"Dark mode"}}</button>
          </header>
          <div class="title"><div><small>"THIS DEVICE"</small><h1>"DNS filtering"</h1></div>
          <code>{move || device.get().map(|d|d.address).unwrap_or_default()}</code></div>
          <aside class:warning=move || !error.get().is_empty() || device.get().is_some_and(|d|d.status==Some(ApplyStatus::Failed))>
            <span role="status">{move || {
              if !error.get().is_empty(){return error.get();}
              if busy.get(){return "Syncing settings…";}
              if dirty.get(){return "Unsaved domain changes";}
              match device.get(){
                Some(d) if d.status.is_none()=>"No preference saved yet.",
                Some(d) if !d.enforcement=>"Preview mode. Preferences saved without DNS changes.",
                Some(d) if d.status==Some(ApplyStatus::Applied)=>"DNS configuration verified",
                Some(d) if d.status==Some(ApplyStatus::Failed)=>"Update unverified. The controller will retry.",
                _=>"Waiting for DNS confirmation…"
              }
            }}</span>
            <button class="quiet" disabled=move || busy.get() on:click=move |_|update(None,false)>"Refresh"</button>
          </aside>
          <div class="grid">
            <div>
              <section><h2>"Categories"</h2>
                <div class="row"><div><b>"Advertising"</b><p>"Block configured ad domains."</p></div>
                  <button class="switch" role="switch" aria-label="Ad blocking" aria-checked=move ||prefs().block_ads.to_string()
                    disabled=disabled on:click=move |_|update(Some(Preferences{block_ads:!prefs().block_ads,..prefs()}),false)></button>
                </div>
                <div class="row"><div><b>"Tracking"</b><p>{move ||if tracking(){"Block analytics and trackers."}else{"No tracking list configured."}}</p></div>
                  <button class="switch" role="switch" aria-label="Tracking" aria-checked=move ||prefs().block_tracking.to_string()
                    disabled=move || disabled()||!tracking() on:click=move |_|update(Some(Preferences{block_tracking:!prefs().block_tracking,..prefs()}),false)></button>
                </div>
              </section>
              <section><h2>"Temporary pause"</h2>
                <p>"Only your optional filters pause. Network protections stay on."</p>
                {move || if seconds.get()>0 {
                  view!{<div class="actions"><code>{move ||format!("{:02}:{:02}",seconds.get()/60,seconds.get()%60)}</code>
                    <button disabled=disabled on:click=move |_|pause(0)>"Resume now"</button></div>}.into_any()
                }else{
                  view!{<div class="actions"><button disabled=disabled on:click=move |_|pause(15)>"15 minutes"</button>
                    <button disabled=disabled on:click=move |_|pause(60)>"1 hour"</button></div>}.into_any()
                }}
              </section>
            </div>
            <section><h2>"Domain rules"</h2><p>"One domain per line. Allow removes matching optional entries, never network rules."</p>
              <label>"Allow"<textarea rows="4" placeholder="news.example.org" spellcheck="false" disabled=move ||busy.get()||device.get().is_none()
                prop:value=move ||allow.get() on:input=move |ev|{allow.set(event_target_value(&ev));dirty.set(true);}></textarea></label>
              <label>"Block"<textarea rows="4" placeholder="ads.example.org" spellcheck="false" disabled=move ||busy.get()||device.get().is_none()
                prop:value=move ||block.get() on:input=move |ev|{block.set(event_target_value(&ev));dirty.set(true);}></textarea></label>
              <div class="actions">
                <button disabled=move ||busy.get()||!dirty.get() on:click=move |_|update(Some(Preferences{allow:entries(allow.get()),block:entries(block.get()),..prefs()}),false)>"Save rules"</button>
                <button class="quiet" disabled=move ||busy.get()||!dirty.get() on:click=move |_|{dirty.set(false);update(None,false);}>"Discard"</button>
              </div>
            </section>
          </div>
          <footer>"Settings follow this IPv4 address. Cached DNS answers can take time to expire."</footer>
        </main>
      </div>
    }
}

fn main() {
    leptos::mount::mount_to_body(Portal);
}
