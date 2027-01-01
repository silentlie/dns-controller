mod icons;

use dns_controller_shared::{ApplyStatus, Device, Preferences};
use gloo_net::http::Request;
use leptos::prelude::*;
use std::time::Duration;

const MOVED: &str = "Your network address changed. Discard your draft or return to the original network and refresh.";

enum Change {
    Dns(Preferences),
    Vpn(dns_controller_shared::VpnChange),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Dns,
    Vpn,
}

async fn request(
    change: Option<Change>,
    address: String,
    signal: &web_sys::AbortSignal,
) -> Result<Device, &'static str> {
    let response = match change {
        None => {
            Request::get("/api/device")
                .abort_signal(Some(signal))
                .send()
                .await
        }
        Some(Change::Vpn(change)) => {
            Request::put("/api/device/vpn")
                .header("X-Expected-Address", &address)
                .abort_signal(Some(signal))
                .json(&change)
                .map_err(|_| "Could not encode VPN settings.")?
                .send()
                .await
        }
        Some(Change::Dns(prefs)) => {
            Request::put("/api/device")
                .header("X-Expected-Address", &address)
                .abort_signal(Some(signal))
                .json(&prefs)
                .map_err(|_| "Could not encode settings.")?
                .send()
                .await
        }
    }
    .map_err(|_| "Connection lost. Check your network and refresh.")?;
    if response.status() == 409 {
        return Err(MOVED);
    }
    if response.status() == 403 {
        return Err("Access denied. Connect to your home network and refresh.");
    }
    if response.status() == 400 || response.status() == 413 {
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
            != Some("light"),
    );
    let page = RwSignal::new(
        if window().location().hash().ok().as_deref() == Some("#/vpn") {
            Page::Vpn
        } else {
            Page::Dns
        },
    );
    let generation = RwSignal::new(0u64);
    let polling = RwSignal::new(false);
    let saved = move || device.get().and_then(|d| d.preferences).unwrap_or_default();
    let hagezi = move || device.with(|d| d.as_ref().is_some_and(|d| d.hagezi_available));
    let tracking = move || device.with(|d| d.as_ref().is_some_and(|d| d.tracking_available));
    let prefs = move || {
        let mut prefs = saved();
        prefs.block_tracking &= tracking() && !hagezi();
        if !hagezi() {
            prefs.block_malware = false;
            prefs.block_adult = false;
            prefs.block_gambling = false;
        }
        prefs
    };
    let submit = move |change: Option<Change>, background: bool| {
        if busy.get_untracked() || (background && polling.get_untracked()) {
            return;
        }
        let Ok(controller) = web_sys::AbortController::new() else {
            error.set("This browser cannot connect. Update your browser and retry.");
            return;
        };
        let signal = controller.signal();
        let address = device
            .get_untracked()
            .map(|d| d.address)
            .unwrap_or_default();
        let id = generation.get_untracked() + 1;
        generation.set(id);
        let saving = change.is_some();
        polling.set(background);
        if !background {
            busy.set(true);
            error.set("");
        }
        leptos::task::spawn_local(async move {
            let timeout =
                set_timeout_with_handle(move || controller.abort(), Duration::from_secs(15)).ok();
            let result = request(change, address.clone(), &signal).await;
            if let Some(handle) = timeout {
                handle.clear();
            }
            if generation.get_untracked() != id {
                return;
            }
            polling.set(false);
            match result {
                Ok(d) if dirty.get_untracked() && address != d.address => error.set(MOVED),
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
    let update =
        move |prefs: Option<Preferences>, background| submit(prefs.map(Change::Dns), background);
    let vpn = move || device.with(|d| d.as_ref().and_then(|d| d.vpn.clone()));
    let on_vpn = move || page.get() == Page::Vpn && vpn().is_some();
    let headline = move || {
        use dns_controller_shared::VpnSlotState;
        if !error.get().is_empty() {
            return "Check settings";
        }
        let Some(d) = device.get() else {
            return "Loading settings";
        };
        if let Some(v) = d.vpn.filter(|_| on_vpn()) {
            return match (v.status, v.enabled, v.slot_state) {
                (Some(ApplyStatus::Failed), _, _) => "Policy unconfirmed",
                (Some(ApplyStatus::Pending), _, _) => "Updating VPN",
                (_, false, _) => "VPN off",
                (_, true, Some(VpnSlotState::Failed)) => "Tunnel failed",
                (_, true, Some(VpnSlotState::Switching)) => "Switching server",
                (Some(ApplyStatus::Applied), true, Some(VpnSlotState::Connected)) => {
                    "VPN connected"
                }
                _ => "VPN requested",
            };
        }
        if !d.enforcement {
            return "Preview mode";
        }
        match d.status {
            Some(ApplyStatus::Failed) => "Update unverified",
            Some(ApplyStatus::Pending) => "Updating filters",
            None => "No filters saved",
            Some(ApplyStatus::Applied) if seconds.get() > 0 => "Filtering paused",
            Some(ApplyStatus::Applied) => {
                let p = prefs();
                if p.block_ads
                    || p.block_tracking
                    || p.block_malware
                    || p.block_adult
                    || p.block_gambling
                    || !p.block.is_empty()
                {
                    "Filtering active"
                } else {
                    "Optional filters off"
                }
            }
        }
    };
    let vpn_countries = RwSignal::new(Vec::<dns_controller_shared::VpnCountry>::new());
    let vpn_servers = RwSignal::new(Vec::<dns_controller_shared::VpnServer>::new());
    let selected_country = RwSignal::new(String::new());
    let selected_server = RwSignal::new(String::new());
    // Auto-load cached VPN countries on initial page load so the dropdown is ready immediately.
    leptos::task::spawn_local(async move {
        let Ok(resp) = Request::get("/api/vpn/countries").send().await else {
            return;
        };
        if let Ok(list) = resp.json::<Vec<dns_controller_shared::VpnCountry>>().await {
            vpn_countries.set(list);
        }
    });
    update(None, false);
    let tick = set_interval_with_handle(
        move || seconds.update(|s| *s = (*s - 1).max(0)),
        Duration::from_secs(1),
    )
    .ok();
    let poll = set_interval_with_handle(
        move || {
            if !document().hidden() && !dirty.get_untracked() {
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
    view! {
      <div class="page" class:dark=move || dark.get()>
        <main class:with-nav=move || vpn().is_some()>
          <header><strong>{icons::shield_check()}"DNS Controller"</strong>
            <div class="title">"This device "<code>{move || device.get().map(|d|d.address).unwrap_or_default()}</code></div>
            <button class="quiet" on:click=move |_|{
                dark.update(|v|*v = !*v);
                if let Ok(Some(s))=window().local_storage(){let _=s.set_item("theme",if dark.get_untracked(){"dark"}else{"light"});}
            }>{move || if dark.get() {icons::sun().into_any()} else {icons::moon().into_any()}}{move || if dark.get(){"Light mode"}else{"Dark mode"}}</button>
          </header>
          <Show when=move || vpn().is_some()>
            <nav class="tabs" aria-label="Sections">
              <button class="tab" aria-current=move || (page.get() == Page::Dns).then_some("page")
                on:click=move |_| {
                  page.set(Page::Dns);
                  let _ = window().location().set_hash("#/dns");
                }>{icons::list_filter()}"DNS Filtering"</button>
              <button class="tab" aria-current=move || (page.get() == Page::Vpn).then_some("page")
                on:click=move |_| {
                  page.set(Page::Vpn);
                  let _ = window().location().set_hash("#/vpn");
                }>{icons::globe_lock()}"VPN Routing"</button>
            </nav>
          </Show>
          <aside class:warning=move || !error.get().is_empty() || if on_vpn() {
              vpn().is_some_and(|v| v.status == Some(ApplyStatus::Failed) ||
                  (v.enabled && v.slot_state == Some(dns_controller_shared::VpnSlotState::Failed)))
          } else { device.get().is_some_and(|d|d.status==Some(ApplyStatus::Failed)) }>
            <h1>{move || if on_vpn() {"VPN routing"} else {"DNS filtering"}}</h1>
            <div class="headline">{headline}</div>
            <Show when=move || !on_vpn() && (seconds.get() > 0)>
              <time>{move ||format!("{:02}:{:02} remaining",seconds.get()/60,seconds.get()%60)}</time>
            </Show>
            <span role="status">{move || {
              if !error.get().is_empty(){return error.get();}
              if busy.get(){return "Syncing settings…";}
              if dirty.get(){return "Unsaved domain changes. Save or discard them in DNS filtering.";}
              if on_vpn() {
                return match vpn().and_then(|v|v.status) {
                    Some(ApplyStatus::Applied) => "VPN policy verified",
                    Some(ApplyStatus::Pending) => "Waiting for firewall confirmation…",
                    Some(ApplyStatus::Failed) => "Policy unconfirmed. Retrying…",
                    None => "No VPN preference saved.",
                };
              }
              match device.get(){
                Some(d) if d.status.is_none() && !d.enforcement=>"No preference saved yet. Preview only. Changes will not affect DNS.",
                Some(d) if d.status.is_none()=>"No preference saved yet.",
                Some(d) if !d.enforcement=>"Preview mode. Preferences saved without DNS changes.",
                Some(d) if d.status==Some(ApplyStatus::Applied)=>"DNS configuration verified",
                Some(d) if d.status==Some(ApplyStatus::Failed)=>"Update unverified. The controller will retry.",
                _=>"Waiting for DNS confirmation…"
              }
            }}</span>
            <button class="quiet" disabled=move || busy.get() on:click=move |_|update(None,false)>{icons::refresh_cw()}"Refresh"</button>
          </aside>
          <Show when=on_vpn>
            <div class="grid">
              <section>
                <div class="row"><h2>{icons::plug()}"Connection"</h2>
                  <button class="switch" role="switch" aria-label="Use VPN"
                    aria-checked=move || vpn().is_some_and(|v|v.enabled).to_string()
                    disabled=disabled on:click=move |_| {
                      if let Some(v)=vpn(){
                        let cc = selected_country.get_untracked();
                        let sv = selected_server.get_untracked();
                        submit(Some(Change::Vpn(dns_controller_shared::VpnChange{
                          enabled: !v.enabled,
                          provider: Some("vpngate".into()),
                          country_code: if cc.is_empty() { v.country_code.clone() } else { Some(cc) },
                          server_mode: Some(if sv.is_empty() { dns_controller_shared::VpnServerMode::Auto } else { dns_controller_shared::VpnServerMode::Pinned }),
                          pinned_server_id: if sv.is_empty() { None } else { Some(sv) },
                        })),false);
                      }
                    }></button>
                </div>
                <p role="status">{move || {
                  let v = vpn();
                  let exit = v.as_ref().and_then(|x| x.exit_ip.as_deref()).unwrap_or("—");
                  match v.as_ref().and_then(|x| x.status) {
                    Some(ApplyStatus::Applied) => format!("Exit IP: {exit}"),
                    Some(ApplyStatus::Pending) => "Waiting for firewall confirmation…".into(),
                    Some(ApplyStatus::Failed) => "Policy unconfirmed. Retrying…".into(),
                    None => "No VPN preference saved.".into(),
                  }
                }}</p>
                <div class="actions">
                  <button class="quiet" disabled=disabled on:click=move |_| {
                    let address = device.get_untracked().map(|d| d.address).unwrap_or_default();
                    leptos::task::spawn_local(async move {
                      let _ = Request::post("/api/vpn/servers/refresh")
                        .header("X-Expected-Address", &address)
                        .send()
                        .await;
                      let Ok(resp) = Request::get("/api/vpn/countries").send().await else {
                        return;
                      };
                      if let Ok(list) = resp.json::<Vec<dns_controller_shared::VpnCountry>>().await {
                        vpn_countries.set(list);
                      }
                    });
                  }>{icons::refresh_cw()}"Refresh servers"</button>
                  <button class="quiet" disabled=disabled on:click=move |_| {
                    if let Some(v) = vpn() {
                      let cc = selected_country.get_untracked();
                      let sv = selected_server.get_untracked();
                      submit(Some(Change::Vpn(dns_controller_shared::VpnChange{
                        enabled: true,
                        provider: Some("vpngate".into()),
                        country_code: if cc.is_empty() { v.country_code.clone() } else { Some(cc) },
                        server_mode: Some(if sv.is_empty() { dns_controller_shared::VpnServerMode::Auto } else { dns_controller_shared::VpnServerMode::Pinned }),
                        pinned_server_id: if sv.is_empty() { None } else { Some(sv) },
                      })),false);
                    }
                  }>{move ||if vpn().is_some_and(|v|v.enabled){"Reconnect"}else{"Connect VPN"}}</button>
                </div>
              </section>
              <section>
                <h2>{icons::map_pin()}"Exit location"</h2>
                <div class="vpn-controls">
                  <label for="vpn-provider">"Provider"
                    <select id="vpn-provider" name="vpn_provider" disabled=true>
                      <option value="vpngate">"VPN Gate"</option>
                    </select>
                  </label>
                  <label for="vpn-country">"Country"
                    <select id="vpn-country" name="vpn_country" disabled=disabled
                      prop:value=move || {
                        let cur = selected_country.get();
                        if cur.is_empty() { vpn().and_then(|v| v.country_code).unwrap_or_default() } else { cur }
                      }
                      on:change=move |ev| {
                        let cc = event_target_value(&ev);
                        selected_country.set(cc.clone());
                        selected_server.set(String::new());
                        leptos::task::spawn_local(async move {
                          if cc.len() != 2 {
                            return;
                          }
                          let Ok(resp) = Request::get(&format!("/api/vpn/servers?country={cc}")).send().await else {
                            return;
                          };
                          if let Ok(list) = resp.json::<Vec<dns_controller_shared::VpnServer>>().await {
                            vpn_servers.set(list);
                          }
                        });
                      }>
                      <option value="">"Select country…"</option>
                      {move || vpn_countries.get().into_iter().map(|c| {
                        let label = format!("{} ({})", c.name, c.server_count);
                        view! { <option value=c.code>{label}</option> }
                      }).collect_view()}
                    </select>
                  </label>
                  <label for="vpn-server">"Server"
                    <select id="vpn-server" name="vpn_server" disabled=disabled
                      prop:value=move || selected_server.get()
                      on:change=move |ev| selected_server.set(event_target_value(&ev))>
                      <option value="">"Automatic (Best)"</option>
                      {move || vpn_servers.get().into_iter().map(|s| {
                        let ping = s.ping_ms.map(|p| format!("{p} ms")).unwrap_or_else(|| "?".into());
                        let status = if s.proto == "udp" {
                          "UDP"
                        } else if s.healthy {
                          "Alive"
                        } else {
                          "Offline"
                        };
                        let label = format!("{}:{} ({}, {}, {})", s.ip, s.port, s.proto.to_uppercase(), ping, status);
                        view! { <option value=s.id>{label}</option> }
                      }).collect_view()}
                    </select>
                  </label>
                </div>
              </section>
            </div>
          </Show>
          <Show when=move || !on_vpn()>
          <div class="grid dns-grid">
            <div>
              <section class="categories"><h2>"Protection categories"</h2>
                <Show when=hagezi>
                  <div class="row">{icons::ban()}<div><b>"Ads & Trackers"</b><p>"HaGeZi Pro blocks ads, analytics and tracking domains."</p></div>
                    <button class="switch" role="switch" aria-label="Ads & Trackers" aria-checked=move ||prefs().block_ads.to_string()
                      disabled=disabled on:click=move |_|update(Some(Preferences{block_ads:!prefs().block_ads,..prefs()}),false)></button>
                  </div>
                  <div class="row">{icons::shield_alert()}<div><b>"Malware & Phishing"</b><p>"Block known threats with HaGeZi’s threat intelligence feeds."</p></div>
                    <button class="switch" role="switch" aria-label="Malware & Phishing" aria-checked=move ||prefs().block_malware.to_string()
                      disabled=disabled on:click=move |_|update(Some(Preferences{block_malware:!prefs().block_malware,..prefs()}),false)></button>
                  </div>
                  <div class="row">{icons::eye_off()}<div><b>"Adult Content"</b><p>"Block adult sites on HaGeZi’s NSFW list."</p></div>
                    <button class="switch" role="switch" aria-label="Adult Content" aria-checked=move ||prefs().block_adult.to_string()
                      disabled=disabled on:click=move |_|update(Some(Preferences{block_adult:!prefs().block_adult,..prefs()}),false)></button>
                  </div>
                  <div class="row">{icons::dice_5()}<div><b>"Gambling"</b><p>"Block betting sites and online casinos on HaGeZi’s list."</p></div>
                    <button class="switch" role="switch" aria-label="Gambling" aria-checked=move ||prefs().block_gambling.to_string()
                      disabled=disabled on:click=move |_|update(Some(Preferences{block_gambling:!prefs().block_gambling,..prefs()}),false)></button>
                  </div>
                </Show>
                <Show when=move || device.with(Option::is_some) && !hagezi()>
                  {move || {
                    let p = saved();
                    (p.block_malware || p.block_adult || p.block_gambling).then(|| view! {
                      <p>"HaGeZi lists are unavailable. Saving changes will clear your malware, adult content and gambling selections."</p>
                    })
                  }}
                <div class="row">{icons::ban()}<div><b>"Advertising"</b><p>"Block configured ad domains."</p></div>
                  <button class="switch" role="switch" aria-label="Ad blocking" aria-checked=move ||prefs().block_ads.to_string()
                    disabled=disabled on:click=move |_|update(Some(Preferences{block_ads:!prefs().block_ads,..prefs()}),false)></button>
                </div>
                <div class="row">{icons::radar()}<div><b>"Tracking"</b><p>{move ||if tracking(){"Block analytics and trackers."}else if saved().block_tracking{"Tracking list removed. Saving any change will clear this selection."}else{"No tracking list configured."}}</p></div>
                  <button class="switch" role="switch" aria-label="Tracking" aria-checked=move ||prefs().block_tracking.to_string()
                    disabled=move || disabled()||!tracking() on:click=move |_|update(Some(Preferences{block_tracking:!prefs().block_tracking,..prefs()}),false)></button>
                </div>
                </Show>
              </section>
            </div>
            <div>
              <section><h2>{icons::circle_pause()}"Temporary pause"</h2>
                <p>"Pause optional filters. Network protections stay on."</p>
                {move || if seconds.get()>0 {
                  view!{<div class="actions"><code>{move ||format!("{:02}:{:02}",seconds.get()/60,seconds.get()%60)}</code>
                    <button disabled=disabled on:click=move |_|pause(0)>"Resume now"</button></div>}.into_any()
                }else{
                  view!{<div class="actions"><button disabled=disabled on:click=move |_|pause(15)>"15 minutes"</button>
                    <button disabled=disabled on:click=move |_|pause(60)>"1 hour"</button></div>}.into_any()
                }}
              </section>
            </div>
            <section><h2>{icons::list_checks()}"Domain rules"</h2><p>"One domain per line. Allow removes matching optional entries, never network rules."</p>
              <label>"Allow"<textarea rows="4" placeholder="news.example.org" spellcheck="false" autocapitalize="none" autocomplete="off" disabled=move ||busy.get()||device.get().is_none()
                prop:value=move ||allow.get() on:input=move |ev|{allow.set(event_target_value(&ev));dirty.set(true);}></textarea></label>
              <label>"Block"<textarea rows="4" placeholder="ads.example.org" spellcheck="false" autocapitalize="none" autocomplete="off" disabled=move ||busy.get()||device.get().is_none()
                prop:value=move ||block.get() on:input=move |ev|{block.set(event_target_value(&ev));dirty.set(true);}></textarea></label>
              <div class="actions">
                <button disabled=move ||busy.get()||!dirty.get()||error.get()==MOVED on:click=move |_|update(Some(Preferences{allow:entries(allow.get()),block:entries(block.get()),..prefs()}),false)>"Save rules"</button>
                <button class="quiet" disabled=move ||busy.get()||!dirty.get() on:click=move |_|{
                    allow.set(prefs().allow.join("\n"));
                    block.set(prefs().block.join("\n"));
                    dirty.set(false);
                    update(None,false);
                }>"Discard"</button>
              </div>
              <p class="feedback" role="alert">{move || if dirty.get(){error.get()}else{""}}</p>
            </section>
          </div>
          </Show>
          <footer>"Settings follow this IPv4 address. Cached DNS answers can take time to expire."</footer>
        </main>
      </div>
    }
}

fn main() {
    leptos::mount::mount_to_body(Portal);
}
